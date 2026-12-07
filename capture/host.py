"""What this host is, read passively — identity, neighbours, routes, services.

THE TOOL NOW KNOWS THE MACHINE IT RUNS ON, and that changes two things. A
live capture can state its own vantage ("this is host eth0, 10.0.0.5") instead
of guessing which side of every conversation is "us"; and when NONE of the
traffic involves this host's addresses, it can say the one operationally vital
thing a blind capture cannot — you are on a mirror, a tap or a monitor
interface, watching other people's communications.

EVERYTHING HERE IS PASSIVE. Identity and the host dossier come from `/sys` and
`/proc` — files the kernel already keeps — and from the `SIOCGIFADDR` ioctl,
which asks the kernel for an interface's address and puts nothing on the wire.
There is no scan, no probe, no packet. The one socket opened (for the ioctl)
is never connected and never sends. Nothing here needs root.

NON-LINUX IS HANDLED BY RETURNING LESS, NOT BY FAILING. `/proc/net/*` and the
ioctl are Linux; elsewhere the readers come back empty and the caller reports
what little it has rather than crashing. The identity of the host is a
best-effort enrichment, never a precondition.
"""

from __future__ import annotations

import dataclasses
import os
import socket
import struct
import time
from typing import Dict, List, Optional, Sequence, Set, Tuple

try:                                   # Unix only; absent on Windows.
    import fcntl
except ImportError:                    # pragma: no cover - non-POSIX
    fcntl = None                       # type: ignore

__all__ = [
    "HostIdentity", "Neighbor", "Service",
    "host_identity", "arp_table", "default_gateways", "resolvers",
    "listening_services", "ssh_session_bpf", "render_host", "host_roles",
]

_SIOCGIFADDR = 0x8915                   # linux/sockios.h — get interface address
_PROC_NET = "/proc/net"


def _is_link_local(addr: str) -> bool:
    a = addr.lower()
    return a.startswith("fe80:") or a.startswith("169.254.")


# --------------------------------------------------------------------------
# identity — who is "us"
# --------------------------------------------------------------------------


@dataclasses.dataclass
class HostIdentity:
    """This host's own addresses, gathered passively.

    `iface` names the capture vantage when the identity was built for a live
    capture; the address sets span every interface, so `owns()` recognises
    the host however it appears in a conversation.
    """

    hostname: str
    kernel: str
    iface: Optional[str]                # capture vantage, if scoped to one
    macs: Set[str]                      # lower-case, ':'-separated
    ipv4: Set[str]
    ipv6: Set[str]
    gateways: List[str]
    captured_at: float                  # wall clock when gathered
    iface_ipv4: Optional[str] = None    # the capture vantage's own v4 address

    def owns(self, addr: Optional[str]) -> bool:
        """True if `addr` (an IP or MAC string) is one of this host's own.

        Spans every interface deliberately: a capture on one interface still
        sees the host under any of its addresses, and the point of `owns` is
        to decide whether a conversation involves this host at all."""
        if not addr:
            return False
        a = addr.strip().lower()
        return a in self.ipv4 or a in self.ipv6 or a in self.macs

    def summary(self) -> str:
        """A short vantage line for the verdict/provenance — the capture
        interface and its address, not the host's whole address list."""
        where = self.iface or "host"
        addr = self.iface_ipv4 or next(
            (a for a in sorted(self.ipv4) if not _is_link_local(a)),
            next(iter(sorted(self.ipv4)), None))
        total = len(self.ipv4) + len(self.ipv6)
        extra = total - (1 if addr else 0)
        tail = f", +{extra} more address{'es' if extra != 1 else ''}" if extra > 0 else ""
        return f"{self.hostname} ({where} {addr or 'no IP'}{tail})"


def _ipv4_of(iface: str) -> Optional[str]:
    """One interface's IPv4 address via SIOCGIFADDR — a kernel query, not a
    packet. Returns None when the interface has no v4 address (the common,
    expected case for a down or v6-only link), which the ioctl reports as
    EADDRNOTAVAIL / ENODEV."""
    if fcntl is None:
        return None
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        packed = struct.pack("256s", iface.encode("utf-8")[:15])
        result = fcntl.ioctl(sock.fileno(), _SIOCGIFADDR, packed)
        return socket.inet_ntoa(result[20:24])
    except OSError:
        return None
    finally:
        if sock is not None:
            sock.close()


def _ipv6_addresses() -> Dict[str, List[str]]:
    """iface -> list of IPv6 addresses, from /proc/net/if_inet6 (a file read)."""
    out: Dict[str, List[str]] = {}
    try:
        with open(os.path.join(_PROC_NET, "if_inet6")) as handle:
            for line in handle:
                parts = line.split()
                if len(parts) < 6:
                    continue
                raw, iface = parts[0], parts[5]
                groups = [raw[i:i + 4] for i in range(0, 32, 4)]
                try:
                    addr = socket.inet_ntop(
                        socket.AF_INET6,
                        socket.inet_pton(socket.AF_INET6, ":".join(groups)))
                except OSError:
                    continue
                out.setdefault(iface, []).append(addr)
    except OSError:
        pass
    return out


def host_identity(iface: Optional[str] = None) -> HostIdentity:
    """Gather this host's own identity, passively, across every interface.

    `iface` records the capture vantage for the report; it does not limit the
    address sets, because a capture on one interface still sees the host under
    any of its addresses.
    """
    # MACs come from the same passive sysfs inventory the `interfaces` command
    # uses — no second source to drift. Imported here to avoid a module cycle.
    from capture.live import inventory_interfaces

    macs: Set[str] = set()
    v4: Set[str] = set()
    v6: Set[str] = set()
    interfaces, _extras = inventory_interfaces(probe=False)
    v6_by_iface = _ipv6_addresses()
    for itf in interfaces:
        if itf.mac and itf.mac != "00:00:00:00:00:00":
            macs.add(itf.mac.lower())
        addr = _ipv4_of(itf.name)
        if addr:
            v4.add(addr)
        for a in v6_by_iface.get(itf.name, []):
            v6.add(a.lower())

    uname = os.uname() if hasattr(os, "uname") else None
    return HostIdentity(
        hostname=(uname.nodename if uname else socket.gethostname()),
        kernel=(f"{uname.sysname} {uname.release}" if uname else ""),
        iface=iface,
        macs=macs,
        ipv4=v4,
        ipv6=v6,
        gateways=[gw for _iface, gw in default_gateways()],
        captured_at=time.time(),
        iface_ipv4=_ipv4_of(iface) if iface else None,
    )


# --------------------------------------------------------------------------
# the host dossier — what this host already knows, no packet sent
# --------------------------------------------------------------------------


@dataclasses.dataclass
class Neighbor:
    ip: str
    mac: str
    iface: str
    incomplete: bool                    # ARP entry with no resolved MAC


@dataclasses.dataclass
class Service:
    proto: str                          # tcp|tcp6|udp|udp6
    ip: str
    port: int


def _hex_to_ipv4(token: str) -> Optional[str]:
    """`0100007F:0035` (little-endian hex, as /proc/net/tcp writes it) -> dotted."""
    try:
        raw = bytes.fromhex(token)
    except ValueError:
        return None
    if len(raw) != 4:
        return None
    return ".".join(str(b) for b in reversed(raw))


def _hex_to_ipv6(token: str) -> Optional[str]:
    try:
        raw = bytes.fromhex(token)
    except ValueError:
        return None
    if len(raw) != 16:
        return None
    # /proc stores each 32-bit word little-endian; swap within each word.
    swapped = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
    try:
        return socket.inet_ntop(socket.AF_INET6, swapped)
    except OSError:
        return None


def arp_table() -> List[Neighbor]:
    """Neighbours this host already resolved, from /proc/net/arp.

    This is what the host learned from traffic it was part of — not a scan.
    An entry with flags 0x0 is incomplete (asked, never answered)."""
    out: List[Neighbor] = []
    try:
        with open(os.path.join(_PROC_NET, "arp")) as handle:
            next(handle, None)          # header
            for line in handle:
                cols = line.split()
                if len(cols) < 6:
                    continue
                ip, _hw, flags, mac, _mask, dev = cols[:6]
                incomplete = flags == "0x0" or mac == "00:00:00:00:00:00"
                out.append(Neighbor(ip=ip, mac=mac, iface=dev,
                                    incomplete=incomplete))
    except OSError:
        pass
    return out


def default_gateways() -> List[Tuple[str, str]]:
    """`(iface, gateway_ip)` for every default route, v4 then v6."""
    out: List[Tuple[str, str]] = []
    try:
        with open(os.path.join(_PROC_NET, "route")) as handle:
            next(handle, None)
            for line in handle:
                cols = line.split()
                if len(cols) < 3:
                    continue
                iface, dest, gw = cols[0], cols[1], cols[2]
                if dest == "00000000" and gw != "00000000":
                    ip = _hex_to_ipv4(gw)
                    if ip:
                        out.append((iface, ip))
    except OSError:
        pass
    try:
        with open(os.path.join(_PROC_NET, "ipv6_route")) as handle:
            for line in handle:
                cols = line.split()
                if len(cols) < 10:
                    continue
                dest_prefix = cols[1]
                nexthop, iface = cols[4], cols[9]
                if dest_prefix == "00" and nexthop != "0" * 32:
                    ip = _hex_to_ipv6(nexthop)
                    if ip and ip != "::":
                        out.append((iface, ip))
    except OSError:
        pass
    return out


def resolvers() -> List[str]:
    """Nameservers from /etc/resolv.conf — the DNS this host is configured to
    use, read straight from the file."""
    out: List[str] = []
    try:
        with open("/etc/resolv.conf") as handle:
            for line in handle:
                line = line.strip()
                if line.startswith("nameserver"):
                    parts = line.split()
                    if len(parts) >= 2:
                        out.append(parts[1])
    except OSError:
        pass
    return out


def _listening_from(path: str, proto: str) -> List[Service]:
    services: List[Service] = []
    is_v6 = path.endswith("6")
    want_tcp_listen = proto.startswith("tcp")
    try:
        with open(os.path.join(_PROC_NET, path)) as handle:
            next(handle, None)
            for line in handle:
                cols = line.split()
                if len(cols) < 4:
                    continue
                local, remote, state = cols[1], cols[2], cols[3]
                if want_tcp_listen:
                    # TCP: only state 0A (LISTEN) is a listening service.
                    if state != "0A":
                        continue
                else:
                    # UDP: a bound socket has no peer (remote all-zero).
                    rem_addr = remote.split(":")[0]
                    if set(rem_addr) != {"0"}:
                        continue
                addr_hex, _, port_hex = local.partition(":")
                ip = _hex_to_ipv6(addr_hex) if is_v6 else _hex_to_ipv4(addr_hex)
                try:
                    port = int(port_hex, 16)
                except ValueError:
                    continue
                if ip is not None:
                    services.append(Service(proto=proto, ip=ip, port=port))
    except OSError:
        pass
    return services


def listening_services() -> List[Service]:
    """Ports this host exposes — TCP in LISTEN and bound UDP, from /proc/net.

    This is the host's own attack surface as the kernel sees it, with no
    connection made to anything."""
    out: List[Service] = []
    out += _listening_from("tcp", "tcp")
    out += _listening_from("tcp6", "tcp6")
    out += _listening_from("udp", "udp")
    out += _listening_from("udp6", "udp6")
    return out


# --------------------------------------------------------------------------
# self-session filter — don't capture your own control channel
# --------------------------------------------------------------------------


def host_roles(
    identity: HostIdentity,
    neighbors: Sequence[Neighbor] = (),
    gateways: Sequence[Tuple[str, str]] = (),
    resolver_ips: Sequence[str] = (),
) -> Dict[str, str]:
    """Map addresses to the role this host already knows them by.

    This is the payoff of the dossier: a live report can name an endpoint by
    what it IS to this host — the gateway, a configured DNS resolver, a
    resolved neighbour, or the host itself — instead of showing a bare IP the
    reader has to place. A pure join over facts already gathered; it sends
    nothing and opens nothing.

    Precedence is deliberate: the host's own address wins over everything (it
    is "us" however else it is configured), then gateway/resolver (combined
    when one address is both), then a known neighbour.
    """
    own = {a.lower() for a in (identity.ipv4 | identity.ipv6)}
    gw = {g.lower() for _iface, g in gateways}
    res = {r.lower() for r in resolver_ips}
    nbr = {n.ip.lower(): n for n in neighbors if not n.incomplete}

    roles: Dict[str, str] = {}
    for addr in own | gw | res | set(nbr):
        if addr in own:
            roles[addr] = "this host"
        elif addr in gw and addr in res:
            roles[addr] = "your gateway and DNS resolver"
        elif addr in gw:
            roles[addr] = "your gateway"
        elif addr in res:
            roles[addr] = "your DNS resolver"
        elif addr in nbr:
            roles[addr] = f"known neighbour (via {nbr[addr].iface})"
    return roles


def ssh_session_bpf() -> Optional[str]:
    """A capture filter that excludes the SSH session the operator is on.

    $SSH_CONNECTION is "<client-ip> <client-port> <server-ip> <server-port>",
    set by sshd for the login shell. Capturing on the interface that session
    rides records the operator's own keystrokes and the report's own scp back
    — noise at best, a feedback loop at worst. This builds the `not` clause to
    drop exactly that one connection. Returns None when not in an SSH session.
    """
    conn = os.environ.get("SSH_CONNECTION", "").split()
    if len(conn) != 4:
        return None
    client_ip, client_port, server_ip, server_port = conn
    try:
        int(client_port)
        int(server_port)
    except ValueError:
        return None
    return (f"not (host {client_ip} and host {server_ip} and "
            f"port {client_port} and port {server_port})")


# --------------------------------------------------------------------------
# rendering — the `host` command's report
# --------------------------------------------------------------------------


def _port_name(port: int) -> str:
    try:
        return socket.getservbyport(port)
    except OSError:
        return ""


def render_host(
    identity: HostIdentity,
    neighbors: Sequence[Neighbor],
    gateways: Sequence[Tuple[str, str]],
    resolver_ips: Sequence[str],
    services: Sequence[Service],
) -> str:
    """The passive host dossier: who we are, who we know, what we expose."""
    lines: List[str] = []
    lines.append(f"tid-semantiQ — host dossier  ({identity.hostname})")
    lines.append("read passively from /proc and /sys — no packet sent, no scan")
    lines.append("")

    lines.append("identity:")
    lines.append(f"  kernel      {identity.kernel or '—'}")
    if identity.iface:
        lines.append(f"  vantage     {identity.iface}"
                     + (f"  {identity.iface_ipv4}" if identity.iface_ipv4 else ""))
    v4 = sorted(a for a in identity.ipv4 if not _is_link_local(a))
    v4_ll = len(identity.ipv4) - len(v4)
    if v4 or v4_ll:
        lines.append(f"  IPv4        {', '.join(v4) or '—'}"
                     + (f"  (+{v4_ll} link-local)" if v4_ll else ""))
    v6 = sorted(a for a in identity.ipv6 if not _is_link_local(a))
    v6_ll = len(identity.ipv6) - len(v6)
    if v6 or v6_ll:
        lines.append(f"  IPv6        {', '.join(v6) or '—'}"
                     + (f"  (+{v6_ll} link-local)" if v6_ll else ""))
    lines.append(f"  MACs        {len(identity.macs)} across interfaces")
    lines.append("")

    lines.append("reaches the world through:")
    if gateways:
        for iface, gw in gateways:
            lines.append(f"  {gw}  via {iface}")
    else:
        lines.append("  no default route (no gateway configured)")
    if resolver_ips:
        lines.append(f"  DNS         {', '.join(resolver_ips)}")
    lines.append("")

    resolved = [n for n in neighbors if not n.incomplete]
    lines.append(f"neighbours already known ({len(resolved)} resolved"
                 + (f", {len(neighbors) - len(resolved)} incomplete"
                    if len(neighbors) > len(resolved) else "") + "):")
    if resolved:
        width = max(len(n.ip) for n in resolved)
        for n in sorted(resolved, key=lambda x: _ip_sort_key(x.ip)):
            lines.append(f"  {n.ip.ljust(width)}  {n.mac}  ({n.iface})")
    else:
        lines.append("  none — this host has not resolved any neighbour yet")
    lines.append("")

    lines.append(f"this host is listening on ({len(services)} socket(s)):")
    if services:
        for svc in sorted(services, key=lambda s: (s.port, s.proto)):
            name = _port_name(svc.port)
            tag = f"  {name}" if name else ""
            scope = "all interfaces" if svc.ip in ("0.0.0.0", "::") else svc.ip
            lines.append(f"  {svc.proto:5} {svc.port:<6} {scope}{tag}")
    else:
        lines.append("  nothing — no listening TCP or bound UDP socket")
    return "\n".join(lines)


def _ip_sort_key(ip: str):
    try:
        return (0, tuple(int(o) for o in ip.split(".")))
    except ValueError:
        return (1, ip)
