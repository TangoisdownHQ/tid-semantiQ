"""Live capture from an interface, via dumpcap.

THE TOOL NEVER NEEDS ROOT, and that is the central design decision rather
than a convenience. Capturing packets requires CAP_NET_RAW; this process
does not take it. Instead it runs `dumpcap`, which ships with that
capability already granted and whose entire job is to hold it safely — it
is a few thousand lines written to be run privileged, as against this
codebase, which is tens of thousands written on the assumption that it is
not. Running an analyser as root so it can also parse adversarial input is
the wrong way round.

So the privilege boundary sits at a pipe: dumpcap reads the interface and
writes a pcap stream to stdout, and everything here is ordinary user code
reading bytes. The same arrangement works unchanged with `tcpdump`, or with
the operator running dumpcap themselves and piping it in.

LIVE CAPTURE IS LEGALLY DIFFERENT FROM READING A FILE, which is why this
module asks for an interface explicitly and will not guess one. A loopback
capture sees only this machine talking to itself. A capture on a physical
interface sees whatever that segment carries, which on a shared network
reaches other people's communications and is governed by different rules in
most jurisdictions. The tool cannot judge authorisation; it can refuse to
make the choice silently, so the interface is always named by the operator.

EVERY PARSER IS REUSED. `LiveSource` subclasses `PcapSource` and overrides
only where frames come from, so TCP flow tracking, TLS record shape,
certificates, native HTTP, DNS, ICMP and connection outcomes all behave
identically live and from a file. There is no second implementation to drift.
"""

from __future__ import annotations

import dataclasses
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from typing import Iterator, List, Optional, Sequence, Tuple

from capture.pcap import PcapSource
from capture.pcapfile import read_stream

__all__ = ["LiveSource", "CaptureUnavailable", "available_tools",
           "list_interfaces", "Interface", "inventory_interfaces",
           "capture_readiness", "render_interfaces", "choose_capture_interface",
           "capture_advice", "diff_interfaces"]


class CaptureUnavailable(RuntimeError):
    """No usable capture program, or it refused. Carries the fix."""


#: Preference order. dumpcap first because it is the one designed to hold
#: the capability: it drops privileges, has no dissectors, and writes a
#: stream and nothing else.
_TOOLS = ("dumpcap", "tcpdump")


def available_tools() -> List[str]:
    return [name for name in _TOOLS if shutil.which(name)]


def list_interfaces() -> List[str]:
    """Interfaces the system reports, for an error message that helps.

    `/sys/class/net` is the fast, clean source and is used where it exists
    (Linux). Elsewhere — Windows, macOS — there is no such directory, so the
    capture tool's own `-D` listing is parsed instead, which also gives a
    Windows user the device names dumpcap expects.
    """
    try:
        names = sorted(os.listdir("/sys/class/net"))
        if names:
            return names
    except OSError:
        pass
    return _interfaces_via_tool()


def _interfaces_via_tool() -> List[str]:
    """Interface names from `dumpcap -D` / `tcpdump -D`, best-effort.

    Used only to make an error message helpful, never to hard-reject, so a
    parse that misses a device simply yields a shorter hint rather than a
    false "no such interface".
    """
    tool = (available_tools() or [None])[0]
    if tool is None:
        return []
    try:
        result = subprocess.run([tool, "-D"], capture_output=True,
                                text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return []
    names = []
    for line in result.stdout.splitlines():
        # dumpcap: "1. eth0" / "1. \Device\NPF_{...} (Ethernet)"
        # tcpdump: "1.eth0 [Up, Running]"
        match = re.match(r"\s*\d+[.)]?\s*(\S+)", line)
        if match:
            names.append(match.group(1))
    return names


# --------------------------------------------------------------------------
# Reading the host's interfaces — the "what can I capture on" report.
#
# THIS IS THE QUIETEST THING THE TOOL DOES, DELIBERATELY. An interface report
# must put nothing on the wire: it reads what the kernel already keeps in
# `/sys/class/net` — names, link state, MAC, counters — which costs no frame
# and touches no segment. The optional `dumpcap -D` probe opens each device
# through libpcap to confirm the capture program can see it; that still
# transmits nothing, but it is a step louder than a sysfs read, so it is the
# one part a caller can switch off (`probe=False`) when even opening a device
# is more than they want. Nothing here captures, and nothing needs root.
# --------------------------------------------------------------------------

#: `/sys/class/net/<iface>/type` is an ARPHRD_* constant. Only the handful
#: worth naming in a report are mapped; anything else is shown by number so
#: an unusual link type is reported rather than silently called "other".
_ARPHRD = {
    1: "ethernet", 772: "loopback", 512: "ppp",
    801: "wireless", 802: "wireless", 803: "wireless",
    768: "tunnel", 769: "tunnel", 776: "tunnel", 823: "tunnel",
    65534: "tunnel",
}

#: IFF_* bits read from `/sys/class/net/<iface>/flags` (a hex string).
_IFF_UP = 0x1
_IFF_LOOPBACK = 0x8
_IFF_PROMISC = 0x100

_SYS_NET = "/sys/class/net"


@dataclasses.dataclass
class Interface:
    """One interface as the kernel describes it, read passively from sysfs.

    Every field comes from a file under `/sys/class/net/<name>/`; none of it
    requires opening the device or sending a frame. `offered` is the one
    exception — it is set from the capture program's `-D` listing when the
    probe ran, and left False otherwise.
    """

    name: str
    kind: str                      # ethernet|loopback|wireless|tunnel|bridge|ppp|other
    operstate: str                 # the kernel's word: up|down|unknown|dormant|...
    is_up: bool                    # IFF_UP — administratively up
    carrier: Optional[bool]        # link beat present; None when down/unknowable
    mac: str
    mtu: Optional[int]
    is_wireless: bool
    is_monitor: bool               # 802.11 in radiotap/prism (monitor) mode
    is_loopback: bool
    is_physical: bool              # backed by real hardware (has a /sys device link)
    promisc: bool                  # already in promiscuous mode (someone is capturing)
    rx_bytes: Optional[int]
    tx_bytes: Optional[int]
    rx_packets: Optional[int]
    tx_packets: Optional[int]
    arphrd: Optional[int]
    offered: bool = False          # listed by dumpcap/tcpdump -D (probe only)

    @property
    def state(self) -> str:
        """A single word for the table: the kernel's operstate, but 'up' when
        it reports the uninformative 'unknown' on an up interface (loopback
        and many virtual devices never track a carrier, so sit at unknown)."""
        if self.operstate and self.operstate not in ("unknown", ""):
            return self.operstate
        return "up" if self.is_up else "down"


def _sys_read(name: str, attr: str) -> Optional[str]:
    """One sysfs attribute as text, or None. Reading some attributes (e.g.
    `carrier` on a down interface) raises EINVAL; that is an answer, not an
    error, so it comes back as None rather than propagating."""
    try:
        with open(os.path.join(_SYS_NET, name, attr), "r") as handle:
            return handle.read().strip()
    except OSError:
        return None


def _sys_int(name: str, attr: str) -> Optional[int]:
    raw = _sys_read(name, attr)
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def _describe_one(name: str, offered: set) -> Interface:
    arphrd = _sys_int(name, "type")
    flags_raw = _sys_read(name, "flags")
    try:
        flags = int(flags_raw, 16) if flags_raw else 0
    except ValueError:
        flags = 0

    carrier_raw = _sys_read(name, "carrier")
    carrier: Optional[bool] = None
    if carrier_raw == "1":
        carrier = True
    elif carrier_raw == "0":
        carrier = False

    is_monitor = arphrd in (802, 803)
    is_wireless = (
        arphrd in (801, 802, 803)
        or os.path.exists(os.path.join(_SYS_NET, name, "phy80211"))
        or os.path.isdir(os.path.join(_SYS_NET, name, "wireless"))
    )
    is_loopback = bool(flags & _IFF_LOOPBACK) or arphrd == 772 or name == "lo"
    # A real NIC (ethernet or Wi-Fi) has a `device` symlink to its PCI/USB
    # device; veth pairs, bridges, VM taps, tunnels and loopback do not. That
    # one link is what separates "capture here to see the wire" from the
    # virtual plumbing that only matters if you already know you want it.
    is_physical = os.path.exists(os.path.join(_SYS_NET, name, "device"))

    if is_loopback:
        kind = "loopback"
    elif os.path.isdir(os.path.join(_SYS_NET, name, "bridge")):
        kind = "bridge"
    elif is_wireless:
        kind = "wireless"
    else:
        kind = _ARPHRD.get(arphrd, "other" if arphrd is None else f"arphrd-{arphrd}")

    return Interface(
        name=name,
        kind=kind,
        operstate=_sys_read(name, "operstate") or "",
        is_up=bool(flags & _IFF_UP),
        carrier=carrier,
        mac=_sys_read(name, "address") or "",
        mtu=_sys_int(name, "mtu"),
        is_wireless=is_wireless,
        is_monitor=is_monitor,
        is_loopback=is_loopback,
        is_physical=is_physical,
        promisc=bool(flags & _IFF_PROMISC),
        rx_bytes=_sys_int(name, "statistics/rx_bytes"),
        tx_bytes=_sys_int(name, "statistics/tx_bytes"),
        rx_packets=_sys_int(name, "statistics/rx_packets"),
        tx_packets=_sys_int(name, "statistics/tx_packets"),
        arphrd=arphrd,
        offered=name in offered,
    )


def inventory_interfaces(probe: bool = True) -> Tuple[List[Interface], List[str]]:
    """Read every interface the kernel knows about, passively.

    Returns `(interfaces, capture_tool_only)`. The first is built entirely
    from `/sys/class/net`; the second lists names the capture program's `-D`
    probe offered that are NOT sysfs devices — the pseudo-interfaces like
    `any`, `nflog` or `bluetooth0`, and on a non-Linux host (no sysfs) every
    device, since there the probe is the only source of names.

    With `probe=False` nothing is executed at all: no subprocess, no device
    open. That is the maximally quiet mode — pure sysfs.
    """
    try:
        names = sorted(os.listdir(_SYS_NET))
    except OSError:
        names = []

    probe_names: List[str] = []
    if probe:
        probe_names = _interfaces_via_tool()
    offered = set(probe_names)

    interfaces = [_describe_one(name, offered) for name in names]
    known = set(names)
    extras = [n for n in probe_names if n not in known]
    return interfaces, extras


def capture_readiness() -> Tuple[List[str], str]:
    """`(tools, note)` — which capture programs are present, and a one-line
    word on whether this user can use them without root.

    The note mirrors `_permission_note`'s logic but is returned rather than
    printed, so the interface report can place it where it belongs."""
    tools = available_tools()
    note = ""
    if os.name != "posix" or not shutil.which("dumpcap"):
        return tools, note
    try:
        import grp

        members = set(grp.getgrnam("wireshark").gr_mem)
    except (KeyError, ImportError):
        return tools, note
    user = os.environ.get("USER") or ""
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        note = "running as root — capture works, though the tool never requires it"
    elif user and user in members:
        note = f"{user} is in the 'wireshark' group — capture works without root"
    elif user:
        note = (f"{user} is not in the 'wireshark' group; if capture is refused, "
                f"add it (usermod -aG wireshark {user}) then log out and back in")
    return tools, note


def _human_bytes(n: Optional[int]) -> str:
    if n is None:
        return "—"
    value = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if value < 1024 or unit == "PB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} PB"


def render_interfaces(
    interfaces: Sequence["Interface"],
    extras: Sequence[str],
    probed: bool = True,
    host: Optional[str] = None,
) -> str:
    """The human report: a table of what is here, then what to run next.

    Pure formatting over the passively-gathered facts — it opens nothing and
    sends nothing. The recommendation at the end names loopback as the safe
    default and repeats, per interface, the authorisation point the tool
    makes everywhere: a physical segment carries other people's traffic.
    """
    tools, note = capture_readiness()
    host = host or (os.uname().nodename if hasattr(os, "uname") else "")

    lines: List[str] = []
    title = "tid-semantiQ — interfaces"
    if host:
        title += f"  (host: {host})"
    lines.append(title)
    source = "read passively from /sys/class/net"
    source += (", with a dumpcap/tcpdump -D probe (opens devices, sends nothing)"
               if probed else "; no -D probe (sysfs only — the quietest mode)")
    lines.append(source)
    lines.append("")

    if tools:
        shown = ", ".join(tools)
        lines.append(f"capture tool:  {shown} "
                     f"({'dumpcap preferred' if 'dumpcap' in tools else 'tcpdump'})")
    else:
        lines.append("capture tool:  none found — "
                     + _no_tool_message().split(". ", 1)[0].lower())
    if note:
        lines.append(f"privilege:     {note}")
    lines.append("")

    if interfaces:
        rows = [("NAME", "STATE", "TYPE", "LINK", "MAC", "MTU",
                 "RX", "TX", "CAP")]
        for itf in interfaces:
            if not probed:
                cap = "?"
            else:
                cap = "yes" if itf.offered else "no"
            link = "—" if itf.carrier is None else ("yes" if itf.carrier else "no")
            kind = itf.kind + ("*" if itf.is_monitor else "")
            rows.append((
                itf.name,
                itf.state + (" promisc" if itf.promisc else ""),
                kind,
                link,
                itf.mac or "—",
                str(itf.mtu) if itf.mtu is not None else "—",
                _human_bytes(itf.rx_bytes),
                _human_bytes(itf.tx_bytes),
                cap,
            ))
        widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
        for r in rows:
            lines.append("  ".join(cell.ljust(widths[i])
                                   for i, cell in enumerate(r)).rstrip())
        if any(i.is_monitor for i in interfaces):
            lines.append("")
            lines.append("  * monitor mode (802.11 radiotap) — captures raw "
                         "third-party Wi-Fi; different law applies, and the tool "
                         "reads such captures from a file, not live.")
    else:
        lines.append("no interfaces found under /sys/class/net "
                     "(not Linux, or none present).")

    if extras:
        lines.append("")
        lines.append("offered by the capture tool but not a /sys device "
                     "(pseudo-interfaces): " + ", ".join(extras))

    # ---- what to run next -------------------------------------------------
    lines.append("")
    lines.append("next:")
    if not tools:
        lines.append("  install a capture program first — " + _no_tool_message())
        return "\n".join(lines)

    loopbacks = [i for i in interfaces if i.is_loopback]
    up_others = [
        i for i in interfaces
        if not i.is_loopback and i.is_up and not i.is_monitor
        and i.carrier is not False
    ]
    # Physical NICs are what an operator almost always means; the veth/bridge/
    # tap plumbing is up too but is noise unless specifically wanted. Rank the
    # real NICs by traffic so the busiest (the live link) comes first, cap the
    # spelled-out commands, and collapse the rest to a count.
    physical = sorted(
        (i for i in up_others if i.is_physical),
        key=lambda i: (i.rx_bytes or 0) + (i.tx_bytes or 0), reverse=True)
    virtual = [i for i in up_others if not i.is_physical]

    if loopbacks:
        lo = loopbacks[0].name
        lines.append(f"  {lo}  — this host talking to itself only, the safe default:")
        lines.append(f"        python3 semantiq.py live {lo} --duration 30")

    for itf in physical[:3]:
        kind = "Wi-Fi" if itf.is_wireless else "physical"
        lines.append(f"  {itf.name}  — {kind} NIC carrying traffic; on a shared "
                     f"segment this reaches other people's communications, so "
                     f"capture only where you are authorised:")
        advice = capture_advice(itf)
        if advice:
            lines.append(f"        ({'; '.join(advice)})")
        lines.append(f"        python3 semantiq.py live {itf.name} --duration 30")

    leftover = len(physical[3:]) + len(virtual)
    if leftover:
        lines.append(f"  ({leftover} more interface{'s' if leftover != 1 else ''} "
                     f"up — bridges, veth pairs and VM taps; name any one "
                     f"explicitly to capture it, e.g. "
                     f"python3 semantiq.py live {virtual[0].name if virtual else physical[3].name} "
                     f"--duration 30)")
    if not loopbacks and not up_others:
        lines.append("  no interface is both up and non-loopback; bring one up, "
                     "or capture on loopback once there is local traffic.")
    return "\n".join(lines)


def choose_capture_interface(
        interfaces: Sequence["Interface"]) -> Optional["Interface"]:
    """The interface `live auto` proposes: the busiest physical NIC that is up
    and has a carrier, else any up non-loopback interface, else loopback.

    A ranking, not a decision — the caller still has the operator confirm it,
    because which interface is lawful to capture on is not the tool's call."""
    up = [i for i in interfaces
          if i.is_up and not i.is_monitor and i.carrier is not False]
    physical = sorted(
        (i for i in up if i.is_physical and not i.is_loopback),
        key=lambda i: (i.rx_bytes or 0) + (i.tx_bytes or 0), reverse=True)
    if physical:
        return physical[0]
    others = [i for i in up if not i.is_loopback]
    if others:
        return others[0]
    loop = [i for i in interfaces if i.is_loopback]
    return loop[0] if loop else None


def capture_advice(itf: "Interface") -> List[str]:
    """Readiness notes for capturing on one interface — link speed and the
    snaplen/tier it implies, and the monitor-mode caveat for Wi-Fi. Read from
    sysfs, so it costs nothing and opens nothing."""
    notes: List[str] = []
    speed = _sys_int(itf.name, "speed")        # Mb/s; -1 or absent when down
    if speed and speed > 0:
        notes.append(f"link {speed:,} Mb/s")
        if speed >= 10_000:
            notes.append("10G+ — prefer the eBPF 'monitor' tier, or a short "
                         "--snaplen, so per-packet capture keeps up")
    if itf.is_wireless:
        notes.append("Wi-Fi: live capture sees only this host's own traffic; "
                     "monitor-mode 802.11 is read from a file, not live")
    if itf.promisc:
        notes.append("already in promiscuous mode — something is capturing here")
    return notes


def diff_interfaces(
        old: Sequence["Interface"],
        new: Sequence["Interface"]) -> List[str]:
    """Human change events between two interface snapshots — the engine of
    `interfaces --watch`.

    The security-relevant transitions are called out by name: an interface
    entering promiscuous or monitor mode is what "someone started sniffing
    here" looks like from sysfs, with no packet needed to see it."""
    old_map = {i.name: i for i in old}
    new_map = {i.name: i for i in new}
    events: List[str] = []

    for name in sorted(new_map.keys() - old_map.keys()):
        i = new_map[name]
        extra = ", MONITOR MODE" if i.is_monitor else ""
        events.append(f"+ {name} appeared ({i.kind}{extra})")
    for name in sorted(old_map.keys() - new_map.keys()):
        events.append(f"- {name} removed")
    for name in sorted(old_map.keys() & new_map.keys()):
        o, n = old_map[name], new_map[name]
        if o.promisc != n.promisc:
            events.append(f"~ {name} promiscuous mode "
                          + ("ON — something started capturing here"
                             if n.promisc else "off"))
        if o.is_monitor != n.is_monitor:
            events.append(f"~ {name} "
                          + ("ENTERED monitor mode" if n.is_monitor
                             else "left monitor mode"))
        if o.carrier != n.carrier:
            where = ("up" if n.carrier else
                     "down" if n.carrier is False else "unknown")
            events.append(f"~ {name} carrier {where}")
        if o.is_up != n.is_up:
            events.append(f"~ {name} {'up' if n.is_up else 'down'}")
    return events


class LiveSource(PcapSource):
    """Observations from a live interface.

    `duration` and `max_frames` both exist because a live capture otherwise
    never ends, and an analysis that never produces output is not an
    analysis. Either bound is enough; with neither, it runs until
    interrupted and reports what it saw.
    """

    def __init__(
        self,
        iface: str,
        burst_gap_s: float = 0.050,
        retain_payloads: bool = False,
        parse_http: bool = True,
        bpf: str = "",
        snaplen: int = 262_144,
        duration: Optional[float] = None,
        max_frames: Optional[int] = None,
        tool: Optional[str] = None,
    ):
        # The parent keys several things off a path. A live capture has none,
        # so the interface name stands in — it is what a Locus should say the
        # observation came from.
        super().__init__(
            path=f"live:{iface}",
            burst_gap_s=burst_gap_s,
            retain_payloads=retain_payloads,
            parse_http=parse_http,
        )
        self.iface = iface
        self.bpf = bpf
        self.snaplen = snaplen
        self.duration = duration
        self.max_frames = max_frames
        self.tool = tool
        self._process: Optional[subprocess.Popen] = None
        self.started: Optional[float] = None
        self.stopped_because = ""

    # -- the capture program -----------------------------------------------

    def _command(self) -> List[str]:
        tool = self.tool or (available_tools() or [None])[0]
        if tool is None:
            raise CaptureUnavailable(_no_tool_message())
        if tool == "dumpcap":
            # -P forces classic pcap on stdout. -q silences the packet
            # counter, which would otherwise interleave with the report.
            command = ["dumpcap", "-i", self.iface, "-w", "-", "-P", "-q",
                       "-s", str(self.snaplen)]
            if self.duration:
                # Let dumpcap own the clock as well: if this process is
                # blocked reading, an internal timer would not fire until
                # the next frame arrived, which on a quiet interface could
                # be never.
                command += ["-a", f"duration:{int(self.duration)}"]
            if self.bpf:
                command += ["-f", self.bpf]
            return command

        command = ["tcpdump", "-i", self.iface, "-w", "-", "-U",
                   "-s", str(self.snaplen)]
        if self.bpf:
            command += [self.bpf]
        return command

    @staticmethod
    def _isolation_kwargs() -> dict:
        """Put the capture child in its own process group so Ctrl-C reaches
        this process and the child is stopped deliberately, not raced.

        The mechanism is platform-specific: POSIX does it with a new session
        (setsid, via start_new_session); Windows has no setsid, so it uses
        the CREATE_NEW_PROCESS_GROUP creation flag instead. Passing
        start_new_session on Windows would be silently ignored, leaving no
        isolation at all — hence the split."""
        if os.name == "nt":
            # getattr because the constant only exists on a Windows
            # interpreter; defined-away to 0 elsewhere so the branch is
            # inspectable without crashing a non-Windows Python.
            return {"creationflags":
                    getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)}
        return {"start_new_session": True}

    def start(self) -> None:
        command = self._command()
        try:
            self._process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                **self._isolation_kwargs(),
            )
        except (OSError, FileNotFoundError) as error:
            raise CaptureUnavailable(
                f"could not start {command[0]}: {error}"
            ) from error
        self.started = time.time()

    def stop(self) -> None:
        """Ask the capture to finish, then insist.

        SIGTERM first so dumpcap flushes what it has: killing it outright
        can truncate the last frame, and a half-written frame is a parse
        error reported as a corrupt capture.
        """
        process = self._process
        if process is None or process.poll() is not None:
            return
        try:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
        except (OSError, ProcessLookupError):
            pass

    def _stderr(self) -> str:
        process = self._process
        if process is None or process.stderr is None:
            return ""
        try:
            return process.stderr.read().decode("utf-8", "replace").strip()
        except OSError:
            return ""

    # -- frames ------------------------------------------------------------

    def _raw_frames(self) -> Iterator[Tuple[int, float, int, bytes]]:
        """Frames straight off the capture program, unbounded.

        Split from `frames` so that the stop conditions are applied to ANY
        frame source. With the bounds written inline, a subclass or a test
        substituting a different source silently lost them — which is how
        `--frames` came to be ignored by everything except the real pipe.
        """
        if self._process is None:
            self.start()
        process = self._process
        assert process is not None and process.stdout is not None
        yield from read_stream(process.stdout)

    def frames(self) -> Iterator[Tuple[int, float, int, bytes]]:
        """Stream frames until a bound is hit, the capture ends, or Ctrl-C.

        A KeyboardInterrupt is caught rather than propagated: the operator
        pressing Ctrl-C means "stop capturing and tell me what you saw", not
        "discard the last few minutes". Everything already parsed is still
        reported, and `stopped_because` records why it ended.
        """
        if self.started is None:
            self.started = time.time()
        deadline = (self.started + self.duration) if self.duration else None
        count = 0

        try:
            for frame_no, ts, linktype, frame in self._raw_frames():
                yield frame_no, ts, linktype, frame
                count += 1
                if self.max_frames and count >= self.max_frames:
                    self.stopped_because = f"reached --frames {self.max_frames}"
                    break
                # Checked against the wall clock, not the frame timestamp:
                # the bound the operator asked for is real elapsed time, and
                # on a quiet interface those diverge.
                if deadline and time.time() >= deadline:
                    self.stopped_because = f"reached --duration {self.duration:g}s"
                    break
        except KeyboardInterrupt:
            self.stopped_because = "interrupted"
        except (OSError, ValueError) as error:
            self.stopped_because = f"capture stream ended: {error}"
        finally:
            self.stop()

        process = self._process
        if not self.stopped_because and process is not None:
            # The child exited on its own. If it failed, its stderr is the
            # only thing that explains why — a silent zero-frame capture is
            # indistinguishable from an idle interface otherwise.
            returncode = process.poll()
            message = self._stderr()
            if returncode not in (0, None) or (count == 0 and message):
                raise CaptureUnavailable(
                    f"{self._command()[0]} exited {returncode}"
                    + (f": {message}" if message else "")
                )
            self.stopped_because = "capture ended"

    # -- reporting ---------------------------------------------------------

    def describe(self) -> str:
        elapsed = (time.time() - self.started) if self.started else 0.0
        return (
            f"live capture on {self.iface}"
            + (f", filter {self.bpf!r}" if self.bpf else "")
            + f" — {elapsed:.1f}s elapsed, {self.stats['frames']:,} frames"
            + (f" ({self.stopped_because})" if self.stopped_because else "")
        )


def preflight(iface: str) -> None:
    """Fail early and usefully on the things that go wrong first.

    A bad interface name and a missing capability both surface from
    dumpcap as a nonzero exit several seconds later, by which point the
    cause is buried. Both are cheap to check up front.
    """
    interfaces = list_interfaces()
    # A bare integer is a valid interface selector for dumpcap/tcpdump (and
    # the usual way to name one on Windows), so never reject a digit even
    # when it is not in the parsed name list.
    if interfaces and iface not in interfaces and not iface.isdigit():
        raise CaptureUnavailable(
            f"no interface named {iface!r}. Available: "
            + ", ".join(interfaces)
        )
    if not available_tools():
        raise CaptureUnavailable(_no_tool_message())
    _permission_note()


def _no_tool_message() -> str:
    """Platform-specific guidance for a missing capture program."""
    if os.name == "nt":
        return (
            "no capture program found. Install Wireshark for Windows, which "
            "provides dumpcap.exe (and the Npcap driver capture needs), and "
            "make sure its folder is on PATH. This tool does not capture "
            "directly."
        )
    return (
        "no capture program found. Install wireshark-cli (for dumpcap) or "
        "tcpdump. This tool does not capture directly and does not run as root."
    )


def _permission_note() -> None:
    """Warn about the thing that most often blocks capture, per platform.

    The POSIX path is the 'wireshark' group that grants dumpcap its
    capability; `grp` and `geteuid` live only there, so the whole block is
    guarded to POSIX and Windows gets the Npcap note instead.
    """
    if os.name != "posix":
        if os.name == "nt" and shutil.which("dumpcap"):
            print(
                "note: live capture on Windows needs the Npcap driver "
                "(installed with Wireshark). If capture fails with a "
                "permissions error, reinstall Npcap with 'Support raw "
                "802.11' / admin as needed.",
                file=sys.stderr,
            )
        return
    if not shutil.which("dumpcap"):
        return
    # Capture needs CAP_NET_RAW, which dumpcap normally carries. Where it does
    # not, the failure is a permissions error that reads like a bug, so say
    # what to do about it instead.
    import grp

    try:
        members = set(grp.getgrnam("wireshark").gr_mem)
    except KeyError:
        return
    user = os.environ.get("USER") or ""
    if user and user not in members and os.geteuid() != 0:
        # Not fatal — the capability may be granted some other way.
        print(
            f"note: {user} is not in the 'wireshark' group; if capture "
            f"fails, that is why (usermod -aG wireshark {user}, then "
            f"log out and back in)",
            file=sys.stderr,
        )
