"""Authorization scope — what this engagement is allowed to look at.

THE TOOL ALREADY DECIDES WHO IS A PARTY to the traffic (the vantage verdict);
this decides the other half of the legal question — whether the operator was
AUTHORISED to look at it at all. An engagement scope is a short declaration,
written once by whoever owns the authorisation: the networks and hosts in
bounds, the window the work was approved for, and a reference to the paper
that approved it. The tool loads it and does two things with it.

On a LIVE capture it can narrow the capture to the scope before a packet is
recorded, by compiling the in-bounds networks into a BPF filter — so traffic
that was never authorised is never even written to disk. That is enforcement,
not advice.

On ANY analysis it classifies every address the capture touched as in or out
of scope, stamps the report with the engagement reference, and raises a
warning when the capture reached a party that was never in bounds — the
operational fact an assessor must not discover after the fact.

NOTHING HERE TOUCHES THE NETWORK. A scope is a text file and some set
membership; it reads the file and answers questions about addresses. The
format is deliberately dependency-free (no YAML): one `key: value` per line.
"""

from __future__ import annotations

import dataclasses
import ipaddress
from datetime import datetime, timezone
from typing import List, Optional, Sequence, Set, Tuple, Union

__all__ = [
    "Scope", "ScopeError", "load_scope", "parse_scope",
]

_Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


class ScopeError(ValueError):
    """A scope file that could not be understood. Loud, never silent: an
    operator who passed --scope believes the capture is bounded, and a scope
    that quietly failed to parse would be worse than no scope at all."""


def _parse_time(value: str) -> float:
    """A scope boundary time -> epoch seconds. Accepts a bare epoch, a date
    (YYYY-MM-DD, taken as UTC midnight), or an ISO datetime."""
    value = value.strip()
    try:
        return float(value)
    except ValueError:
        pass
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            dt = datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            continue
    raise ScopeError(
        f"unrecognised time {value!r} (use epoch, YYYY-MM-DD, or "
        f"YYYY-MM-DDTHH:MM:SS)")


@dataclasses.dataclass
class Scope:
    """A parsed engagement scope: what is in bounds, and when."""

    ref: str = ""
    networks: List[_Network] = dataclasses.field(default_factory=list)
    host_ips: Set[str] = dataclasses.field(default_factory=set)
    host_names: Set[str] = dataclasses.field(default_factory=set)
    not_before: Optional[float] = None
    not_after: Optional[float] = None
    note: str = ""
    source: str = ""

    # -- membership --------------------------------------------------------

    def contains_ip(self, addr: str) -> bool:
        """True if `addr` (an IP string) is inside an in-scope network or is
        an explicitly listed host IP."""
        if not addr:
            return False
        addr = addr.strip().lower()
        if addr in self.host_ips:
            return True
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            return False
        return any(ip in net for net in self.networks)

    def contains_name(self, name: str) -> bool:
        return bool(name) and name.strip().lower() in self.host_names

    def in_window(self, epoch: float) -> Optional[bool]:
        """Whether `epoch` falls in the approved window. None when no window
        was declared (so the caller can stay silent rather than assert)."""
        if self.not_before is None and self.not_after is None:
            return None
        if self.not_before is not None and epoch < self.not_before:
            return False
        if self.not_after is not None and epoch > self.not_after:
            return False
        return True

    def classify(
        self, addresses: Sequence[str]
    ) -> Tuple[List[str], List[str]]:
        """Split addresses into `(in_scope, out_of_scope)`, preserving order
        and de-duplicating. Only IP strings are judged here; a name the
        capture never resolved to an address cannot be placed on a network."""
        seen: Set[str] = set()
        in_scope: List[str] = []
        out_of_scope: List[str] = []
        for addr in addresses:
            if not addr or addr in seen:
                continue
            seen.add(addr)
            (in_scope if self.contains_ip(addr) else out_of_scope).append(addr)
        return in_scope, out_of_scope

    # -- enforcement / display --------------------------------------------

    def bpf(self) -> str:
        """A capture filter matching only the in-scope networks and host IPs,
        for narrowing a live capture before anything is recorded.

        Names are omitted deliberately: a BPF `host <name>` would make the
        capture program resolve it, which is a DNS query — a packet on the
        wire — and this layer promises not to send one. Names are still
        enforced after the fact by `classify`."""
        terms: List[str] = []
        for net in self.networks:
            terms.append(f"net {net.with_prefixlen}")
        for ip in sorted(self.host_ips):
            terms.append(f"host {ip}")
        if not terms:
            return ""
        return "(" + " or ".join(terms) + ")"

    @property
    def is_empty(self) -> bool:
        return not self.networks and not self.host_ips and not self.host_names

    def summary(self) -> str:
        bits = []
        if self.networks:
            bits.append(f"{len(self.networks)} network(s)")
        if self.host_ips:
            bits.append(f"{len(self.host_ips)} host IP(s)")
        if self.host_names:
            bits.append(f"{len(self.host_names)} host name(s)")
        scope_desc = ", ".join(bits) or "nothing in bounds"
        ref = f"{self.ref}: " if self.ref else ""
        return f"{ref}{scope_desc}"


def parse_scope(text: str, source: str = "") -> Scope:
    """Parse scope text (one `key: value` per line) into a Scope.

    Keys: `ref`, `note`, `not-before`/`not-after`, `net` (a CIDR, repeatable),
    `host` (an IP or name, repeatable). A `#` comment and blank lines are
    skipped. A bare CIDR or IP on its own line is also accepted as `net`/`host`
    so a plain list of targets works with no keys at all.
    """
    scope = Scope(source=source)
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if ":" in line and not _looks_like_bare_target(line):
            key, _, value = line.partition(":")
            key, value = key.strip().lower(), value.strip()
        else:
            key, value = _infer_key(line), line

        if key == "ref":
            scope.ref = value
        elif key == "note":
            scope.note = (scope.note + " " + value).strip()
        elif key in ("not-before", "not_before", "notbefore"):
            scope.not_before = _parse_time(value)
        elif key in ("not-after", "not_after", "notafter"):
            scope.not_after = _parse_time(value)
        elif key in ("net", "network", "cidr"):
            try:
                scope.networks.append(ipaddress.ip_network(value, strict=False))
            except ValueError as error:
                raise ScopeError(
                    f"{source or 'scope'}:{lineno}: bad network {value!r}: "
                    f"{error}") from error
        elif key == "host":
            scope._add_host(value)
        else:
            raise ScopeError(
                f"{source or 'scope'}:{lineno}: unknown directive {key!r}")
    return scope


def _looks_like_bare_target(line: str) -> bool:
    """An IPv6 address/CIDR has colons but is not a key:value line."""
    head = line.split()[0]
    try:
        ipaddress.ip_network(head, strict=False)
        return True
    except ValueError:
        try:
            ipaddress.ip_address(head)
            return True
        except ValueError:
            return False


def _infer_key(token: str) -> str:
    try:
        ipaddress.ip_network(token, strict=False)
        return "net" if "/" in token else "host"
    except ValueError:
        return "host"


def _add_host_impl(scope: Scope, value: str) -> None:
    value = value.strip().lower()
    if not value:
        return
    try:
        ipaddress.ip_address(value)
        scope.host_ips.add(value)
    except ValueError:
        scope.host_names.add(value)


# Attached as a method without cluttering the dataclass body above.
Scope._add_host = _add_host_impl  # type: ignore[attr-defined]


def load_scope(path) -> Scope:
    """Read and parse a scope file. A missing or malformed file is a loud
    error (ScopeError), never a silent empty scope."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
    except OSError as error:
        raise ScopeError(f"could not read scope file {path}: {error}") from error
    scope = parse_scope(text, source=str(path))
    if scope.is_empty:
        raise ScopeError(
            f"scope file {path} declares nothing in bounds (no net/host) — "
            f"refusing to treat an empty scope as 'everything is authorised'")
    return scope
