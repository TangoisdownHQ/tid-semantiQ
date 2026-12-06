"""Endpoint and parameter inventory.

NOT a findings report. This is reconnaissance output: what the application
actually talked to while you used it. For bug-bounty work it is often the
most useful thing the tool produces, because it comes from traffic the app
genuinely made rather than from guessing at paths — a crawler finds the links
on a page, this finds the API the client calls.

PATH TEMPLATING is what makes it readable. Raw paths produce one row per
object id:

    /v2/users/4417/orders
    /v2/users/4418/orders
    /v2/users/9902/orders

Collapsed to `/v2/users/{id}/orders`, that is one endpoint seen three times —
and the collapse itself is a finding, because a segment that varies across
requests is an object reference, and a NUMERIC one is an enumeration
candidate. The templater therefore reports what each placeholder replaced,
rather than throwing it away.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Mapping, Optional, Sequence, Set, Tuple

from core.model import Series

__all__ = ["build_inventory", "render_inventory", "template_path", "Inventory"]


# --------------------------------------------------------------------------
# path templating
# --------------------------------------------------------------------------


_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_HEX = re.compile(r"^[0-9a-f]{16,}$", re.I)
_NUMERIC = re.compile(r"^\d+$")
_ULID = re.compile(r"^[0-9A-HJKMNP-TV-Z]{26}$")
_BASE64ISH = re.compile(r"^[A-Za-z0-9_\-]{22,}$")


def template_path(path: str) -> Tuple[str, Tuple[Tuple[str, str], ...]]:
    """Collapse identifier-looking segments. Returns (template, replacements).

    Order matters: UUID and ULID before the generic opaque check, or a UUID
    gets labelled `{opaque}` and the more specific information is lost.

    `{id}` is reported separately from `{uuid}` and `{opaque}` on purpose —
    only the numeric one implies enumerability, and conflating them would
    turn every REST API into an apparent IDOR finding.
    """
    segments = path.split("/")
    out: List[str] = []
    replaced: List[Tuple[str, str]] = []

    for segment in segments:
        if not segment:
            out.append(segment)
            continue
        if _NUMERIC.match(segment):
            out.append("{id}")
            replaced.append(("{id}", segment))
        elif _UUID.match(segment):
            out.append("{uuid}")
            replaced.append(("{uuid}", segment))
        elif _ULID.match(segment):
            out.append("{ulid}")
            replaced.append(("{ulid}", segment))
        elif _HEX.match(segment):
            out.append("{hash}")
            replaced.append(("{hash}", segment))
        elif _BASE64ISH.match(segment) and not segment.isalpha():
            out.append("{opaque}")
            replaced.append(("{opaque}", segment))
        else:
            out.append(segment)

    return "/".join(out), tuple(replaced)


# --------------------------------------------------------------------------
# model
# --------------------------------------------------------------------------


@dataclass
class Endpoint:
    template: str
    methods: Set[str] = field(default_factory=set)
    query_params: Set[str] = field(default_factory=set)
    statuses: Set[str] = field(default_factory=set)
    content_types: Set[str] = field(default_factory=set)
    requests: int = 0
    #: placeholder -> the concrete values seen there
    identifiers: Dict[str, Set[str]] = field(default_factory=lambda: defaultdict(set))
    authenticated: bool = False
    anonymous: bool = False
    streams: Set[int] = field(default_factory=set)

    @property
    def enumerable(self) -> bool:
        """A numeric identifier with more than one observed value.

        One value proves nothing — every REST path has an id in it. Two or
        more adjacent values are what make enumeration plausible, and that is
        a far quieter signal than flagging `{id}` on sight.
        """
        values = self.identifiers.get("{id}", set())
        return len(values) >= 2

    @property
    def mixed_auth(self) -> bool:
        """Seen both with and without credentials — a privilege-boundary
        candidate worth probing, since the server clearly accepts both."""
        return self.authenticated and self.anonymous


@dataclass
class Host:
    name: str
    scheme: str
    endpoints: Dict[str, Endpoint] = field(default_factory=dict)
    requests: int = 0

    def endpoint(self, template: str) -> Endpoint:
        if template not in self.endpoints:
            self.endpoints[template] = Endpoint(template=template)
        return self.endpoints[template]


@dataclass
class Inventory:
    hosts: Dict[str, Host] = field(default_factory=dict)

    @property
    def endpoint_count(self) -> int:
        return sum(len(h.endpoints) for h in self.hosts.values())

    @property
    def parameter_count(self) -> int:
        return len({
            param
            for host in self.hosts.values()
            for endpoint in host.endpoints.values()
            for param in endpoint.query_params
        })

    def to_json(self) -> Mapping[str, object]:
        return {
            "hosts": [
                {
                    "host": host.name,
                    "scheme": host.scheme,
                    "requests": host.requests,
                    "endpoints": [
                        {
                            "template": e.template,
                            "methods": sorted(e.methods),
                            "query_params": sorted(e.query_params),
                            "statuses": sorted(e.statuses),
                            "content_types": sorted(e.content_types),
                            "requests": e.requests,
                            "identifiers": {
                                k: sorted(v)[:10] for k, v in e.identifiers.items()
                            },
                            "enumerable": e.enumerable,
                            "mixed_auth": e.mixed_auth,
                            "streams": sorted(e.streams),
                        }
                        for e in sorted(host.endpoints.values(), key=lambda x: x.template)
                    ],
                }
                for host in sorted(self.hosts.values(), key=lambda h: h.name)
            ],
            "endpoint_count": self.endpoint_count,
            "parameter_count": self.parameter_count,
        }


# --------------------------------------------------------------------------
# build
# --------------------------------------------------------------------------


def build_inventory(series: Sequence[Series]) -> Inventory:
    """Derive the inventory from the http observations already collected.

    Built from `Series` rather than re-reading the capture, so the inventory
    is free once the analysis has run.
    """
    inventory = Inventory()

    for one in series:
        if one.channel.domain != "http":
            continue
        host_name = one.channel.dims.get("host", "?")
        scheme = one.channel.dims.get("scheme", "https")
        host = inventory.hosts.get(host_name)
        if host is None:
            host = Host(name=host_name, scheme=scheme)
            inventory.hosts[host_name] = host

        for obs in one.observations:
            attrs = obs.attrs
            if obs.kind == "http_request":
                raw_path = str(attrs.get("path", "/"))
                template, replacements = template_path(raw_path)
                endpoint = host.endpoint(template)
                endpoint.requests += 1
                host.requests += 1
                endpoint.methods.add(str(attrs.get("method", "?")))
                endpoint.query_params.update(attrs.get("params", ()) or ())
                for placeholder, value in replacements:
                    endpoint.identifiers[placeholder].add(value)
                if attrs.get("authorization") or attrs.get("cookie"):
                    endpoint.authenticated = True
                else:
                    endpoint.anonymous = True
                if obs.locus and obs.locus.stream is not None:
                    endpoint.streams.add(obs.locus.stream)

            elif obs.kind == "http_response":
                # Responses carry the request path forward from the profile,
                # so a status lands on the endpoint that produced it rather
                # than on whatever the response frame happened to say.
                raw_path = str(attrs.get("request_path") or attrs.get("path", "/"))
                template, _ = template_path(raw_path)
                endpoint = host.endpoint(template)
                endpoint.statuses.add(str(attrs.get("status", "?")))
                ctype = str(attrs.get("content_type", ""))
                if ctype:
                    endpoint.content_types.add(ctype.split(";")[0])

    return inventory


# --------------------------------------------------------------------------
# render
# --------------------------------------------------------------------------


def render_inventory(inventory: Inventory) -> str:
    if not inventory.hosts:
        return ""

    lines: List[str] = [
        "",
        "=" * 72,
        f"INVENTORY   {len(inventory.hosts)} host(s)   "
        f"{inventory.endpoint_count} endpoint(s)   "
        f"{inventory.parameter_count} distinct parameter(s)",
        "=" * 72,
        "",
        "Observed traffic only — this is what the client actually called, not",
        "a guess at what exists. Absence here is not absence on the server.",
    ]

    for host in sorted(inventory.hosts.values(), key=lambda h: h.name):
        lines += ["", f"  {host.scheme}://{host.name}   ({host.requests} request(s))"]
        for endpoint in sorted(host.endpoints.values(), key=lambda e: e.template):
            methods = ",".join(sorted(endpoint.methods)) or "-"
            statuses = ",".join(sorted(endpoint.statuses)) or "-"
            flags = []
            if endpoint.enumerable:
                values = sorted(endpoint.identifiers["{id}"], key=_numeric_key)
                flags.append(f"ENUMERABLE {{id}} seen: {', '.join(values[:4])}")
            if endpoint.mixed_auth:
                flags.append("SEEN BOTH AUTHENTICATED AND ANONYMOUS")

            lines.append(
                f"    {methods:<12} {endpoint.template:<40} "
                f"-> {statuses}  x{endpoint.requests}"
            )
            if endpoint.query_params:
                lines.append(
                    f"      params: {', '.join(sorted(endpoint.query_params))}"
                )
            for flag in flags:
                lines.append(f"      {flag}")
            if endpoint.streams:
                filt = (
                    f"tcp.stream eq {next(iter(sorted(endpoint.streams)))}"
                    if len(endpoint.streams) == 1
                    else "tcp.stream in {" + ",".join(map(str, sorted(endpoint.streams))) + "}"
                )
                lines.append(f"      {filt}")

    return "\n".join(lines)


def _numeric_key(value: str):
    try:
        return (0, int(value))
    except ValueError:
        return (1, value)


def _sig_cell(ap) -> str:
    """'-45/-52 dBm' (strongest/mean), or '' when no signal was measured."""
    strongest, mean = ap.get("signal_dbm"), ap.get("signal_mean")
    if strongest is None:
        return ""
    return f"{strongest}/{mean} dBm" if mean is not None else f"{strongest} dBm"


def _ssid_cell(ssid, width: int = 30) -> str:
    text = ssid if ssid else "<no SSID tag>"
    return (text[: width - 1] + "…") if len(text) > width else text


def _mac_vendor(enricher, mac: str):
    """Vendor for a MAC when an OUI dataset is loaded, else None. A randomised
    or multicast MAC resolves to None and is left unlabelled — honest about a
    device that is deliberately not identifying its hardware."""
    if enricher is not None and getattr(enricher, "loaded", False) and mac:
        return enricher.lookup_mac(mac)
    return None


def focus_wireless(wireless, ssid=None, bssid=None):
    """Narrow the AP-centric wireless views to one SSID or BSSID.

    Reduces the access-point-keyed structures (the AP table, open networks,
    shared SSIDs, associations, handshakes) to those matching an SSID
    substring or an exact BSSID, so an operator can zoom to one network. The
    capture-wide summary, channels, probes and deauths are left whole — they
    describe the air, not one AP — and a note records what the focus was.
    Returns the original object unchanged when no filter is given.
    """
    if not wireless or (not ssid and not bssid):
        return wireless
    aps = wireless.get("aps") or {}
    want_bssid = bssid.lower() if bssid else None
    want_ssid = ssid.lower() if ssid else None

    def matches(b, ap):
        if want_bssid and b.lower() == want_bssid:
            return True
        name = (ap.get("ssid") or "")
        return bool(want_ssid and want_ssid in name.lower())

    keep = {b for b, ap in aps.items() if matches(b, ap)}
    w = dict(wireless)
    w["aps"] = {b: ap for b, ap in aps.items() if b in keep}
    w["open_networks"] = [b for b in (wireless.get("open_networks") or [])
                          if b in keep]
    w["multi_bssid"] = [m for m in (wireless.get("multi_bssid") or [])
                        if not want_ssid or want_ssid in m["ssid"].lower()]
    w["handshakes"] = [h for h in (wireless.get("handshakes") or [])
                       if h["bssid"] in keep or h["bssid"].lower() == want_bssid]
    assoc = dict(wireless.get("associations") or {})
    assoc["top_aps"] = [a for a in (assoc.get("top_aps") or [])
                        if a["bssid"] in keep
                        or a["bssid"].lower() == want_bssid]
    w["associations"] = assoc
    w["_focus"] = {"ssid": ssid, "bssid": bssid, "matched": len(w["aps"])}
    return w


def render_wireless_inventory(wireless, enricher=None) -> str:
    """The COMPLETE 802.11 picture — every access point and open network with
    its associated facts, not the top-N the narration prints.

    The narration is a briefing: it shows the strongest few of each kind and
    rolls the rest into counts. This is the full enumeration an operator maps
    coverage or hunts a specific BSSID from — the Wi-Fi parallel to the host
    inventory above. When an OUI dataset is loaded (--enrich-oui) each BSSID
    and sending station is named by its hardware vendor. Suppressed by
    --no-inventory with the rest of it; the even-larger per-client probe list
    stays in --json, which holds everything this does and more.
    """
    wifi = wireless or {}
    aps = wifi.get("aps") or {}
    if not aps and not wifi.get("open_networks"):
        return ""

    s = wifi.get("summary") or {}
    lines: List[str] = [
        "",
        "=" * 72,
        f"WIRELESS INVENTORY   {len(aps)} access point(s)   "
        f"{s.get('open', 0)} open   {s.get('clients', 0)} probing client(s)",
        "=" * 72,
        "",
        "Every access point seen in the air, by beacon volume. Read from clear-",
        "text management frames only; no payload was decrypted. SECURITY marked",
        "'!' has PMF off (open to the deauth flood). CLI = associated stations.",
        "The full probing-client list is in --json.",
        "",
        f"  {'BSSID':<18} {'SSID':<22} {'SECURITY':<14} {'BAND/CH':<10} "
        f"{'SIGNAL':<11} {'CLI':>4} {'VENDOR':<18} {'BEACONS':>9}",
        f"  {'-' * 18} {'-' * 22} {'-' * 14} {'-' * 10} {'-' * 11} {'-' * 4} "
        f"{'-' * 18} {'-' * 9}",
    ]
    for bssid, ap in sorted(aps.items(), key=lambda kv: -kv[1].get("beacons", 0)):
        band = ap.get("band") or ""
        ch = ap.get("channel")
        bandch = f"{band}/{ch}" if band and ch else (band or "")
        vendor = (_mac_vendor(enricher, bssid) or "")[:18]
        security = ap.get("security") or ""
        if security not in ("", "open", "WEP") and ap.get("pmf") == "off":
            security += "!"                 # PMF off: deauth-vulnerable
        cli = ap.get("clients") or 0
        lines.append(
            f"  {bssid:<18} {_ssid_cell(ap.get('ssid'), 22):<22} "
            f"{security:<14} {bandch:<10} {_sig_cell(ap):<11} "
            f"{(cli or ''):>4} {vendor:<18} {ap.get('beacons', 0):>9,}"
        )

    open_nets = wifi.get("open_networks") or []
    if open_nets:
        lines += ["", f"  OPEN NETWORKS — {len(open_nets)} with no encryption "
                  "(payload in the clear above them):"]
        for bssid in open_nets:
            ap = aps.get(bssid) or {}
            band = ap.get("band") or ""
            ch = ap.get("channel")
            bandch = f"{band}/{ch}" if band and ch else (band or "?")
            vendor = _mac_vendor(enricher, bssid)
            vtag = f", {vendor}" if vendor else ""
            lines.append(
                f"     {bssid}  {_ssid_cell(ap.get('ssid'))}  "
                f"({bandch}, {_sig_cell(ap) or 'no signal'}, "
                f"{ap.get('beacons', 0):,} beacon(s){vtag})"
            )

    multi = wifi.get("multi_bssid") or []
    if multi:
        twins = sum(1 for m in multi if m.get("suspicious"))
        lines += ["", f"  SHARED SSIDs — {len(multi)} name(s) from 2+ BSSIDs "
                  f"(mesh/band-steering; {twins} evil-twin lead(s)):"]
        for m in multi:
            if m.get("suspicious"):
                tag = "  ← TWIN LEAD: " + ("/".join(m.get("securities") or [])
                                           or "mixed encryption")
            else:
                tag = "  (has an OPEN BSSID)" if m.get("open") else ""
            lines.append(f"     {m['bssids']:>3} APs  {m['ssid']}{tag}")

    assoc = wifi.get("associations") or {}
    top_aps = assoc.get("top_aps") or []
    if top_aps:
        lines += ["", f"  ASSOCIATIONS — {assoc.get('stations', 0)} station(s) "
                  f"on {assoc.get('aps_with_clients', 0)} AP(s), from data-frame "
                  "addressing:"]
        for a in top_aps:
            name = a.get("ssid") or "<hidden/unknown>"
            vendor = _mac_vendor(enricher, a["bssid"])
            vtag = f"  [{vendor}]" if vendor else ""
            lines.append(f"     {a['clients']:>4} clients  {a['bssid']}{vtag}  "
                         f"{name}")

    channels = wifi.get("channels") or []
    if channels:
        lines += ["", f"  CHANNELS — {len(channels)} in use, by beacon volume:"]
        for c in channels:
            lines.append(f"     {c['band']:<7} ch {c['channel']:<4}  "
                         f"{c['aps']:>3} AP(s)  {c['beacons']:>10,} beacon(s)")

    sources = (wifi.get("deauths") or {}).get("sources") or []
    if sources:
        flooders = sum(1 for src in sources if src.get("flood"))
        lines += ["", f"  DEAUTH SOURCES — {len(sources)} station(s) sending, "
                  f"{flooders} flagged a flood:"]
        for src in sources:
            flag = "  ← flood" if src.get("flood") else ""
            vendor = _mac_vendor(enricher, src["src"])
            vtag = f"  [{vendor}]" if vendor else ""
            lines.append(f"     {src['count']:>9,}  {src['src']}{vtag}  → "
                         f"{src['targets']} target(s){flag}")

    return "\n".join(lines)
