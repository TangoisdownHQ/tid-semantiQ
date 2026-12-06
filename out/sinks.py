"""Output sinks: json, wireshark, soc.

This module is the whole reason tid-semantiQ is a standalone tool rather than
a module of any particular SOC. The engine is stateless and a SOC is one sink
among several — so `semantiq read foo.pcap` works on a laptop in a hotel room
with no database, no dashboard and no auth, and the same findings ship into
a collector with `--out soc`. No SOC is ever a dependency.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Mapping, Sequence

from core.model import Evidence, Finding, Severity

__all__ = ["write_json", "write_wireshark", "ship_to_soc", "soc_event",
           "write_wifi_csv"]


def write_wifi_csv(path: Path, wireless, enricher=None) -> int:
    """The full access-point table as CSV, one row per BSSID.

    Everything the WIRELESS INVENTORY shows, in a form a spreadsheet or a
    follow-on script can sort and filter: SSID, security, PMF, band/channel,
    signal, client count, WPS, generation, beacon count and (when an OUI set
    is loaded) hardware vendor. Returns the number of rows written.
    """
    import csv
    aps = (wireless or {}).get("aps") or {}

    def vendor(mac):
        if enricher is not None and getattr(enricher, "loaded", False):
            return enricher.lookup_mac(mac) or ""
        return ""

    cols = ["bssid", "ssid", "security", "pmf", "band", "channel",
            "signal_dbm", "signal_mean", "clients", "wps", "generation",
            "beacons", "vendor", "open"]
    rows = 0
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(cols)
        for bssid, ap in sorted(aps.items(),
                                key=lambda kv: -kv[1].get("beacons", 0)):
            writer.writerow([
                bssid, ap.get("ssid") or "", ap.get("security") or "",
                ap.get("pmf") or "", ap.get("band") or "", ap.get("channel") or "",
                ap.get("signal_dbm") if ap.get("signal_dbm") is not None else "",
                ap.get("signal_mean") if ap.get("signal_mean") is not None else "",
                ap.get("clients") or 0, int(bool(ap.get("wps"))),
                ap.get("generation") or "", ap.get("beacons") or 0,
                vendor(bssid), int(bool(ap.get("open"))),
            ])
            rows += 1
    return rows


# --------------------------------------------------------------------------
# json
# --------------------------------------------------------------------------


def write_json(
    path: Path,
    findings: Sequence[Finding],
    evidences: Sequence[Evidence],
    redactor=None,
    inventory=None,
    wireless=None,
) -> None:
    """Findings plus the measurements for EVERY channel, including the ones
    that produced nothing.

    Emitting the silent channels matters: "no findings" backed by a thousand
    scored channels is a different claim from "no findings" because the
    parser dropped the traffic, and the operator cannot tell them apart from
    a report alone.

    The `wireless` block, when present, is the COMPLETE 802.11 picture — every
    access point, open network, probing client, handshake and deauth source,
    not the top-N the narration shows. This file is the way to see all of it:
    `jq '.wireless.aps' out.json`, `jq '.wireless.open_networks'`, and so on.

    Redaction defaults ON. This file is the one most likely to be attached to
    a bug report, and it is where the extracted tokens and cookies would
    otherwise be written in plain text.
    """
    if redactor is None:
        from core.redact import redact_secrets
        redactor = redact_secrets
    path.write_text(
        json.dumps(
            {
                "findings": [f.to_json(redactor=redactor) for f in findings],
                "channels": [e.to_ledger(redactor=redactor) for e in evidences],
                "inventory": inventory.to_json() if inventory else None,
                "wireless": wireless or None,
            },
            indent=2,
        )
    )


# --------------------------------------------------------------------------
# wireshark
# --------------------------------------------------------------------------


_COLOUR = {
    Severity.CRITICAL: ("[0,0,0]", "[65535,0,0]"),
    Severity.HIGH: ("[0,0,0]", "[65535,32768,0]"),
    Severity.MEDIUM: ("[0,0,0]", "[65535,65535,0]"),
    Severity.LOW: ("[0,0,0]", "[49151,65535,49151]"),
    Severity.INFO: ("[0,0,0]", "[57343,57343,57343]"),
}


def write_wireshark(path: Path, findings: Sequence[Finding]) -> int:
    """A Wireshark `colorfilters` file, one rule per finding.

    This is the cheap integration tier and it is worth almost all of the
    demo value: drop the file into the Wireshark profile directory and every
    flagged flow is highlighted in the GUI, with no plugin, no Lua, and no
    dissector API. A real plugin only becomes worth building if someone asks
    — Lua dissectors run per-packet and streaming, which is structurally
    wrong for flow-level analysis.
    """
    lines = ["# generated by tid-semantiQ", ""]
    written = 0
    for finding in findings:
        if not finding.display_filter:
            continue
        fg, bg = _COLOUR.get(finding.severity, _COLOUR[Severity.INFO])
        name = f"semantiq_{finding.rule_id}_{finding.channel.fingerprint}"
        lines.append(f'@{name}@{finding.display_filter}@{fg}{bg}')
        written += 1
    path.write_text("\n".join(lines) + "\n")
    return written


def write_filters(path: Path, findings: Sequence[Finding]) -> None:
    """Plain display filters, one per line, for pasting into the filter bar."""
    lines = []
    for finding in findings:
        if finding.display_filter:
            lines.append(f"# {finding.title} ({finding.confidence:.2f})")
            lines.append(finding.display_filter)
    path.write_text("\n".join(lines) + "\n")


# --------------------------------------------------------------------------
# soc
# --------------------------------------------------------------------------


_SEVERITY_TO_SOC = {
    Severity.CRITICAL: "critical",
    Severity.HIGH: "high",
    Severity.MEDIUM: "medium",
    Severity.LOW: "low",
    Severity.INFO: "info",
}


def soc_event(finding: Finding, host: str) -> Mapping[str, object]:
    """Shape a Finding as a flat JSON collector event.

    The field set (host/agent/category/severity/title/tags/details plus the
    full evidence ledger) is the common denominator of SIEM ingest APIs, so
    a correlation consumer, a Sigma engine or ATT&CK enrichment can work on
    these events without reshaping.

    VERIFY BEFORE SHIPPING: no two collectors share a contract. Confirm the
    shape against your ingest API before trusting the integration — a
    silently-rejected batch looks exactly like a quiet network.

    The flow-sourced `period_s` and `interval_mad_s` are the point of
    shipping these at all: timing measured from the packets themselves,
    rather than from connection-table polling — which fires on persistent
    connections and misses short callbacks.
    """
    channel = finding.channel
    periodicity = finding.evidence.by_name("periodicity")
    rarity = finding.evidence.by_name("rarity")

    details = {
        "remote_ip": channel.responder.value if channel.responder else None,
        "remote_port": int(channel.dims.get("dport", 0) or 0),
        "local_ip": channel.initiator.value if channel.initiator else None,
        "channel_id": channel.fingerprint,
        "confidence": round(finding.confidence, 4),
        "rule_id": finding.rule_id,
        "display_filter": finding.display_filter,
        "sni": channel.dims.get("sni"),
        "source": "tid-semantiQ",
    }
    if periodicity:
        details["period_s"] = round(periodicity.features.get("period_s", 0.0), 2)
        details["interval_mad_s"] = round(periodicity.features.get("interval_mad_s", 0.0), 2)
        details["observations"] = int(periodicity.features.get("observations", 0))
    if rarity:
        details["prevalence"] = round(rarity.features.get("prevalence", 0.0), 5)

    tags = ["semantiq", channel.domain]
    if finding.rule_id.startswith("net.beacon"):
        tags += ["beacon_pattern", "c2_suspected"]
    if finding.rule_id.startswith("net.exfil"):
        tags.append("exfiltration_suspected")
    if finding.rule_id.startswith("dns.tunnel"):
        tags += ["dns_tunnel_suspected", "exfiltration_suspected"]

    return {
        "host": host,
        "agent": "tid-semantiQ",
        "category": "network",
        "subtype": finding.rule_id,
        "severity": _SEVERITY_TO_SOC[finding.severity],
        "title": finding.title,
        "description": _describe(finding),
        "tags": tags,
        "timestamp": finding.evidence.window[1],
        "details": details,
        # The full arithmetic trail rides along so the SOC stores how the
        # number was reached, not only the number.
        "evidence": finding.evidence.to_ledger(),
    }


def _describe(finding: Finding) -> str:
    periodicity = finding.evidence.by_name("periodicity")
    rarity = finding.evidence.by_name("rarity")
    bits = [finding.title]
    if periodicity:
        bits.append(
            f"period {periodicity.features.get('period_s', 0):.1f}s "
            f"(MAD {periodicity.features.get('interval_mad_s', 0):.1f}s) "
            f"over {periodicity.features.get('observations', 0):.0f} observations"
        )
    if rarity:
        bits.append(f"prevalence {rarity.features.get('prevalence', 0):.2%} of hosts")
    return "; ".join(bits)


def ship_to_soc(
    url: str,
    api_key: str,
    findings: Sequence[Finding],
    host: str,
    timeout: float = 10.0,
) -> int:
    """POST findings to the SOC's collector endpoint. Returns events accepted.

    urllib rather than requests, so standalone mode stays dependency-free.
    Raises on transport failure instead of swallowing it: a sink that fails
    quietly is worse than no sink, because the operator believes the findings
    arrived.
    """
    events = [soc_event(f, host) for f in findings]
    if not events:
        return 0

    payload = json.dumps({"events": events}).encode()
    request = urllib.request.Request(
        url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "X-API-Key": api_key,
        },
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        if response.status >= 300:
            raise RuntimeError(f"SOC ingest returned {response.status}")
    return len(events)
