#!/usr/bin/env python3
"""tid-semantiQ — read a capture, interpret it, say what it noticed.

    # behavioural analysis: cadence, volume, rarity (no external tools)
    semantiq.py read capture.pcap --baseline ~/.semantiq/home.db

    # + HTTP content analysis, decrypted with your own client's TLS keys
    semantiq.py read capture.pcap --http --keylog keys.log

    # a HAR from Burp, mitmproxy or devtools — no capture or keys needed
    semantiq.py read session.har

    # outputs
    semantiq.py read capture.pcap --json findings.json --colorfilters cf

TWO ANALYSES, TWO SOURCES. The native reader (`capture/pcap.py`) handles
behaviour — timing, volume, cardinality — from metadata alone, with no
dependencies. `--http` adds a tshark-backed pass for message content, which
is where the bug-bounty findings live. They run over the same capture and
land in the same report, on separate channels.

ASSISTED MODE. `--keylog` points at an NSS keylog written by your own client
(`SSLKEYLOGFILE=keys.log` for browsers and curl, or
`SSLContext.keylog_filename` in Python). You own the client, so you have the
keys — the "cannot decrypt" constraint is a defensive one, not a bug-bounty
one.

SECRETS. Extracted tokens and cookies are masked in every output by default.
`--unsafe-show-secrets` disables that, and should be reached for about as
often as the name suggests.

LEGAL. Capture only traffic on networks you administer, or your own traffic
to an authorized target. Monitor-mode Wi-Fi and RF capture reach third-party
communications and are governed by different law; neither has a plugin here.
"""

from __future__ import annotations

import argparse
import dataclasses
import os
import sys
import time
from pathlib import Path
from typing import Iterator, List

from capture.base import group_into_series
from capture.pcap import PcapSource
from core.baseline import NullBaseline, SqliteBaseline
from core.model import Context, Observation
from core.redact import passthrough, redact_secrets
from core.score import run
from ontology import ONTOLOGIES
from out import collect_advisories
from out.inventory import (
    build_inventory,
    focus_wireless,
    render_inventory,
    render_wireless_inventory,
)
from out.narrate import narrate
from out.report import render
from out.sinks import ship_to_soc, write_filters, write_json, write_wireshark


def _cap_memory(limit_mb: int) -> None:
    """Refuse to grow past `limit_mb`, so a large capture kills THIS process
    rather than letting the kernel pick a victim.

    A capture is unbounded input: a nine-hour 6.9 GB file produces far more
    channels than a synthetic fixture, and batch mode holds every one. On a
    machine with 2 GB free that is the difference between a failed analysis
    and a desktop that stops responding. Failing loudly with an instruction
    is strictly better than succeeding sometimes.
    """
    try:
        import resource
    except ImportError:          # pragma: no cover - non-POSIX
        return
    limit = limit_mb * 1024 * 1024
    soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    ceiling = limit if hard == resource.RLIM_INFINITY else min(limit, hard)
    try:
        resource.setrlimit(resource.RLIMIT_AS, (ceiling, hard))
    except (ValueError, OSError):
        print(f"could not set a {limit_mb} MB memory cap", file=sys.stderr)


def _resolve_scope(args: argparse.Namespace) -> int:
    """Load --scope once, validate it, and cache it on args._scope.

    A malformed or empty scope is a loud failure (exit 2), never a silent
    skip: an operator who passed --scope believes the capture is bounded, and
    a scope that quietly failed to load would be worse than none. Returns 0
    when there is no scope or it loaded cleanly, 2 on error.
    """
    args._scope = None
    path = getattr(args, "scope", None)
    if not path:
        return 0
    from core.scope import ScopeError, load_scope

    try:
        args._scope = load_scope(path)
    except ScopeError as error:
        print(f"scope: {error}", file=sys.stderr)
        return 2
    print(f"scope loaded ({args._scope.summary()})", file=sys.stderr)
    return 0


def cmd_read(args: argparse.Namespace) -> int:
    path = Path(args.capture)
    if not path.exists():
        print(f"no such capture: {path}", file=sys.stderr)
        return 2

    rc = _resolve_scope(args)
    if rc:
        return rc

    if args.max_memory_mb:
        _cap_memory(args.max_memory_mb)

    redactor = passthrough if args.unsafe_show_secrets else redact_secrets
    if args.unsafe_show_secrets:
        print(
            "WARNING  --unsafe-show-secrets: tokens and cookies will be written "
            "in the clear. Do not attach this output to a report.",
            file=sys.stderr,
        )

    # A HAR has no packets, so the behavioural pass has nothing to read and
    # the content pass needs no decryption. One source, chosen by extension.
    if path.suffix.lower() == ".har":
        return _read_har(path, args, redactor)

    # Behavioural pass: always on, no external tools.
    native = PcapSource(
        path,
        burst_gap_s=args.burst_gap,
        retain_payloads=args.retain_payloads,
    )
    sources = [native]
    stats = dict(native.stats)

    # MAVLink is the one domain with a NATIVE parser rather than a tshark
    # profile, so it is its own source rather than a profile choice.
    mavlink_source = None
    if args.mavlink:
        from capture.mavlink import MavlinkSource

        mavlink_source = MavlinkSource(path, any_port=args.mavlink_any_port)
        sources.append(mavlink_source)

    # Broadcast RF domains, each a NATIVE parser for the same reason MAVLink is
    # — the capture is not IP (CAN, BLE) or carries an embedded PHYPayload the
    # stock dissector set does not reach (LoRaWAN), and none needs an SDR: CAN
    # and BLE come off ~$20 adapters, LoRaWAN off a gateway's plain-UDP
    # backhaul. Opt-in by link type, so pointing --ble at an Ethernet capture
    # simply yields nothing rather than guessing.
    if args.can:
        from capture.can import CanSource

        sources.append(CanSource(path))
    if args.ble:
        from capture.ble import BleSource

        sources.append(BleSource(path))
    if args.lorawan:
        from capture.lora import LoraSource

        sources.append(LoraSource(path, any_port=args.lorawan_any_port))
    if args.dtn:
        from capture.dtn import DtnSource

        sources.append(DtnSource(path, any_port=args.dtn_any_port))

    # Content pass: opt-in, needs tshark. Implied by --keylog, since supplying
    # keys and getting no content analysis would be a silent no-op.
    tshark_source = None
    if args.http or args.keylog or args.modbus or args.dnp3:
        from capture.tshark import (
            Dnp3Profile,
            HttpProfile,
            ModbusProfile,
            TsharkSource,
            TsharkUnavailable,
        )

        if args.modbus:
            profile = ModbusProfile()
        elif args.dnp3:
            profile = Dnp3Profile()
        else:
            profile = HttpProfile()
        tshark_source = TsharkSource(
            path,
            profile=profile,
            keylog=args.keylog,
            retain_payloads=True,
        )
        sources.append(tshark_source)

    def observations() -> Iterator[Observation]:
        produced = 0
        for source in sources:
            try:
                for obs in source.observations():
                    yield obs
                    produced += 1
                    if args.limit and produced >= args.limit:
                        print(
                            f"--limit {args.limit} reached; the rest of the "
                            "capture was not analysed",
                            file=sys.stderr,
                        )
                        return
            except Exception as exc:  # noqa: BLE001 - reported, not swallowed
                # One source failing must not discard the other's results,
                # but it must be visible: a silent zero from the content pass
                # is indistinguishable from a capture with no HTTP in it.
                print(f"{type(source).__name__}: {exc}", file=sys.stderr)

    if args.stream:
        return _read_streaming(args, observations, redactor, sources)

    series = list(group_into_series(
        observations(), min_observations=2, min_by_domain=_pruning_floors()
    ))

    # The content pass counts its own observations, and the native reader
    # cannot know about them. Merged here rather than inside the shared tail,
    # which has no tshark source to ask.
    stats = dict(native.stats)
    if tshark_source is not None:
        stats["http"] = tshark_source.stats["observations"]

    # No scored channel does NOT mean nothing was decoded. A monitor-mode
    # Wi-Fi capture is almost entirely management and control frames that
    # carry no IP — yet the beacons, probe requests, deauthentications and WPA
    # handshakes in them are exactly what a protected network leaks, and the
    # narrator has a whole WIRELESS section for them. The same is true of an
    # ARP/NDP hardware-conflict with no scored flow. Bail only when there is
    # genuinely nothing left to narrate.
    if not series and not _capture_level_facts(stats):
        frames = int(stats.get("frames") or 0)
        if frames:
            print(f"no observations — read {frames:,} frame(s), but none "
                  "carried anything this tool decodes (no IP traffic, and no "
                  "readable 802.11 management frames)", file=sys.stderr)
        else:
            print("no observations — nothing in the capture could be decoded",
                  file=sys.stderr)
        return 1

    return _analyse_and_report(
        args, series, stats, redactor, source_name=path.name,
    )


def _capture_level_facts(stats) -> bool:
    """Whether the capture yielded facts the report can narrate with no scored
    channel at all.

    A monitor-mode Wi-Fi capture produces no IP observations yet a full
    WIRELESS section (access points in the air, the networks devices are
    probing for, deauth floods, captured handshakes); an ARP/NDP capture can
    surface a hardware-address conflict with no scored flow. Each is a real
    answer to "what is in this file", so none should be dismissed as "nothing
    decoded" just because it crossed no behavioural threshold.
    """
    stats = stats or {}
    wifi = stats.get("wireless") or {}
    if (wifi.get("aps") or wifi.get("probes") or wifi.get("handshakes")
            or (wifi.get("deauths") or {}).get("total")):
        return True
    if (stats.get("neighbors") or {}).get("conflicts"):
        return True
    return False



def cmd_live(args: argparse.Namespace) -> int:
    """Capture from an interface and interpret it like any other capture.

    WHAT IS ANNOUNCED, AND WHY. Live capture reaches traffic a file does
    not, and on a shared segment that includes other people's
    communications. The tool cannot judge authorisation, so it states
    plainly what it is about to watch and for how long before it starts —
    an operator who meant a different interface finds out in time.
    """
    from capture.live import CaptureUnavailable, LiveSource, preflight

    # `live auto` — resolve the interface before anything else, since the
    # operator still has to say yes to the named choice.
    if args.iface == "auto":
        resolved = _resolve_auto_interface(args)
        if resolved is None:
            return 2
        args.iface = resolved

    try:
        preflight(args.iface)
    except CaptureUnavailable as error:
        print(f"{error}", file=sys.stderr)
        return 2

    rc = _resolve_scope(args)
    if rc:
        return rc

    # Capture-on-trigger: hold here watching this host's posture, and only
    # fall through to capture once a change at/above the trigger level
    # appears. Disarming (timeout or Ctrl-C) exits without capturing.
    if getattr(args, "on_posture_change", False):
        if not _await_posture_trigger(args):
            return 0

    if args.max_memory_mb:
        _cap_memory(args.max_memory_mb)

    redactor = passthrough if args.unsafe_show_secrets else redact_secrets

    # Who are we? Built before capture so the vantage can be announced and the
    # self-session filter can be derived — and attached to the report later.
    from capture.host import (
        arp_table,
        default_gateways,
        host_identity,
        host_roles,
        resolvers,
        ssh_session_bpf,
    )

    identity = host_identity(args.iface)
    # The roles this host already knows — gateway, resolvers, neighbours — so
    # the report can name endpoints by what they are to us, not just by IP.
    roles = host_roles(identity, arp_table(), default_gateways(), resolvers())

    # Don't capture the operator's own control channel unless they want to.
    bpf = args.filter
    if getattr(args, "exclude_self_session", False):
        self_filter = ssh_session_bpf()
        if self_filter:
            bpf = f"({bpf}) and {self_filter}" if bpf else self_filter
            print("  excluding your own SSH session from the capture",
                  file=sys.stderr)
        else:
            print("  --exclude-self-session: not in an SSH session "
                  "($SSH_CONNECTION unset); nothing excluded", file=sys.stderr)

    # Authorization scope: narrow the capture to the in-bounds networks before
    # a packet is recorded, so out-of-scope traffic is never written. This is
    # enforcement, not advice — the strongest form the scope gate takes.
    scope = getattr(args, "_scope", None)
    if scope is not None:
        scope_bpf = scope.bpf()
        if scope_bpf:
            bpf = f"({bpf}) and {scope_bpf}" if bpf else scope_bpf
            print(f"  restricting capture to scope ({scope.summary()}) — "
                  "out-of-scope traffic will not be recorded", file=sys.stderr)
            if scope.host_names:
                print("  note: scope host NAMES cannot be enforced in a capture "
                      "filter (that would need a DNS lookup); they are checked "
                      "in the report instead", file=sys.stderr)

    bound = []
    if args.duration:
        bound.append(f"{args.duration:g}s")
    if args.frames:
        bound.append(f"{args.frames:,} frames")
    print(
        f"capturing on {args.iface} (vantage: {identity.summary()})"
        + (f" with filter {bpf!r}" if bpf else "")
        + (f", stopping after {' or '.join(bound)}" if bound
           else ", until interrupted (Ctrl-C)"),
        file=sys.stderr,
    )
    if not bound:
        print("  Ctrl-C stops the capture and reports what was seen; it "
              "does not discard it.", file=sys.stderr)

    source = LiveSource(
        iface=args.iface,
        burst_gap_s=args.burst_gap,
        retain_payloads=args.retain_payloads,
        bpf=bpf,
        snaplen=args.snaplen,
        duration=args.duration,
        max_frames=args.frames,
        tool=args.tool,
    )

    def observations():
        try:
            yield from source.observations()
        except CaptureUnavailable as error:
            print(f"\ncapture failed: {error}", file=sys.stderr)

    if args.stream:
        # Continuous mode: windows close and report as the capture runs,
        # which is what a long live session wants. Equivalent to replaying
        # the same traffic from a file, because the windower runs on event
        # time rather than the wall clock.
        return _read_streaming(args, observations, redactor, [source])

    series = list(group_into_series(
        observations(), min_observations=2, min_by_domain=_pruning_floors()
    ))
    print(f"\n{source.describe()}", file=sys.stderr)
    if not series:
        print(
            "nothing to analyse. The interface was idle, or the filter "
            "excluded everything. On loopback, generate some traffic first "
            "(curl http://localhost, dig @127.0.0.1 ...).",
            file=sys.stderr,
        )
        return 1

    stats = dict(source.stats)
    stats["host_identity"] = identity
    stats["host_roles"] = roles
    return _analyse_and_report(
        args, series, stats, redactor,
        source_name=f"live:{args.iface}",
    )


def _await_posture_trigger(args: argparse.Namespace) -> bool:
    """Hold until this host's posture changes, for `live --on-posture-change`.

    The payoff of the posture baseline (#2): instead of capturing on a timer,
    capture on an EVENT. Poll the posture every `--poll` seconds, diff each
    reading against the one before, and return True the moment a change at or
    above `--trigger` severity appears — a new gateway or resolver, an
    interface going promiscuous or into monitor mode, a neighbour's MAC moving
    under a stable IP (ARP spoofing), a new listener. Lower-severity drift is
    printed as it happens but does not fire. Returns False if `--arm-time`
    elapses first, or on Ctrl-C, so the caller exits without capturing.

    The watch itself is as passive as the dossier it reads; only the capture
    it arms touches an interface, and that is the same `live` capture as ever.
    """
    from capture.host import (
        _ts,
        capture_posture,
        changes_at_least,
        diff_posture,
    )

    poll = max(1.0, args.poll)
    trigger = args.trigger
    deadline = (time.time() + args.arm_time) if args.arm_time else None

    print(f"armed: watching this host's posture every {poll:g}s; a {trigger}"
          f"-or-higher change triggers a capture on {args.iface}.",
          file=sys.stderr)
    print("  the watch is passive (reads /proc and /sys); Ctrl-C disarms "
          "without capturing.", file=sys.stderr)

    previous = capture_posture(args.iface)
    try:
        while True:
            if deadline and time.time() >= deadline:
                print(f"  no {trigger}-or-higher change in {args.arm_time:g}s "
                      f"— disarming, nothing captured.", file=sys.stderr)
                return False
            time.sleep(poll)
            current = capture_posture(args.iface)
            changes = diff_posture(previous, current)
            previous = current
            if not changes:
                continue
            firing = changes_at_least(changes, trigger)
            now = _ts(time.time())
            for c in changes:
                mark = "TRIGGER" if c in firing else "  ·    "
                print(f"  [{now}] {mark} {c.severity:6} {c.message}",
                      file=sys.stderr)
            if firing:
                print(f"  → {len(firing)} {trigger}-or-higher change(s); "
                      f"starting capture on {args.iface}.", file=sys.stderr)
                return True
    except KeyboardInterrupt:
        print("\n  disarmed (Ctrl-C) — no capture taken.", file=sys.stderr)
        return False


def _resolve_auto_interface(args: argparse.Namespace) -> "str | None":
    """`live auto`: pick the obvious capture target and have the operator
    confirm the named choice — the tool proposes, it never silently guesses.

    Preserves the "the operator names the interface" rule: `auto` turns into a
    specific interface the operator still says yes to, rather than a capture
    that started on a guess.
    """
    from capture.live import choose_capture_interface, inventory_interfaces

    interfaces, _extras = inventory_interfaces(probe=True)
    chosen = choose_capture_interface(interfaces)
    if chosen is None:
        print("live auto: no capturable interface found (none up, or no "
              "capture tool). Name one explicitly, or run "
              "'semantiq.py interfaces'.", file=sys.stderr)
        return None

    why = ("loopback — this host only" if chosen.is_loopback else
           ("busiest physical NIC with a carrier" if chosen.is_physical
            else "the one interface that is up"))
    traffic = ""
    if not chosen.is_loopback:
        traffic = (" — on a shared segment this reaches other people's "
                   "communications; capture only where authorised")
    print(f"live auto: chose {chosen.name} ({why}){traffic}.", file=sys.stderr)

    if getattr(args, "yes", False):
        return chosen.name
    if not sys.stdin.isatty():
        print(f"  not a terminal; re-run with 'live {chosen.name}' or "
              f"'live auto --yes' to confirm.", file=sys.stderr)
        return None
    try:
        answer = input(f"  capture on {chosen.name}? [y/N] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print(file=sys.stderr)
        return None
    if answer in ("y", "yes"):
        return chosen.name
    print("  cancelled.", file=sys.stderr)
    return None


def cmd_monitor(args: argparse.Namespace) -> int:
    """Interpret a kernel flow feed — behavioural analysis at line rate.

    The lower-fidelity tier: an eBPF/XDP program (see capture/bpf/) aggregates
    per-flow in the kernel and emits one JSON record per burst; this reads
    them and runs the SAME behavioural scorer the pcap path does. No payload
    crosses the contract, so content and TLS-shape analyses do not apply —
    said plainly rather than left as a quiet empty section.
    """
    from capture.ebpf import EbpfSource, read_jsonl_flows

    redactor = passthrough if args.unsafe_show_secrets else redact_secrets
    if args.from_file:
        path = Path(args.from_file)
        if not path.exists():
            print(f"no such flow feed: {path}", file=sys.stderr)
            return 2
        lines = path.open("r", encoding="utf-8", errors="replace")
    else:
        lines = sys.stdin
    print("monitor: behavioural tier (eBPF flow feed). Timing, volume and "
          "direction only — no payload, so no content or TLS-shape analysis.",
          file=sys.stderr)

    source = EbpfSource(read_jsonl_flows(lines))

    if args.stream:
        return _read_streaming(args, source.observations, redactor, [source])

    series = list(group_into_series(
        source.observations(), min_observations=2, min_by_domain=_pruning_floors()
    ))
    print(f"\n{source.describe()}", file=sys.stderr)
    if not series:
        print("no flows to analyse — the feed was empty or every line was "
              "malformed. Expected newline-delimited JSON; see capture/bpf/.",
              file=sys.stderr)
        return 1
    return _analyse_and_report(
        args, series, dict(source.stats), redactor, source_name="ebpf-monitor")


def cmd_interfaces(args: argparse.Namespace) -> int:
    """Report this host's interfaces — the starter step on a fresh clone.

    Reads them passively from `/sys/class/net` (no frame leaves the host) and,
    unless `--no-probe` is given, confirms which ones the capture program can
    see with a `dumpcap -D` probe that opens the devices but still transmits
    nothing. It is a read, not a capture: it names what is here, says whether
    capture is possible without root, and prints the exact `live` command to
    run next. Deciding which interface is lawful to capture on stays with the
    operator — the report only lays out the choices.
    """
    from capture.live import (
        capture_readiness,
        inventory_interfaces,
        render_interfaces,
    )

    if getattr(args, "watch", None):
        return _watch_interfaces(args)

    interfaces, extras = inventory_interfaces(probe=not args.no_probe)

    if args.json:
        import json

        tools, note = capture_readiness()
        payload = {
            "host": os.uname().nodename if hasattr(os, "uname") else "",
            "tools": tools,
            "privilege_note": note,
            "probed": not args.no_probe,
            "interfaces": [dataclasses.asdict(i) for i in interfaces],
            "capture_tool_only": list(extras),
        }
        print(json.dumps(payload, indent=2))
        return 0

    print(render_interfaces(interfaces, extras, probed=not args.no_probe))
    return 0


def _watch_interfaces(args: argparse.Namespace) -> int:
    """`interfaces --watch N`: re-read sysfs every N seconds and print only the
    changes — an interface going promiscuous or into monitor mode, a new tap
    or NIC, a carrier flap. Passive sniffer- and topology-change detection:
    no packet is sent, the kernel's own state is simply re-read and diffed.
    """
    import datetime
    import time

    from capture.live import (
        diff_interfaces,
        inventory_interfaces,
        render_interfaces,
    )

    probe = not args.no_probe
    previous, extras = inventory_interfaces(probe=probe)
    print(render_interfaces(previous, extras, probed=probe))
    print(f"\nwatching every {args.watch:g}s for changes (Ctrl-C to stop)…",
          file=sys.stderr)

    deadline = (time.time() + args.for_seconds) if args.for_seconds else None
    try:
        while True:
            time.sleep(args.watch)
            current, _extras = inventory_interfaces(probe=probe)
            events = diff_interfaces(previous, current)
            if events:
                stamp = datetime.datetime.now().strftime("%H:%M:%S")
                for event in events:
                    print(f"[{stamp}] {event}")
            previous = current
            if deadline and time.time() >= deadline:
                print("watch window elapsed.", file=sys.stderr)
                break
    except KeyboardInterrupt:
        print("\nstopped.", file=sys.stderr)
    return 0


def cmd_host(args: argparse.Namespace) -> int:
    """The passive host dossier — what this host is, knows, and exposes.

    The sibling of `interfaces`: where that answers "what can I capture on",
    this answers "what does this host already know" — its own addresses, the
    neighbours it has resolved, its gateway and resolvers, and the ports it
    is listening on. Every fact is read from /proc and /sys; nothing is put
    on the wire and nothing is scanned.
    """
    from capture.host import (
        arp_table,
        default_gateways,
        fingerprint_neighbours,
        host_identity,
        listening_services,
        render_host,
        resolvers,
    )

    identity = host_identity()
    neighbors = arp_table()
    gateways = default_gateways()
    resolver_ips = resolvers()
    services = listening_services()

    # Passive device fingerprints for the neighbours — maker from the OUI when
    # an --enrich-oui dataset is loaded, VM/container/randomised classification
    # regardless (that needs no data).
    enricher = _build_enricher(args)
    vendor_lookup = enricher.lookup_mac if enricher else None
    fingerprints = fingerprint_neighbours(neighbors, vendor_lookup)

    if args.json:
        import json

        payload = {
            "hostname": identity.hostname,
            "kernel": identity.kernel,
            "ipv4": sorted(identity.ipv4),
            "ipv6": sorted(identity.ipv6),
            "mac_count": len(identity.macs),
            "gateways": [{"iface": i, "ip": g} for i, g in gateways],
            "resolvers": resolver_ips,
            "neighbors": [
                {**dataclasses.asdict(n),
                 "fingerprint": (dataclasses.asdict(fingerprints[n.ip])
                                 if n.ip in fingerprints else None)}
                for n in neighbors
            ],
            "listening": [dataclasses.asdict(s) for s in services],
        }
        print(json.dumps(payload, indent=2))
        return 0

    print(render_host(identity, neighbors, gateways, resolver_ips, services,
                      fingerprints))
    return 0


def cmd_posture(args: argparse.Namespace) -> int:
    """Baseline this host's posture, or show what changed since the baseline.

    The dossier turned into a tripwire. `--save` records the host's
    security-relevant posture (its addresses, gateway, resolvers, listening
    services, resolved neighbours and interface capture-mode flags) to a
    file; a later plain `posture` reads that baseline, gathers the posture
    again, and prints only what changed — a new gateway or resolver, an
    interface going promiscuous, a neighbour's MAC moving under a stable IP
    (ARP spoofing), a new listener. Every bit of it is read from /proc and
    /sys; the diff puts nothing on the wire.
    """
    import json

    from capture.host import (
        capture_posture,
        default_baseline_path,
        diff_posture,
        posture_from_dict,
        posture_to_dict,
        render_posture_diff,
    )

    if getattr(args, "watch", None):
        return _watch_posture(args)

    current = capture_posture(getattr(args, "for_iface", None))
    path = args.baseline or default_baseline_path(current.hostname)

    if args.save:
        try:
            directory = os.path.dirname(path)
            if directory:
                os.makedirs(directory, exist_ok=True)
            with open(path, "w") as handle:
                json.dump(posture_to_dict(current), handle, indent=2)
        except OSError as error:
            print(f"could not write baseline to {path}: {error}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(posture_to_dict(current), indent=2))
            return 0
        print(f"baseline saved: {path}")
        print(f"  {len(current.interfaces)} interface(s), "
              f"{len(current.services)} listening, "
              f"{len(current.neighbours)} neighbour(s), "
              f"{len(current.gateways)} gateway(s), "
              f"{len(current.resolvers)} resolver(s)")
        print("re-run 'python3 semantiq.py posture' later to see what changed.")
        return 0

    baseline = None
    if os.path.exists(path):
        try:
            with open(path) as handle:
                baseline = posture_from_dict(json.load(handle))
        except (OSError, ValueError, TypeError, KeyError):
            baseline = None

    if baseline is None:
        if args.json:
            print(json.dumps(posture_to_dict(current), indent=2))
            return 0
        print(f"no baseline recorded for {current.hostname} (looked in {path}).")
        print(f"this host now: {len(current.interfaces)} interface(s), "
              f"{len(current.services)} listening service(s), "
              f"{len(current.neighbours)} neighbour(s), "
              f"{len(current.gateways)} gateway(s), "
              f"{len(current.resolvers)} resolver(s).")
        print("record it as the baseline with:")
        print("    python3 semantiq.py posture --save")
        print("then re-run 'posture' to see what has drifted.")
        return 0

    changes = diff_posture(baseline, current)
    if args.json:
        print(json.dumps({
            "hostname": current.hostname,
            "baseline_at": baseline.captured_at,
            "now": current.captured_at,
            "changes": [dataclasses.asdict(c) for c in changes],
        }, indent=2))
        return 0

    print(render_posture_diff(baseline, current, changes))
    return 0


def _watch_posture(args: argparse.Namespace) -> int:
    """`posture --watch N`: re-read the posture every N seconds and print only
    what changed since the previous reading — the continuous-monitoring
    sibling of a one-shot `posture` diff, and of `interfaces --watch`.

    Where `interfaces --watch` sees link-layer changes, this sees the whole
    posture: a gateway or resolver that moved, an interface going promiscuous
    or into monitor mode, a neighbour's MAC changing under a stable IP (ARP
    spoofing), a service that started or stopped listening. Pure passive
    reads throughout; it captures nothing. To capture when something fires,
    use `live <iface> --on-posture-change` instead.
    """
    from capture.host import (
        _ts,
        capture_posture,
        changes_at_least,
        diff_posture,
    )

    interval = max(1.0, args.watch)
    deadline = (time.time() + args.for_seconds) if args.for_seconds else None
    floor = args.min_level
    iface = getattr(args, "for_iface", None)

    previous = capture_posture(iface)
    stop = (f" for {args.for_seconds:g}s" if args.for_seconds
            else " until Ctrl-C")
    print(f"watching {previous.hostname} posture every {interval:g}s{stop} "
          f"(showing {floor}-or-higher changes; passive, captures nothing).",
          file=sys.stderr)
    try:
        while True:
            if deadline and time.time() >= deadline:
                break
            time.sleep(interval)
            current = capture_posture(iface)
            changes = changes_at_least(diff_posture(previous, current), floor)
            previous = current
            now = _ts(time.time())
            for c in changes:
                print(f"[{now}] {c.severity:6} {c.category:9} {c.message}")
    except KeyboardInterrupt:
        print(file=sys.stderr)
    return 0


def _analyse_and_report(args, series, stats, redactor, source_name: str) -> int:
    """Score, report and narrate a materialised series list.

    Factored out of `cmd_read` so live capture runs the identical path. A
    second copy would drift, and the one thing a live run must not do is
    interpret a capture differently from the file it could have been saved
    to — that equivalence is the only reason replaying a file is a valid
    test of streaming behaviour.
    """
    # An authorized-scope object, when one was loaded, rides in the stats dict
    # so the narrator can tag each address in or out of scope and warn when the
    # capture reached a party that was never in bounds.
    scope = getattr(args, "_scope", None)
    if scope is not None:
        stats = {**(stats or {}), "scope": scope}

    if args.baseline:
        baseline = SqliteBaseline(args.baseline)
        warm_up = None
    else:
        baseline = NullBaseline()
        warm_up = (
            "no --baseline given: rarity is unavailable, so rarity-gated rules "
            "(the beacon and exfil rules) cannot fire. Content findings are "
            "unaffected. Pass --baseline and run over known-good traffic first."
        )

    # `now` is the capture's end time, not wall-clock — see Context.now. A
    # capture that produced only capture-level facts (a Wi-Fi monitor view, an
    # ARP conflict) has no scored series to take a time from; 0.0 leaves the
    # time-relative narration (timeline, rarity windows) to no-op, which the
    # sections already handle, rather than crashing on max() of an empty seq.
    capture_end = max((s.end or 0.0) for s in series) if series else 0.0
    ctx = Context(
        now=capture_end,
        baseline=baseline,
        mode="assisted" if args.keylog else "passive",
        retain_payloads=args.retain_payloads,
        config=_tunables(args),
    )
    if args.baseline:
        warm_up = baseline.warm_up_notice(now=capture_end)

    findings, evidences = run(series, ONTOLOGIES, ctx)

    # Built once and shared: the narration and the wireless inventory both
    # name MACs by vendor from the same loaded OUI dataset (--enrich-oui).
    enricher = _build_enricher(args)

    # The wireless report, whole for the exports (--json, --wifi-csv) and for
    # the capture-wide summary, and optionally focused to one SSID/BSSID for
    # the on-screen narration and inventory (--wifi-ssid / --wifi-bssid).
    wireless_full = (stats or {}).get("wireless")
    wireless_view = focus_wireless(
        wireless_full, getattr(args, "wifi_ssid", None),
        getattr(args, "wifi_bssid", None))
    stats_view = stats
    if wireless_view is not wireless_full:
        stats_view = dict(stats or {})
        stats_view["wireless"] = wireless_view

    # Explanations are attached to findings before rendering, so a verified
    # narrative prints beneath the evidence that justifies it rather than in
    # a separate section the reader has to correlate by hand.
    narratives, explain_notes = _explain(args, findings, redactor)

    # Rendered once, printed and (optionally) written to HTML from the SAME
    # string — the file a reader keeps must be the text the operator saw.
    report_text = render(
        findings, evidences, narratives=narratives, warm_up=warm_up,
        stats=stats, redactor=redactor,
        advisories=list(collect_advisories(evidences)) + explain_notes)
    print(report_text)

    # Explain the ATT&CK / CWE codes the findings just cited, in the order
    # they appeared — the glossary pattern applied to findings rather than
    # prose. Gated on --glossary with the terms glossary, since both answer
    # "what does this jargon mean"; printed here, next to the findings, so a
    # --no-narrative run still gets it.
    if getattr(args, "glossary", False):
        from out.refs import reference_section
        section = reference_section(ref for f in findings for ref in f.refs)
        if section:
            print("\n".join(section))

    # The observation report, on by default. A capture that matched no rule
    # still has an answer to "what is in this file", and reporting only rule
    # hits threw away every measurement that did not cross a threshold.
    narration_text = ""
    if not args.no_narrative:
        narration_text = narrate(
            series, evidences, findings, stats=stats_view, redactor=redactor,
            source_name=source_name, top_n=args.top, trace=args.trace,
            glossary=getattr(args, "glossary", False),
            enricher=enricher,
        )
        print(narration_text)

    # Inventory is reconnaissance output, not findings — rendered once here so
    # the same text feeds the terminal, the HTML page and (for Wi-Fi) nothing
    # else needs to recompute it. The host table and the complete 802.11
    # enumeration are separate blocks: one is keyed on IP hosts, the other on
    # the capture's wireless facts.
    inventory = build_inventory(series)
    host_inv_text = render_inventory(inventory) if inventory.hosts else ""
    wifi_inv_text = (render_wireless_inventory(wireless_view, enricher)
                     if wireless_view else "")

    if getattr(args, "html", None):
        from out.html import render_html
        html_body = narration_text
        if not args.no_inventory:
            for block in (host_inv_text, wifi_inv_text):
                if block:
                    html_body += "\n" + block
        page = render_html(report_text, html_body,
                           source_name=source_name,
                           title=f"semantiQ — {source_name}")
        Path(args.html).write_text(page, encoding="utf-8")
        print(f"wrote {args.html} — self-contained, loads nothing remote",
              file=sys.stderr)

    if getattr(args, "investigate", 0):
        _investigate(args, series, evidences, ctx, redactor)

    if getattr(args, "explain_capture", False):
        _explain_capture(args, series, evidences, findings, stats, redactor,
                         source_name)

    # Printed after the findings and suppressible, because on a large capture
    # it is the longer half. Built above so HTML carries the same text.
    if not args.no_inventory:
        if host_inv_text:
            print(host_inv_text)
        if wifi_inv_text:
            print(wifi_inv_text)

    if args.json:
        # The export is the COMPLETE picture, never the --wifi-ssid focus:
        # a focused view is for reading, the file is for keeping everything.
        write_json(Path(args.json), findings, evidences, redactor=redactor,
                   inventory=inventory, wireless=wireless_full)
        print(f"\nwrote {args.json}", file=sys.stderr)
    if getattr(args, "wifi_csv", None) and wireless_full:
        from out.sinks import write_wifi_csv
        rows = write_wifi_csv(Path(args.wifi_csv), wireless_full, enricher)
        print(f"wrote {args.wifi_csv} ({rows} access point(s))",
              file=sys.stderr)
    if getattr(args, "wireshark_lua", None):
        from out.wiresharklua import write_lua_annotations
        annotated, skipped = write_lua_annotations(
            Path(args.wireshark_lua), findings, source_name=source_name)
        note = f" ({skipped} finding(s) have no packet filter)" if skipped else ""
        print(
            f"wrote {args.wireshark_lua} ({annotated} finding(s)){note} — "
            "install wireshark/semantiq.lua and point it at this file",
            file=sys.stderr,
        )
    if args.colorfilters:
        count = write_wireshark(Path(args.colorfilters), findings)
        print(
            f"wrote {args.colorfilters} ({count} rules) — copy into your "
            "Wireshark profile directory as 'colorfilters'",
            file=sys.stderr,
        )
    if args.filters:
        write_filters(Path(args.filters), findings)
        print(f"wrote {args.filters}", file=sys.stderr)
    if getattr(args, "bpf", None):
        from out.bpf import write_bpf
        produced, skipped = write_bpf(Path(args.bpf), findings)
        note = f" ({skipped} finding(s) have no packet-level flow)" if skipped else ""
        print(f"wrote {args.bpf} ({produced} capture filter(s)){note} — "
              "hand to `dumpcap -f`, `tcpdump`, or `live --filter`",
              file=sys.stderr)
    if args.out == "soc":
        if not (args.soc_url and args.soc_key):
            print("--out soc needs --soc-url and --soc-key", file=sys.stderr)
            return 2
        sent = ship_to_soc(args.soc_url, args.soc_key, findings, host=args.soc_host)
        print(f"shipped {sent} events to {args.soc_url}", file=sys.stderr)

    if getattr(args, "evidence", None):
        from core import evidence as _evidence

        # The source file (a `read`; a live capture has none), the report the
        # operator actually saw (report + narration, hashed even though it was
        # printed), and every artifact file written above.
        source_path = getattr(args, "capture", None)
        artifact_paths = [getattr(args, name, None) for name in (
            "html", "json", "wifi_csv", "wireshark_lua", "colorfilters",
            "filters", "bpf")]
        sealed_report = report_text + ("\n" + narration_text
                                       if narration_text else "")
        manifest = _evidence.build_manifest(
            source=source_path, report_text=sealed_report,
            artifact_paths=[p for p in artifact_paths if p],
            stats=stats, scope=getattr(args, "_scope", None))
        try:
            _evidence.write_manifest(manifest, args.evidence)
        except OSError as error:
            print(f"could not write evidence manifest to {args.evidence}: "
                  f"{error}", file=sys.stderr)
        else:
            print(f"\n{_evidence.render_manifest(manifest)}", file=sys.stderr)
            print(f"wrote {args.evidence}", file=sys.stderr)
            if getattr(args, "evidence_sign", False):
                sig = _evidence.sign_manifest(args.evidence)
                if sig:
                    print(f"signed: {sig}", file=sys.stderr)
                else:
                    print("evidence --evidence-sign: gpg signing failed or "
                          "unavailable; the manifest stands on its hashes",
                          file=sys.stderr)

    return 0


def _build_enricher(args):
    """The offline enrichment datasets, or None when none were given.

    A missing or malformed file is a loud error, not a silent skip: an
    operator who passed --enrich-asn believes the report is attributed, and
    a report that quietly is not would be worse than the error.
    """
    asn_path = getattr(args, "enrich_asn", None)
    cloud_paths = getattr(args, "enrich_cloud", None) or []
    oui_path = getattr(args, "enrich_oui", None)
    if not asn_path and not cloud_paths and not oui_path:
        return None
    from core.enrich import Enricher
    enricher = Enricher()
    if asn_path:
        enricher.load_asn_tsv(asn_path)
    for path in cloud_paths:
        enricher.load_cloud_json(path)
    if oui_path:
        enricher.load_oui_manuf(oui_path)
    return enricher


def cmd_diff(args: argparse.Namespace) -> int:
    """Compare two captures: what is new, gone, grown, and newly findable.

    Both files go through the identical pipeline as `read` — a diff computed
    by a second implementation would diff the implementations. The baseline
    is read but never written (`record=False`): diffing a pair of files must
    not alter the rarity history the next real run depends on.
    """
    from out.diff import profile, render_diff

    if args.max_memory_mb:
        _cap_memory(args.max_memory_mb)

    profiles = []
    for role, name in (("reference", args.reference), ("capture", args.capture)):
        path = Path(name)
        if not path.exists():
            print(f"no such {role}: {path}", file=sys.stderr)
            return 2
        source = PcapSource(path, burst_gap_s=args.burst_gap)
        series = list(group_into_series(source.observations()))
        if not series:
            print(f"{role} {path.name}: no analysable channels", file=sys.stderr)
            profiles.append(profile(path.name, [], []))
            continue
        ctx = Context(
            now=max((s.end or 0.0) for s in series),
            baseline=(SqliteBaseline(args.baseline) if args.baseline
                      else NullBaseline()),
            mode="passive",
            config=_tunables(args),
        )
        findings, _evidences = run(series, ONTOLOGIES, ctx, record=False)
        profiles.append(profile(path.name, series, findings))

    print(render_diff(profiles[0], profiles[1], top_n=args.top))
    if not args.baseline:
        print(
            "\nnote: no --baseline, so rarity-gated rules could not fire in "
            "either capture; the finding comparison covers content rules "
            "only.",
            file=sys.stderr,
        )
    return 0


def _read_streaming(args: argparse.Namespace, observations, redactor,
                    sources=()) -> int:
    """Replay a capture through the sliding windower.

    The point is not speed — it is that this produces exactly what a live run
    would, because the windower is driven by event time rather than
    wall-clock. Replaying a file is therefore the only way to test streaming
    behaviour, and the only way to see it without attaching to an interface.

    The baseline is NOT written in this mode: a sliding window re-emits the
    same observations every window, so recording each emission would multiply
    a channel's history by the number of windows it survived. Warm the
    baseline with a batch pass first.
    """
    from capture.window import SlidingWindower
    from out.stream import FindingAggregator

    baseline = SqliteBaseline(args.baseline) if args.baseline else NullBaseline()
    windower = SlidingWindower(
        window_s=args.window,
        emit_every_s=args.emit_every,
        max_channels=args.max_channels,
        max_per_channel=args.max_per_channel,
    )
    aggregator = FindingAggregator()

    for batch in windower.feed_windows(observations()):
        aggregator.begin_window()
        # Event time again: the context clock is the window's own latest
        # observation, never `time.time()`.
        now = max((s.end or 0.0) for s in batch)
        ctx = Context(
            now=now,
            baseline=baseline,
            mode="assisted" if args.keylog else "passive",
            retain_payloads=args.retain_payloads,
            config=_tunables(args),
        )
        findings, evidences = run(batch, ONTOLOGIES, ctx, record=False)
        aggregator.add(findings, evidences)

    if not aggregator.windows:
        print("no windows closed — the capture is shorter than --emit-every",
              file=sys.stderr)
        return 1

    advisories = collect_advisories(aggregator.evidences())
    advisories += aggregator.notes()
    for warning in (windower.undersized_window(), windower.pressure()):
        if warning:
            advisories.append(warning)

    report = render(
        aggregator.findings(), aggregator.evidences(),
        redactor=redactor, advisories=advisories,
        warm_up=(
            f"streaming: {aggregator.windows} window(s) of {args.window:g}s, "
            f"emitted every {args.emit_every:g}s. The baseline is not written "
            "in this mode — warm it with a batch pass."
        ),
        # Real counters from the sources, not zeros. Reporting "0 tcp" on a
        # TCP capture reads as a decoding failure.
        stats=_merged_stats(sources, windower.stats["observations"]),
    )
    print(report)

    # How each finding behaved across windows is the extra information
    # streaming buys, and it is not a finding itself.
    cross_window: List[str] = []
    streamed = [e for e in aggregator.streamed() if aggregator.windows > 1]
    if streamed:
        cross_window.append(f"\nacross {aggregator.windows} windows:")
        for entry in streamed:
            shape = "persistent" if entry.persistent else "TRANSIENT"
            trend = " confidence rose" if entry.strengthened else ""
            cross_window.append(
                f"  {entry.finding.rule_id:<46} "
                f"{entry.windows_seen}/{aggregator.windows} windows  "
                f"{shape}{trend}"
            )
    for line in cross_window:
        print(line)

    # Streaming has no full narration to scan, so the glossary reads the
    # findings report and the cross-window summary — which is where the
    # windowing vocabulary (sliding window, persistent/TRANSIENT, load
    # shedding) actually appears, alongside the shared behavioural terms.
    if getattr(args, "glossary", False):
        from out.glossary import glossary_section
        from out.refs import reference_section
        refs = reference_section(
            ref for f in aggregator.findings() for ref in f.refs)
        if refs:
            print("\n".join(refs))
        section = glossary_section(report + "\n" + "\n".join(cross_window))
        if section:
            print("\n".join(section))

    if args.json:
        write_json(Path(args.json), aggregator.findings(),
                   aggregator.evidences(), redactor=redactor)
        print(f"\nwrote {args.json}", file=sys.stderr)
    return 0


def _read_har(path: Path, args: argparse.Namespace, redactor) -> int:
    """HAR path: content analysis only.

    Kept as its own function rather than bolted into the pcap flow, because
    almost nothing is shared — no burst assembly, no behavioural primitives,
    no keylog, and loci that cannot produce a Wireshark filter.
    """
    from capture.har import HarSource

    source = HarSource(path, retain_bodies=True)
    try:
        series = list(group_into_series(
            source.observations(), min_observations=2,
            min_by_domain=_pruning_floors(),
        ))
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    if not series:
        print("no usable entries in the HAR", file=sys.stderr)
        return 1

    baseline = SqliteBaseline(args.baseline) if args.baseline else NullBaseline()
    ctx = Context(
        now=max((s.end or 0.0) for s in series),
        baseline=baseline,
        mode="assisted",      # a HAR is already plaintext
        config=_tunables(args),
    )
    findings, evidences = run(series, ONTOLOGIES, ctx)

    print(render(
        findings, evidences, redactor=redactor,
        stats={
            "frames": source.stats["entries"], "decoded": source.stats["entries"],
            "tcp": 0, "udp": 0, "dns": 0,
        },
        warm_up=(
            "HAR input: no packet timing, so behavioural rules (beaconing, "
            "exfil shape) cannot fire. Content findings are unaffected."
        ),
        advisories=collect_advisories(evidences),
    ))

    inventory = build_inventory(series)
    if inventory.hosts and not args.no_inventory:
        print(render_inventory(inventory))

    if args.json:
        write_json(Path(args.json), findings, evidences, redactor=redactor,
                   inventory=inventory)
        print(f"\nwrote {args.json}", file=sys.stderr)
    return 0


def _pruning_floors() -> dict:
    """Domains where a SINGLE observation can still be a finding.

    Derived from the inspector registry rather than hardcoded, so adding
    inspectors to a domain automatically stops its singletons being pruned.

    The two kinds of domain need opposite answers. A behaviour-only channel
    with one observation can say nothing, so pruning it is pure gain —
    measured on 20 minutes of real browsing, 97% of DNS channels held fewer
    than six observations and could never support a cadence finding. But one
    injected MAVLink disarm is a single message on its own channel, and it is
    the most serious thing the tool detects.

    The CLI previously passed `min_observations=1` for everything, which
    defeated the pruning `group_into_series` exists to do.
    """
    from inspectors import INSPECTOR_STACKS

    return {domain: 1 for domain, stack in INSPECTOR_STACKS.items() if stack}


def _merged_stats(sources, observations: int) -> dict:
    merged = {"frames": 0, "decoded": 0, "tcp": 0, "udp": 0, "dns": 0}
    for source in sources:
        for key, value in getattr(source, "stats", {}).items():
            if key in merged and isinstance(value, int):
                merged[key] += value
    if not merged["frames"]:
        merged["frames"] = merged["decoded"] = observations
    return merged


def _explain(args, findings, redactor):
    """Optional model-written explanations. Returns (narratives, notes).

    EVERY failure path returns computed-only output. A backend that is down,
    a model that answers with prose instead of JSON, a narrative citing a
    measurement that does not exist — all of them end here with a note in
    the advisories and the report unchanged. The analysis never depends on
    the model being available, which is what makes it safe to default the
    flag off and safe to turn on.
    """
    if not getattr(args, "explain", False) or not findings:
        return {}, []

    from agents import LLMError, REMOTE_PROVIDERS, build, explain_findings
    from out.report import _coalesce

    # Explain what will actually be PRINTED. The report collapses findings
    # that share a rule and a host, and only the group lead is rendered — so
    # explaining `findings[:limit]` spent model calls on findings nobody
    # would see and attached narratives to ids the renderer never looks up.
    # The symptom was a verified explanation that silently failed to appear.
    leads = [lead for lead, _siblings in _coalesce(findings)]

    notes = []
    if args.llm_provider in REMOTE_PROVIDERS:
        # Said once, plainly. A capture carries hostnames, SNIs and DNS
        # names that cannot be redacted because they are the subject matter;
        # sending them to a hosted model is a disclosure decision.
        notes.append(
            f"--llm-provider {args.llm_provider} sends prompts OFF this "
            f"machine. Declared secrets are redacted first, but hostnames, "
            f"SNIs and DNS names are not — they are what is being "
            f"explained. Use the default local provider for traffic you do "
            f"not own."
        )

    try:
        llm = build(
            provider=args.llm_provider,
            model=args.llm_model,
            url=args.llm_url,
            api_key=args.llm_key,
            timeout=args.llm_timeout,
        )
    except LLMError as error:
        return {}, notes + [f"explanations unavailable: {error}"]

    result = explain_findings(
        llm, leads, redactor=redactor, limit=args.explain_limit
    )
    notes.extend(result.notes())
    if result.ok:
        notes.append(
            f"{result.ok} of {min(len(leads), args.explain_limit)} "
            f"explanation(s) verified against the computed measurements "
            f"({result.model})"
        )
    return result.narratives, notes


def _investigate(args, series, evidences, ctx, redactor):
    """Level 2: model-directed measurement, printed after the findings.

    Prints the probes AND their results, including the refusals, so the
    reader can see what was asked as well as what came back. A hypothesis
    the numbers did not support is a real outcome and is labelled as one
    rather than quietly omitted.
    """
    from agents import LLMError, build, investigate
    from out.narrate import _names

    try:
        llm = build(
            provider=args.llm_provider, model=args.llm_model,
            url=args.llm_url, api_key=args.llm_key, timeout=args.llm_timeout,
        )
    except LLMError as error:
        print(f"\n  investigation unavailable: {error}", file=sys.stderr)
        return

    runs = investigate(
        llm, series, evidences, ctx, redactor=redactor,
        targets=args.investigate, names=_names(series),
    )
    if not runs:
        return

    print("\n── MODEL-DIRECTED INVESTIGATION " + "─" * 37)
    print("  The hypotheses below were written by the model; every number")
    print("  was measured by this tool after the hypothesis was committed to.")
    for run in runs:
        print("")
        for line in run.render():
            print(line)


def _explain_capture(args, series, evidences, findings, stats, redactor,
                     source_name):
    """Prose summary of the whole report, printed after the report itself.

    Order matters: the computed narration prints first and this follows it,
    so a reader meets the evidence before the paraphrase and any
    disagreement between them is visible on one screen.
    """
    from agents import LLMError, build, explain_capture
    from out.narrate import narrate

    try:
        llm = build(
            provider=args.llm_provider, model=args.llm_model,
            url=args.llm_url, api_key=args.llm_key, timeout=args.llm_timeout,
        )
    except LLMError as error:
        print(f"\n  capture summary unavailable: {error}", file=sys.stderr)
        return

    report = narrate(series, evidences, findings, stats=stats,
                     redactor=redactor, source_name=source_name,
                     top_n=args.top)
    narrative, error = explain_capture(llm, report, stats)
    if narrative is None:
        print(f"\n  capture summary unavailable: {error}", file=sys.stderr)
        return

    print("\n── IN PLAIN LANGUAGE " + "─" * 48)
    print(f"  (written by {narrative.model}; the computed report above is "
          f"the evidence)")
    for line in _wrap_text(narrative.summary):
        print(line)
    if narrative.reasoning:
        print("")
        for line in _wrap_text(narrative.reasoning):
            print(line)


def _wrap_text(text, width=70, indent="  "):
    words, lines, current = text.split(), [], indent
    for word in words:
        if len(current) + len(word) + 1 > width and current.strip():
            lines.append(current.rstrip())
            current = indent + word
        else:
            current = f"{current} {word}" if current.strip() else indent + word
    if current.strip():
        lines.append(current.rstrip())
    return lines


def _tunables(args: argparse.Namespace) -> dict:
    """Thresholds live in Context.config, not in code, so a deployment can
    retune without a patch."""
    config = {}
    for pair in args.set or ():
        key, _, value = pair.partition("=")
        try:
            config[key] = float(value)
        except ValueError:
            config[key] = value
    return config



def _add_shared_flags(parser: argparse.ArgumentParser) -> None:
    """Flags that mean the same thing for a file and for an interface.

    Declared here rather than via an argparse parent because a parent built
    from `read` would drag in its required `capture` positional. Kept to the
    ones that genuinely apply both ways: tshark profiles and keylogs need a
    file, so they stay on `read`.
    """
    parser.add_argument(
        "--baseline",
        help="SQLite channel-history file, for rarity",
    )
    parser.add_argument(
        "--scope", metavar="FILE",
        help="an authorization scope file (net:/host:/ref:/not-before: lines). "
             "Live capture is narrowed to the in-scope networks before "
             "recording; the report tags every address in or out of scope and "
             "warns when the capture reached a party that was never in bounds",
    )
    parser.add_argument(
        "--evidence", metavar="FILE",
        help="after the report, write a tamper-evident JSON manifest: SHA-256 "
             "of the source capture and of the report, plus provenance (tool "
             "version, git commit, operator, vantage, scope) — a chain of "
             "custody anyone can recompute",
    )
    parser.add_argument(
        "--evidence-sign", action="store_true",
        help="also GPG detach-sign the evidence manifest (best-effort)",
    )
    parser.add_argument("--burst-gap", type=float, default=0.050)
    parser.add_argument("--retain-payloads", action="store_true")
    parser.add_argument("--unsafe-show-secrets", action="store_true")
    parser.add_argument("--max-memory-mb", type=int, default=2048)
    parser.add_argument(
        "--stream", action="store_true",
        help="report continuously from sliding windows instead of once at "
             "the end — for a long session",
    )
    parser.add_argument("--window", type=float, default=300.0)
    parser.add_argument("--emit-every", type=float, default=60.0)
    parser.add_argument("--max-channels", type=int, default=20000)
    parser.add_argument("--max-per-channel", type=int, default=10000)
    parser.add_argument("--no-narrative", action="store_true")
    parser.add_argument(
        "--glossary", "--explain-terms", dest="glossary", action="store_true",
        help="append plain-language definitions of the technical terms this "
             "report used — contextual (only terms that appeared), offline, "
             "and code-written, unlike the model-based --explain",
    )
    parser.add_argument("--enrich-asn", metavar="TSV")
    parser.add_argument("--enrich-cloud", metavar="JSON", action="append")
    parser.add_argument("--enrich-oui", metavar="MANUF")
    parser.add_argument("--html", metavar="PATH")
    parser.add_argument("--wireshark-lua", metavar="PATH")
    parser.add_argument("--top", type=int, default=12)
    parser.add_argument("--trace", type=int, default=0, metavar="N")
    parser.add_argument("--no-inventory", action="store_true")
    parser.add_argument("--json")
    parser.add_argument("--colorfilters")
    parser.add_argument("--filters")
    parser.add_argument("--bpf", metavar="PATH")
    parser.add_argument("--explain", action="store_true")
    parser.add_argument("--explain-capture", action="store_true")
    parser.add_argument("--explain-limit", type=int, default=10)
    parser.add_argument("--investigate", type=int, default=0, metavar="N")
    parser.add_argument("--llm-provider", default="ollama")
    parser.add_argument("--llm-model", default="")
    parser.add_argument("--llm-url", default="")
    parser.add_argument("--llm-key", default=None)
    parser.add_argument("--llm-timeout", type=float, default=180.0)
    parser.add_argument("--out", default="report", choices=("report", "soc"))
    parser.add_argument("--soc-url")
    parser.add_argument("--soc-key")
    # Default dest, because `_tunables` reads `args.set`; renaming it
    # here left the live path crashing on a flag it shares.
    parser.add_argument("--set", action="append", metavar="KEY=VALUE")
    # Flags the live path never uses but the shared analysis tail reads.
    parser.set_defaults(
        keylog=None, http=False, modbus=False, dnp3=False, mavlink=False,
        mavlink_any_port=False, can=False, ble=False, lorawan=False,
        lorawan_any_port=False, dtn=False, dtn_any_port=False, limit=None,
    )


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="semantiq",
        description="read a capture, interpret it, say what it noticed",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    read = sub.add_parser("read", help="analyse a pcap/pcapng file")
    read.add_argument(
        "capture",
        help="a .pcap/.pcapng capture, or a .har exported from Burp, "
             "mitmproxy or browser devtools",
    )
    read.add_argument(
        "--baseline",
        help="SQLite channel-history file. Without it, rarity-gated rules "
             "cannot fire.",
    )
    read.add_argument(
        "--scope", metavar="FILE",
        help="an authorization scope file (net:/host:/ref: lines); the report "
             "tags each address in or out of scope and warns on out-of-scope "
             "parties",
    )
    read.add_argument(
        "--evidence", metavar="FILE",
        help="write a tamper-evident JSON manifest (SHA-256 of the capture and "
             "the report, plus provenance) — a recomputable chain of custody",
    )
    read.add_argument(
        "--evidence-sign", action="store_true",
        help="also GPG detach-sign the evidence manifest (best-effort)",
    )
    read.add_argument(
        "--http",
        action="store_true",
        help="add a tshark-backed HTTP content pass (auth, cookies, tokens). "
             "Implied by --keylog.",
    )
    read.add_argument(
        "--modbus",
        action="store_true",
        help="add a tshark-backed Modbus/TCP pass (commands, unit and "
             "function enumeration, scan-cycle timing)",
    )
    read.add_argument(
        "--max-memory-mb", type=int, default=2048,
        help="hard ceiling on this process. Exceeding it fails the analysis "
             "with advice rather than letting the OOM killer choose a victim "
             "(default: 2048). 0 disables.",
    )
    read.add_argument(
        "--limit", type=int, default=0,
        help="analyse only the first N observations. For sampling a large "
             "capture; the truncation is reported, never silent.",
    )
    read.add_argument(
        "--stream",
        action="store_true",
        help="replay through the sliding windower instead of analysing the "
             "whole capture at once. Produces what a live run would, because "
             "the windower uses event time rather than wall-clock.",
    )
    read.add_argument(
        "--window", type=float, default=300.0,
        help="seconds of history each window carries (default: 300)",
    )
    read.add_argument(
        "--emit-every", type=float, default=60.0,
        help="seconds between window emissions (default: 60)",
    )
    read.add_argument(
        "--max-per-channel", type=int, default=10_000,
        help="observation cap per channel. On a busy link the cap binds "
             "before the time window does, narrowing the effective window — "
             "which is reported (default: 10000)",
    )
    read.add_argument(
        "--max-channels", type=int, default=20_000,
        help="channel cap before the windower sheds load; exceeding it is "
             "reported, never silent (default: 20000)",
    )
    read.add_argument(
        "--mavlink",
        action="store_true",
        help="add a MAVLink pass (command injection, position integrity). "
             "Uses a native parser — Wireshark has no MAVLink dissector.",
    )
    read.add_argument(
        "--mavlink-any-port",
        action="store_true",
        help="try every UDP datagram for MAVLink, not just the usual ports",
    )
    read.add_argument(
        "--can",
        action="store_true",
        help="add a CAN-bus pass (arbitration-id inventory, injected ids, "
             "error-frame storms). Native parser for SocketCAN captures.",
    )
    read.add_argument(
        "--ble",
        action="store_true",
        help="add a Bluetooth LE advertising pass (device inventory, novel "
             "public advertisers). Native parser for BLE-LL sniffer captures.",
    )
    read.add_argument(
        "--lorawan",
        action="store_true",
        help="add a LoRaWAN pass over a gateway's Semtech UDP backhaul "
             "(frame-counter replay, novel devices). Needs no SDR.",
    )
    read.add_argument(
        "--lorawan-any-port",
        action="store_true",
        help="try every UDP datagram for the LoRaWAN packet-forwarder "
             "protocol, not just port 1700",
    )
    read.add_argument(
        "--dtn",
        action="store_true",
        help="add a DTN / Bundle Protocol v7 pass (novel source endpoint "
             "ids, unsecured bundles). Reads bundles over UDP 4556 — a "
             "convergence layer, or the pcap-encapsulation bridge.",
    )
    read.add_argument(
        "--dtn-any-port",
        action="store_true",
        help="try every UDP datagram for BPv7 bundles, not just port 4556",
    )
    read.add_argument(
        "--dnp3",
        action="store_true",
        help="add a tshark-backed DNP3 pass (control commands, restarts, "
             "unsolicited-reporting suppression, address enumeration)",
    )
    read.add_argument(
        "--keylog",
        help="NSS TLS keylog from YOUR OWN client (SSLKEYLOGFILE). Enables "
             "assisted mode: tshark decrypts, and the content inspectors see "
             "plaintext. Only for your own client against an authorized target.",
    )
    read.add_argument(
        "--unsafe-show-secrets",
        action="store_true",
        help="write extracted tokens and cookies UNMASKED. Off by default so "
             "a findings file is not a credential file.",
    )
    read.add_argument(
        "--burst-gap",
        type=float,
        default=0.050,
        help="seconds; gap that closes an application-data burst. Too low "
             "fragments one message into several observations and "
             "manufactures a false cadence (default: 0.05)",
    )
    read.add_argument(
        "--retain-payloads",
        action="store_true",
        help="keep payload bytes from the native reader, for entropy "
             "analysis of cleartext protocols",
    )
    read.add_argument(
        "--no-narrative",
        action="store_true",
        help="suppress the observation report and print findings only",
    )
    read.add_argument(
        "--top", type=int, default=12,
        help="rows per ranked section in the observation report (default: 12)",
    )
    read.add_argument(
        "--trace", type=int, default=0, metavar="N",
        help="exchange-by-exchange trace of the N busiest channels: size, "
             "direction, inter-arrival gap and the activity shape they are "
             "consistent with. Works on encrypted channels — size and "
             "timing survive encryption.",
    )
    read.add_argument(
        "--no-inventory",
        action="store_true",
        help="skip the endpoint/parameter inventory section",
    )
    read.add_argument(
        "--glossary", "--explain-terms", dest="glossary", action="store_true",
        help="append plain-language definitions of the technical terms this "
             "report used — contextual (only terms that appeared), offline, "
             "and code-written. Unlike --explain, no model is involved.",
    )
    read.add_argument(
        "--enrich-asn", metavar="TSV",
        help="IP-to-ASN dataset (five-column TSV, .gz accepted) for "
             "offline 'announced by' attribution of public endpoints",
    )
    read.add_argument(
        "--enrich-cloud", metavar="JSON", action="append",
        help="a cloud provider's published range file (AWS ip-ranges.json, "
             "GCP cloud.json, or Azure ServiceTags), auto-detected; "
             "repeatable, one per provider",
    )
    read.add_argument(
        "--enrich-oui", metavar="MANUF",
        help="MAC-vendor dataset (Wireshark 'manuf' format or IEEE oui.csv, "
             ".gz accepted) to name LAN devices by their hardware vendor",
    )
    # -- model-assisted explanation (optional, off by default) ----------
    #
    # Off by default on purpose. The computed report is the product; this
    # only rephrases it. Nothing else in the tool imports `agents/`, so the
    # analysis is byte-identical whether or not a model is configured.
    read.add_argument(
        "--explain",
        action="store_true",
        help="add plain-language explanations using a language model. "
             "Every claim is checked against the computed measurements and "
             "discarded if it cites anything that was not measured.",
    )
    read.add_argument(
        "--llm-provider", default="ollama",
        help="model backend: ollama (default, local), openai (any "
             "OpenAI-compatible endpoint), huggingface, echo. "
             "Hosted backends send the prompt off this machine.",
    )
    read.add_argument(
        "--llm-model", default="",
        help="model name, e.g. qwen-abl for ollama or "
             "Qwen/Qwen2.5-7B-Instruct for huggingface",
    )
    read.add_argument(
        "--llm-url", default="",
        help="base URL for the backend; lets --llm-provider openai point at "
             "vLLM, llama.cpp, LM Studio or any compatible server",
    )
    read.add_argument(
        "--llm-key", default=None,
        help="API key. Falls back to HF_TOKEN or OPENAI_API_KEY. Never "
             "needed for a local Ollama.",
    )
    read.add_argument(
        "--llm-timeout", type=float, default=180.0,
        help="seconds to wait for the model (default: 180)",
    )
    read.add_argument(
        "--explain-limit", type=int, default=10,
        help="most findings to explain, severity-ordered (default: 10)",
    )
    read.add_argument(
        "--explain-capture",
        action="store_true",
        help="also summarise the whole observation report in prose",
    )
    read.add_argument(
        "--investigate", type=int, default=0, metavar="N",
        help="model-directed analysis of the N channels that scored highest "
             "without firing a rule. The model proposes a falsifiable "
             "hypothesis and which measurements would test it; this tool "
             "performs them and the model then judges its own hypothesis "
             "against the results. Implies a model backend.",
    )
    read.add_argument("--json", help="write findings + all channel measurements")
    read.add_argument(
        "--html", metavar="PATH",
        help="write the report as one self-contained HTML page: the same "
             "text, with section navigation and every technical term "
             "explained on hover. Loads no scripts or remote resources.",
    )
    read.add_argument(
        "--wireshark-lua", metavar="PATH",
        help="write findings as an annotations file for the bundled "
             "Wireshark plugin (wireshark/semantiq.lua): inside Wireshark, "
             "filter on semantiq.severity, add semantiq.title as a column, "
             "and read each packet's verdicts in its protocol tree",
    )
    read.add_argument(
        "--wifi-csv", metavar="PATH",
        help="write the full access-point table (every BSSID: SSID, security, "
             "PMF, band/channel, signal, clients, WPS, generation, beacons, "
             "vendor) as CSV for a spreadsheet",
    )
    read.add_argument(
        "--wifi-ssid", metavar="NAME",
        help="focus the wireless sections on access points whose SSID contains "
             "NAME (case-insensitive); the capture-wide summary is unchanged",
    )
    read.add_argument(
        "--wifi-bssid", metavar="MAC",
        help="focus the wireless sections on one access point by BSSID",
    )
    read.add_argument("--colorfilters", help="write a Wireshark colorfilters file")
    read.add_argument("--filters", help="write plain display filters, one per line")
    read.add_argument(
        "--bpf", metavar="PATH",
        help="write a BPF capture filter per finding (and a combined one), to "
             "re-capture the flagged flows live: `dumpcap -f`, `tcpdump`, or "
             "`live --filter`. Matches flows by address/port, not exact packets.",
    )
    read.add_argument("--out", choices=("report", "soc"), default="report")
    read.add_argument("--soc-url",
                      help="HTTP event-collector endpoint (JSON via POST)")
    read.add_argument("--soc-key", help="SOC API key")
    read.add_argument("--soc-host", default="semantiq-sensor", help="host field on SOC events")
    read.add_argument(
        "--set",
        action="append",
        metavar="KEY=VALUE",
        help="override a tunable, e.g. --set periodicity.dispersion_decay=4.0",
    )
    read.set_defaults(func=cmd_read)

    diff = sub.add_parser(
        "diff",
        help="compare two captures: new hosts, endpoints, zones, findings",
        description=(
            "Compare a capture against a reference capture. \"New\" always "
            "means present in the second file and absent from the first — a "
            "literal comparison of the two files, not a rarity judgement. "
            "The baseline, if given, is read for scoring and never written."
        ),
    )
    diff.add_argument("reference", help="the reference capture (the before)")
    diff.add_argument("capture", help="the capture to compare (the after)")
    diff.add_argument("--baseline",
                      help="SQLite channel-history file, read-only here")
    diff.add_argument("--top", type=int, default=12)
    diff.add_argument("--burst-gap", type=float, default=0.050)
    diff.add_argument("--max-memory-mb", type=int, default=2048)
    diff.add_argument("--set", action="append", metavar="KEY=VALUE")
    diff.set_defaults(func=cmd_diff)

    # `live` reuses every output and tuning flag from `read` by adding the
    # same parser twice is not possible, so the shared ones are declared
    # here deliberately rather than inherited — argparse parents would drag
    # in `capture` as a required positional.
    live = sub.add_parser(
        "live",
        help="capture from an interface and interpret it",
        description=(
            "Capture live and interpret it exactly as a file would be. "
            "Requires dumpcap or tcpdump; this tool does not capture "
            "directly and never needs root. Capture only on networks you "
            "administer, or your own traffic to an authorized target."
        ),
    )
    live.add_argument(
        "iface",
        help="interface to capture on, e.g. lo — or 'auto' to have the tool "
             "propose the busiest physical NIC for you to confirm",
    )
    live.add_argument(
        "-y", "--yes", action="store_true",
        help="with 'auto', accept the proposed interface without a prompt "
             "(required when not attached to a terminal)",
    )
    live.add_argument(
        "--exclude-self-session", action="store_true",
        help="exclude the operator's own SSH session (from $SSH_CONNECTION) "
             "from the capture, so the report does not record your keystrokes",
    )
    live.add_argument(
        "--duration", type=float, default=None, metavar="SECONDS",
        help="stop after this many seconds of wall-clock time",
    )
    live.add_argument(
        "--frames", type=int, default=None, metavar="N",
        help="stop after this many frames",
    )
    live.add_argument(
        "--filter", default="", metavar="BPF",
        help="capture filter, passed to the capture program, e.g. "
             "'tcp port 8080'",
    )
    live.add_argument(
        "--snaplen", type=int, default=262144,
        help="bytes captured per frame (default: 262144, the whole frame)",
    )
    live.add_argument(
        "--tool", default=None, choices=("dumpcap", "tcpdump"),
        help="capture program to use (default: dumpcap if present)",
    )
    live.add_argument(
        "--on-posture-change", action="store_true",
        help="don't capture immediately — wait, watching this host's posture "
             "passively, and start the capture only when a change fires "
             "(see --trigger). Pairs with --duration/--frames to bound the "
             "capture the trigger starts. Turns a posture event into evidence.",
    )
    live.add_argument(
        "--poll", type=float, default=10.0, metavar="SECONDS",
        help="with --on-posture-change, re-read the posture every SECONDS "
             "(default: 10)",
    )
    live.add_argument(
        "--trigger", default="high", choices=("high", "medium", "low"),
        help="with --on-posture-change, the lowest severity that fires the "
             "capture (default: high — new gateway/resolver, a new tap, or "
             "ARP spoofing)",
    )
    live.add_argument(
        "--arm-time", type=float, default=None, metavar="SECONDS",
        help="with --on-posture-change, give up and exit if nothing fires "
             "within SECONDS (default: wait until Ctrl-C)",
    )
    _add_shared_flags(live)
    live.set_defaults(func=cmd_live)

    ifaces = sub.add_parser(
        "interfaces",
        aliases=["ifaces"],
        help="read and report this host's interfaces (the starter step)",
        description=(
            "List this host's network interfaces and say what can be captured "
            "on each — the first thing to run on a freshly cloned host. Reads "
            "them passively from /sys/class/net, so nothing is put on the wire; "
            "by default it also runs a dumpcap/tcpdump -D probe, which opens "
            "the devices to confirm the capture program sees them but still "
            "sends nothing (--no-probe skips even that, the quietest mode). It "
            "reports state, link, MAC, MTU and the kernel's byte counters, "
            "flags monitor-mode and promiscuous interfaces, says whether "
            "capture works without root, and prints the exact 'live' command "
            "to run next. It never captures and never needs root."
        ),
    )
    ifaces.add_argument(
        "--no-probe", action="store_true",
        help="do not run dumpcap/tcpdump -D; read /sys/class/net only "
             "(the quietest option — opens no device)",
    )
    ifaces.add_argument(
        "--json", action="store_true",
        help="emit the inventory as JSON instead of the report",
    )
    ifaces.add_argument(
        "--watch", type=float, default=None, metavar="SECONDS",
        help="after the report, re-read every SECONDS and print only changes "
             "(promiscuous/monitor-mode toggles, new or removed interfaces, "
             "carrier flaps) — passive sniffer/topology-change detection",
    )
    ifaces.add_argument(
        "--for", dest="for_seconds", type=float, default=None, metavar="SECONDS",
        help="with --watch, stop watching after this many seconds "
             "(default: until Ctrl-C)",
    )
    ifaces.set_defaults(func=cmd_interfaces)

    host = sub.add_parser(
        "host",
        help="passive dossier of this host (identity, neighbours, services)",
        description=(
            "Report what this host is and already knows, read passively from "
            "/proc and /sys — its own addresses and MACs, the neighbours it "
            "has resolved (ARP/ND cache), its default gateway and DNS "
            "resolvers, and the TCP/UDP ports it is listening on. Nothing is "
            "put on the wire and nothing is scanned: this is the host's own "
            "view of itself, the context a capture is taken in. Run it before "
            "capturing to know your vantage, or on its own as a standalone "
            "read of the box."
        ),
    )
    host.add_argument(
        "--enrich-oui", metavar="MANUF",
        help="an offline MAC-vendor dataset (Wireshark 'manuf' or nmap "
             "mac-prefixes) used to name each neighbour's maker; "
             "VM/container/randomised-MAC classification works without it",
    )
    host.add_argument(
        "--json", action="store_true",
        help="emit the dossier as JSON instead of the report",
    )
    host.set_defaults(func=cmd_host)

    posture = sub.add_parser(
        "posture",
        help="baseline this host's posture and show what changed since",
        description=(
            "Record this host's security-relevant posture to a file, or show "
            "what has changed since that baseline. The posture is the subset "
            "of the dossier whose CHANGE matters: own addresses, default "
            "gateway, DNS resolvers, listening TCP/UDP services, resolved "
            "neighbours, and each interface's promiscuous/monitor-mode flags. "
            "Run 'posture --save' once on a known-good host (a fresh VM, say); "
            "run plain 'posture' later to diff the live posture against it. It "
            "names the dangerous transitions for what they mean — a new "
            "gateway or resolver (redirection), an interface going promiscuous "
            "or monitor (a tap), a neighbour's MAC moving under a stable IP "
            "(ARP spoofing), a new listener (new exposure). Read entirely from "
            "/proc and /sys: the diff sends nothing and scans nothing."
        ),
    )
    posture.add_argument(
        "--save", action="store_true",
        help="record the current posture as the baseline (to --baseline, or "
             "the default per-host path) instead of diffing against it",
    )
    posture.add_argument(
        "--baseline", metavar="PATH", default=None,
        help="baseline file to read or write "
             "(default: ~/.local/state/tid-semantiq/posture-<host>.json)",
    )
    posture.add_argument(
        "--for", dest="for_iface", metavar="IFACE", default=None,
        help="record IFACE as the capture vantage in the posture",
    )
    posture.add_argument(
        "--watch", type=float, default=None, metavar="SECONDS",
        help="re-read the posture every SECONDS and print only what changed "
             "since the previous reading — continuous passive monitoring "
             "(ARP-spoofing, a new tap, a moved gateway). Captures nothing; "
             "to capture on a change, use 'live <iface> --on-posture-change'",
    )
    posture.add_argument(
        "--for-time", dest="for_seconds", type=float, default=None,
        metavar="SECONDS",
        help="with --watch, stop watching after this many seconds "
             "(default: until Ctrl-C)",
    )
    posture.add_argument(
        "--min-level", default="low", choices=("high", "medium", "low", "info"),
        help="with --watch, the lowest severity to print (default: low — "
             "drops routine ARP-cache aging and other 'info' churn)",
    )
    posture.add_argument(
        "--json", action="store_true",
        help="emit the posture (with --save) or the change list as JSON",
    )
    posture.set_defaults(func=cmd_posture)

    monitor = sub.add_parser(
        "monitor",
        help="interpret an eBPF/XDP flow feed (behavioural tier, line rate)",
        description=(
            "Read newline-delimited JSON flow records (one per burst) from a "
            "kernel eBPF/XDP program and run the behavioural scorer on them. "
            "For a link too fast for per-packet capture. A lower-fidelity "
            "tier: timing, volume and direction only — no payload, so no "
            "content or TLS-shape analysis. See capture/bpf/ for the kernel "
            "half and the record contract."
        ),
    )
    monitor.add_argument(
        "--from", dest="from_file", metavar="PATH",
        help="read flow records from a file instead of stdin",
    )
    _add_shared_flags(monitor)
    monitor.set_defaults(func=cmd_monitor)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except MemoryError:
        print(
            f"\nout of memory at the {args.max_memory_mb} MB cap.\n"
            "  This capture is too large to analyse whole. Either:\n"
            "    --stream              window it instead of buffering it all\n"
            "    --limit N             analyse the first N observations\n"
            "    --max-memory-mb M     raise the cap, if the machine has room\n"
            "  Streaming is the right answer for a multi-gigabyte capture; its\n"
            "  memory is bounded by --max-channels rather than by file size.",
            file=sys.stderr,
        )
        return 3


if __name__ == "__main__":
    sys.exit(main())
