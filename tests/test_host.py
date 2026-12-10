"""The host-aware layer: who "us" is, and what the capture's vantage means.

THE POINT OF THIS FILE is the vantage verdict. A live capture now carries a
HostIdentity, and the one thing a blind capture can never say is whether this
host is even a party to the traffic. When none of the addresses are ours, the
report must say so — a mirror/tap/monitor vantage, watching other people —
because that is a different act in law, not a detail.

Nothing here opens an interface or sends a packet. The identity readers are
exercised against the real /proc and /sys on the test host (and skip cleanly
where those do not exist), and the verdict/provenance are driven from a
hand-built HostIdentity so they test the logic, not the machine.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from capture.host import (
    SEVERITIES,
    DeviceFingerprint,
    HostIdentity,
    HostPosture,
    Neighbor,
    PostureChange,
    Service,
    _hex_to_ipv4,
    arp_table,
    capture_posture,
    changes_at_least,
    default_baseline_path,
    default_gateways,
    diff_posture,
    fingerprint_mac,
    fingerprint_neighbours,
    host_identity,
    host_roles,
    listening_services,
    posture_from_dict,
    posture_to_dict,
    render_host,
    render_posture_diff,
    resolvers,
    ssh_session_bpf,
)
from out.narrate import _endpoint_detail, _host_detail, _overview, _verdict

# Reuse the verdict test's series builder — same shape the real path feeds.
from tests.test_verdict import _net


def _identity(ipv4, iface="eth0", macs=frozenset()):
    return HostIdentity(
        hostname="testbox", kernel="Linux 6.0-test", iface=iface,
        macs=set(macs), ipv4=set(ipv4), ipv6=set(), gateways=["10.0.0.1"],
        captured_at=1_700_000_000.0, iface_ipv4=next(iter(ipv4), None),
    )


# --------------------------------------------------------------------------
# identity primitives
# --------------------------------------------------------------------------


def test_owns_matches_ip_and_mac_case_insensitively():
    ident = _identity({"10.0.0.5"}, macs={"aa:bb:cc:dd:ee:ff"})
    assert ident.owns("10.0.0.5")
    assert ident.owns("AA:BB:CC:DD:EE:FF")
    assert not ident.owns("203.0.113.9")
    assert not ident.owns(None)


def test_summary_is_scoped_to_the_vantage_not_the_whole_host():
    ident = _identity({"10.0.0.5"})
    ident.ipv6 = {"fe80::1", "2001:db8::1"}
    text = ident.summary()
    assert "eth0" in text and "10.0.0.5" in text
    assert "more address" in text          # the other three are summarised, not listed


def test_hex_to_ipv4_decodes_proc_little_endian():
    # /proc/net/tcp writes 127.0.0.1 as 0100007F (little-endian).
    assert _hex_to_ipv4("0100007F") == "127.0.0.1"
    assert _hex_to_ipv4("notahexaddr") is None


# --------------------------------------------------------------------------
# the vantage verdict — the headline feature
# --------------------------------------------------------------------------


def _verdict_text(series, identity):
    return " ".join("\n".join(
        _verdict(series, {"host_identity": identity},
                 {s.channel.responder.value: "" for s in series})).split())


def test_verdict_flags_a_third_party_vantage_when_we_own_nothing():
    """We are 192.0.2.99; the capture is 10.0.0.5 -> 203.0.113.9. Neither is
    us, so this is someone else's traffic — the report must say so."""
    series = [_net("10.0.0.5", "203.0.113.9")]
    text = _verdict_text(series, _identity({"192.0.2.99"}))
    assert "does not involve this host" in text.lower() or \
           "none of this traffic involves this host" in text.lower()
    assert "mirror, tap or monitor" in text


def test_verdict_confirms_we_are_a_party_when_we_own_an_endpoint():
    series = [_net("10.0.0.5", "203.0.113.9")]
    text = _verdict_text(series, _identity({"10.0.0.5"}))
    assert "this host is a party" in text
    assert "mirror, tap or monitor" not in text


def test_verdict_vantage_is_silent_without_an_identity():
    """A file read carries no host identity, so no vantage line appears."""
    series = [_net("10.0.0.5", "203.0.113.9")]
    text = " ".join("\n".join(_verdict(series, {}, {})).split())
    assert "mirror, tap or monitor" not in text
    assert "this host is a party" not in text


# --------------------------------------------------------------------------
# provenance (#6) — the report records its own vantage
# --------------------------------------------------------------------------


def test_overview_stamps_provenance_when_identity_is_present():
    series = [_net("10.0.0.5", "203.0.113.9")]
    lines = _overview(series, {"host_identity": _identity({"10.0.0.5"})},
                      "live:eth0")
    text = "\n".join(lines)
    assert "source" in text and "live:eth0" in text
    assert "vantage" in text and "testbox" in text
    assert "captured" in text


def test_overview_has_no_provenance_for_a_file_read():
    series = [_net("10.0.0.5", "203.0.113.9")]
    text = "\n".join(_overview(series, {}, "capture.pcap"))
    assert "capture.pcap" in text
    assert "vantage" not in text


# --------------------------------------------------------------------------
# self-session filter
# --------------------------------------------------------------------------


def test_ssh_session_filter_excludes_the_login_connection():
    saved = os.environ.get("SSH_CONNECTION")
    os.environ["SSH_CONNECTION"] = "198.51.100.4 51000 10.0.0.5 22"
    try:
        bpf = ssh_session_bpf()
    finally:
        if saved is None:
            os.environ.pop("SSH_CONNECTION", None)
        else:
            os.environ["SSH_CONNECTION"] = saved
    assert bpf is not None
    assert bpf.startswith("not (")
    for token in ("198.51.100.4", "10.0.0.5", "51000", "22"):
        assert token in bpf, (token, bpf)


def test_ssh_session_filter_is_none_outside_a_session():
    saved = os.environ.pop("SSH_CONNECTION", None)
    try:
        assert ssh_session_bpf() is None
    finally:
        if saved is not None:
            os.environ["SSH_CONNECTION"] = saved


# --------------------------------------------------------------------------
# the dossier readers — smoke against the real host, typed and passive
# --------------------------------------------------------------------------


def test_identity_reader_returns_a_populated_host():
    ident = host_identity("lo")
    assert isinstance(ident.hostname, str) and ident.hostname
    # On Linux, loopback carries 127.0.0.1, so the host must own it.
    if os.path.exists("/sys/class/net/lo"):
        assert ident.owns("127.0.0.1"), sorted(ident.ipv4)


def test_proc_readers_return_lists_without_touching_the_network():
    assert isinstance(arp_table(), list)
    assert isinstance(default_gateways(), list)
    assert isinstance(resolvers(), list)
    assert isinstance(listening_services(), list)


def test_render_host_names_the_box_and_its_sections():
    ident = _identity({"10.0.0.5"})
    text = render_host(
        ident,
        [Neighbor(ip="10.0.0.9", mac="aa:bb:cc:dd:ee:01", iface="eth0",
                  incomplete=False)],
        [("eth0", "10.0.0.1")],
        ["10.0.0.1"],
        [Service(proto="tcp", ip="0.0.0.0", port=22)],
    )
    assert "host dossier" in text and "testbox" in text
    assert "no packet sent" in text
    assert "10.0.0.9" in text                 # the neighbour
    assert "22" in text                       # the listening port


def test_host_module_sends_nothing():
    """The module may read /proc, /sys and ioctl for an address, but must not
    connect, bind to a peer, or transmit."""
    import inspect

    import capture.host as host

    text = inspect.getsource(host)
    for forbidden in ("sendto", "sendall", ".connect(", ".send(", "SOCK_RAW"):
        assert forbidden not in text, forbidden


# --------------------------------------------------------------------------
# endpoint role-labelling — naming peers by what they are to this host
# --------------------------------------------------------------------------


def test_host_roles_prioritises_self_then_gateway_resolver_then_neighbour():
    ident = _identity({"10.0.0.5"})
    roles = host_roles(
        ident,
        neighbors=[Neighbor("10.0.0.9", "aa:bb:cc:dd:ee:09", "eth0", False),
                   Neighbor("10.0.0.7", "00:00:00:00:00:00", "eth0", True)],
        gateways=[("eth0", "10.0.0.1")],
        resolver_ips=["10.0.0.1", "10.0.0.2"],
    )
    assert roles["10.0.0.5"] == "this host"
    assert roles["10.0.0.1"] == "your gateway and DNS resolver"   # both
    assert roles["10.0.0.2"] == "your DNS resolver"
    assert "neighbour" in roles["10.0.0.9"]
    assert "10.0.0.7" not in roles                                 # incomplete ARP


def test_endpoint_dossier_labels_a_known_role():
    series = [_net("10.0.0.5", "10.0.0.1")]
    text = "\n".join(_endpoint_detail(
        series, {}, {}, 12, None, None, {"10.0.0.1": "your gateway"}))
    assert "role" in text and "your gateway" in text


def test_host_dossier_labels_this_host():
    series = [_net("10.0.0.5", "203.0.113.9")]
    text = "\n".join(_host_detail(
        series, {}, {}, 12, None, None, None, {"10.0.0.5": "this host"}))
    assert "role" in text and "this host" in text


def test_role_labels_are_absent_without_host_context():
    """A file read passes no roles, so no role line appears."""
    series = [_net("10.0.0.5", "203.0.113.9")]
    text = "\n".join(_endpoint_detail(series, {}, {}, 12))
    assert "    role " not in text


# --------------------------------------------------------------------------
# posture baseline + diff — the dossier as a tripwire
# --------------------------------------------------------------------------


def _posture(**overrides):
    """A baseline posture; override any field to describe a drifted host."""
    base = dict(
        hostname="testbox", kernel="Linux 6.0-test", captured_at=1_700_000_000.0,
        ipv4=["10.0.0.5"], ipv6=[],
        gateways=[("eth0", "10.0.0.1")],
        resolvers=["10.0.0.1"],
        neighbours={"10.0.0.9": "aa:bb:cc:dd:ee:09"},
        services=[("tcp", "0.0.0.0", 22)],
        interfaces={"eth0": {"promisc": False, "monitor": False, "up": True,
                             "mac": "aa:bb:cc:dd:ee:ff", "kind": "ethernet"}},
    )
    base.update(overrides)
    return HostPosture(**base)


def test_capture_posture_is_populated_and_passive():
    p = capture_posture()
    assert isinstance(p, HostPosture)
    assert isinstance(p.hostname, str) and p.hostname
    assert isinstance(p.interfaces, dict)
    assert isinstance(p.services, list)
    # link-local must have been dropped from the address lists
    assert not any(a.lower().startswith("fe80:") for a in p.ipv6)
    assert not any(a.startswith("169.254.") for a in p.ipv4)


def test_posture_roundtrips_through_dict():
    p = _posture(ipv6=["2001:db8::1"])
    back = posture_from_dict(posture_to_dict(p))
    assert back.hostname == p.hostname
    assert back.ipv4 == p.ipv4 and back.ipv6 == p.ipv6
    assert back.gateways == p.gateways          # tuples survive the round trip
    assert back.neighbours == p.neighbours
    assert back.services == p.services
    assert back.interfaces == p.interfaces


def test_posture_from_dict_tolerates_a_partial_file():
    p = posture_from_dict({"hostname": "x"})
    assert p.hostname == "x"
    assert p.gateways == [] and p.neighbours == {} and p.services == []


def test_diff_posture_no_change_is_empty():
    assert diff_posture(_posture(), _posture()) == []


def test_diff_posture_flags_a_new_gateway_high():
    changes = diff_posture(_posture(), _posture(gateways=[("eth0", "10.0.0.254")]))
    high = [c for c in changes if c.severity == "high" and c.category == "gateway"]
    assert any("10.0.0.254" in c.message for c in high)


def test_diff_posture_flags_a_new_resolver_high():
    changes = diff_posture(_posture(), _posture(resolvers=["10.0.0.1", "8.8.8.8"]))
    assert any(c.severity == "high" and c.category == "resolver"
               and "8.8.8.8" in c.message for c in changes)


def test_diff_posture_flags_promiscuous_mode_high():
    new = _posture(interfaces={"eth0": {"promisc": True, "monitor": False,
                                        "up": True, "mac": "aa:bb:cc:dd:ee:ff",
                                        "kind": "ethernet"}})
    changes = diff_posture(_posture(), new)
    assert any(c.severity == "high" and "promiscuous" in c.message
               for c in changes)


def test_diff_posture_flags_arp_mac_change_as_spoofing_high():
    new = _posture(neighbours={"10.0.0.9": "de:ad:be:ef:00:01"})
    changes = diff_posture(_posture(), new)
    spoof = [c for c in changes if c.severity == "high"
             and c.category == "neighbour"]
    assert spoof and "ARP spoofing" in spoof[0].message


def test_diff_posture_flags_a_new_listening_service_medium():
    new = _posture(services=[("tcp", "0.0.0.0", 22), ("tcp", "0.0.0.0", 8080)])
    changes = diff_posture(_posture(), new)
    assert any(c.severity == "medium" and c.category == "service"
               and "8080" in c.message for c in changes)


def test_diff_posture_new_neighbour_is_low_and_removal_is_info():
    added = diff_posture(_posture(), _posture(
        neighbours={"10.0.0.9": "aa:bb:cc:dd:ee:09",
                    "10.0.0.20": "aa:bb:cc:dd:ee:20"}))
    assert any(c.severity == "low" and "10.0.0.20" in c.message for c in added)
    gone = diff_posture(_posture(), _posture(neighbours={}))
    assert any(c.severity == "info" and "10.0.0.9" in c.message for c in gone)


def test_diff_posture_sorts_most_severe_first():
    # a low (new neighbour) and a high (new gateway) at once
    new = _posture(gateways=[("eth0", "10.0.0.254")],
                   neighbours={"10.0.0.9": "aa:bb:cc:dd:ee:09",
                               "10.0.0.20": "aa:bb:cc:dd:ee:20"})
    changes = diff_posture(_posture(), new)
    assert changes[0].severity == "high"
    assert changes[-1].severity in ("low", "info")


def test_render_posture_diff_reports_changes_and_the_quiet_case():
    new = _posture(gateways=[("eth0", "10.0.0.254")])
    text = render_posture_diff(_posture(), new, diff_posture(_posture(), new))
    assert "posture diff" in text and "testbox" in text
    assert "no packet sent" in text
    assert "10.0.0.254" in text and "high" in text

    quiet = render_posture_diff(_posture(), _posture(), [])
    assert "no change" in quiet


def test_default_baseline_path_is_per_host_and_sanitised():
    path = default_baseline_path("vm/01 prod")
    assert path.endswith("posture-vm_01_prod.json")
    assert "tid-semantiq" in path


# --------------------------------------------------------------------------
# capture-on-trigger — the posture change that fires a capture
# --------------------------------------------------------------------------


def _changes():
    return [
        PostureChange("high", "gateway", "new default gateway 10.0.0.254"),
        PostureChange("medium", "service", "new listening service tcp 8080"),
        PostureChange("low", "neighbour", "new neighbour 10.0.0.20"),
        PostureChange("info", "neighbour", "neighbour 10.0.0.9 aged out"),
    ]


def test_changes_at_least_thresholds_on_severity():
    c = _changes()
    assert len(changes_at_least(c, "high")) == 1
    assert len(changes_at_least(c, "medium")) == 2
    assert len(changes_at_least(c, "low")) == 3
    assert len(changes_at_least(c, "info")) == 4


def test_changes_at_least_unknown_level_defaults_to_high():
    # a typo must not silently arm on everything — treat it as the strictest.
    assert len(changes_at_least(_changes(), "HIGH?")) == 1


def test_changes_at_least_empty_input_is_empty():
    assert changes_at_least([], "low") == []


def test_severities_are_ordered_most_severe_first():
    assert SEVERITIES[0] == "high" and SEVERITIES[-1] == "info"


def test_live_exposes_the_on_posture_change_trigger_flags():
    """The capture-on-trigger wiring is reachable from the CLI."""
    import subprocess

    out = subprocess.run(
        [sys.executable, str(ROOT / "semantiq.py"), "live", "--help"],
        capture_output=True, text=True, timeout=30).stdout
    for flag in ("--on-posture-change", "--poll", "--trigger", "--arm-time"):
        assert flag in out, flag


def test_posture_exposes_the_watch_flags():
    import subprocess

    out = subprocess.run(
        [sys.executable, str(ROOT / "semantiq.py"), "posture", "--help"],
        capture_output=True, text=True, timeout=30).stdout
    for flag in ("--watch", "--for-time", "--min-level", "--save"):
        assert flag in out, flag


# --------------------------------------------------------------------------
# passive device fingerprinting — what a neighbour is, from its MAC
# --------------------------------------------------------------------------


def test_fingerprint_names_the_maker_from_a_vendor_lookup():
    fp = fingerprint_mac("3c:5a:b4:11:22:33",
                         vendor_lookup=lambda m: "Google, Inc.")
    assert fp.kind == "physical"
    assert fp.vendor == "Google, Inc."
    assert fp.oui == "3c:5a:b4"


def test_fingerprint_detects_a_vm_oui_without_any_data():
    for mac, maker in (("00:50:56:aa:bb:cc", "VMware"),
                       ("08:00:27:aa:bb:cc", "VirtualBox"),
                       ("52:54:00:aa:bb:cc", "QEMU/KVM"),
                       ("02:42:ac:11:00:02", "Docker")):
        fp = fingerprint_mac(mac)
        assert fp.kind == "virtual", mac
        assert maker in fp.detail, (mac, fp.detail)


def test_fingerprint_flags_a_randomised_mac():
    # locally-administered bit set, not a known VM OUI -> privacy/random.
    fp = fingerprint_mac("ba:9f:10:20:30:40")
    assert fp.kind == "randomized"
    assert "randomised" in fp.detail
    assert fp.vendor == ""


def test_fingerprint_randomised_mac_never_takes_a_wrong_vendor():
    # even with a lookup, a locally-administered MAC carries no real OUI.
    fp = fingerprint_mac("ba:9f:10:20:30:40",
                         vendor_lookup=lambda m: "Should Not Appear")
    assert fp.vendor == "" and fp.kind == "randomized"


def test_fingerprint_multicast_is_not_a_device():
    fp = fingerprint_mac("01:00:5e:00:00:fb")
    assert fp.kind == "multicast"


def test_fingerprint_incomplete_mac_is_unknown():
    fp = fingerprint_mac("")
    assert fp.kind == "unknown"
    assert isinstance(fp, DeviceFingerprint)


def test_fingerprint_neighbours_skips_incomplete_entries():
    neigh = [
        Neighbor("10.0.0.9", "00:50:56:aa:bb:cc", "eth0", False),
        Neighbor("10.0.0.7", "00:00:00:00:00:00", "eth0", True),
    ]
    fps = fingerprint_neighbours(neigh)
    assert "10.0.0.9" in fps and fps["10.0.0.9"].kind == "virtual"
    assert "10.0.0.7" not in fps


def test_render_host_annotates_a_neighbour_with_its_fingerprint():
    ident = _identity({"10.0.0.5"})
    neigh = [Neighbor("10.0.0.9", "00:50:56:aa:bb:cc", "eth0", False)]
    text = render_host(ident, neigh, [("eth0", "10.0.0.1")], ["10.0.0.1"],
                       [], fingerprint_neighbours(neigh))
    assert "VMware" in text


def test_diff_posture_new_neighbour_names_a_vm_deterministically():
    new = _posture(neighbours={"10.0.0.9": "aa:bb:cc:dd:ee:09",
                               "10.0.0.30": "00:50:56:de:ad:01"})
    changes = diff_posture(_posture(), new)
    added = [c for c in changes if "10.0.0.30" in c.message]
    assert added and "VMware" in added[0].message


def _run_all():
    import traceback

    tests = sorted((n, f) for n, f in globals().items()
                   if n.startswith("test_") and callable(f))
    failed = 0
    for name_, fn in tests:
        try:
            fn()
            print(f"  ok    {name_}")
        except Exception:
            failed += 1
            print(f"  FAIL  {name_}")
            traceback.print_exc()
    print(f"\n{len(tests) - failed}/{len(tests)} passed")
    return failed


if __name__ == "__main__":
    sys.exit(1 if _run_all() else 0)
