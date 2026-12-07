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
    HostIdentity,
    Neighbor,
    Service,
    _hex_to_ipv4,
    arp_table,
    default_gateways,
    host_identity,
    host_roles,
    listening_services,
    render_host,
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
