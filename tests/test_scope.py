"""Authorization scope — parsing, membership, and the report's scope verdict.

THE POINT OF THIS FILE is that the tool enforces the authorisation it was
given, not just the vantage it had. A scope declares what is in bounds; the
parser must read it strictly (a malformed scope is louder than none), the
membership test must place an address correctly, and the report must warn
when the capture reached a party that was never authorised — especially a
public one. Nothing here touches the network; scopes are text and set
membership.
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.scope import Scope, ScopeError, load_scope, parse_scope
from out.narrate import _overview, _verdict

# The same series builder the verdict tests use — real report shape.
from tests.test_verdict import _net


_SAMPLE = """\
# ACME external assessment
ref: ACME-PENTEST-2026-11
note: authorized by the ACME CISO
not-before: 2026-11-01
not-after: 2026-11-30
net: 203.0.113.0/24
net: 2001:db8::/32
host: 192.0.2.10
host: target.example.com
"""


# --------------------------------------------------------------------------
# parsing
# --------------------------------------------------------------------------


def test_parse_reads_every_directive():
    s = parse_scope(_SAMPLE, source="sample")
    assert s.ref == "ACME-PENTEST-2026-11"
    assert "ACME CISO" in s.note
    assert len(s.networks) == 2
    assert "192.0.2.10" in s.host_ips
    assert "target.example.com" in s.host_names
    assert s.not_before is not None and s.not_after is not None
    assert s.not_before < s.not_after


def test_parse_accepts_bare_targets_without_keys():
    s = parse_scope("203.0.113.0/24\n192.0.2.10\nhost.example\n")
    assert len(s.networks) == 1
    assert "192.0.2.10" in s.host_ips
    assert "host.example" in s.host_names


def test_parse_rejects_a_bad_network_loudly():
    try:
        parse_scope("net: 999.0.0.0/8\n")
    except ScopeError:
        return
    assert False, "a bad CIDR must raise ScopeError, not pass silently"


def test_parse_rejects_an_unknown_directive():
    try:
        parse_scope("colour: blue\n")
    except ScopeError:
        return
    assert False, "an unknown directive must raise"


def test_load_empty_scope_is_refused():
    with tempfile.NamedTemporaryFile("w", suffix=".scope", delete=False) as fh:
        fh.write("ref: nothing-in-bounds\n")
        path = fh.name
    try:
        load_scope(path)
    except ScopeError:
        return
    finally:
        os.unlink(path)
    assert False, "an empty scope must not be read as 'everything authorised'"


# --------------------------------------------------------------------------
# membership
# --------------------------------------------------------------------------


def test_contains_ip_matches_network_and_host_ip():
    s = parse_scope(_SAMPLE)
    assert s.contains_ip("203.0.113.9")           # in the /24
    assert s.contains_ip("192.0.2.10")            # explicit host
    assert s.contains_ip("2001:db8::dead")        # in the v6 net
    assert not s.contains_ip("198.51.100.7")      # outside everything
    assert not s.contains_ip("not-an-ip")


def test_classify_splits_and_dedups_preserving_order():
    s = parse_scope(_SAMPLE)
    in_scope, out_scope = s.classify(
        ["203.0.113.9", "198.51.100.7", "203.0.113.9", "192.0.2.10"])
    assert in_scope == ["203.0.113.9", "192.0.2.10"]
    assert out_scope == ["198.51.100.7"]


def test_in_window_brackets_the_dates_and_is_none_without_one():
    s = parse_scope(_SAMPLE)
    assert s.in_window(s.not_before + 1) is True
    assert s.in_window(s.not_before - 1) is False
    assert Scope(networks=[]).in_window(0.0) is None


def test_bpf_lists_nets_and_host_ips_but_not_names():
    s = parse_scope(_SAMPLE)
    bpf = s.bpf()
    assert "net 203.0.113.0/24" in bpf
    assert "host 192.0.2.10" in bpf
    assert "target.example.com" not in bpf        # a name would need a lookup


# --------------------------------------------------------------------------
# the scope verdict in the report
# --------------------------------------------------------------------------


def _verdict_text(series, scope):
    names = {s.channel.responder.value: "" for s in series}
    return " ".join("\n".join(_verdict(series, {"scope": scope}, names)).split())


def test_verdict_warns_on_a_public_out_of_scope_party():
    scope = parse_scope("ref: ENGAGEMENT-1\nnet: 203.0.113.0/24\n")
    series = [_net("203.0.113.5", "8.8.8.8")]   # dest is out of scope and public
    text = _verdict_text(series, scope)
    assert "OUTSIDE" in text
    assert "8.8.8.8" in text


def test_verdict_confirms_when_everything_is_in_scope():
    scope = parse_scope("ref: ENGAGEMENT-1\nnet: 203.0.113.0/24\n")
    series = [_net("203.0.113.5", "203.0.113.9")]
    text = _verdict_text(series, scope)
    assert "within" in text.lower()
    assert "OUTSIDE" not in text


def test_verdict_softens_when_out_of_scope_is_only_private():
    scope = parse_scope("ref: ENGAGEMENT-1\nnet: 203.0.113.0/24\n")
    series = [_net("203.0.113.5", "10.1.2.3")]       # private, not a public target
    text = _verdict_text(series, scope)
    assert "private" in text.lower()


def test_overview_stamps_the_scope_reference():
    series = [_net("203.0.113.5", "203.0.113.9")]
    scope = parse_scope("ref: ENGAGEMENT-7\nnet: 203.0.113.0/24\n")
    text = "\n".join(_overview(series, {"scope": scope}, "cap.pcap"))
    assert "scope" in text and "ENGAGEMENT-7" in text


def test_verdict_has_no_scope_line_without_a_scope():
    series = [_net("203.0.113.5", "198.51.100.9")]
    text = " ".join("\n".join(_verdict(series, {}, {})).split())
    assert "OUTSIDE" not in text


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
