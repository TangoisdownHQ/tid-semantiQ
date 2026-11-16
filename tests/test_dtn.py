"""DTN / Bundle Protocol v7 — a native CBOR parser, read over a convergence
layer or across the pcap-encapsulation bridge.

`test_cbor_malformed_never_raises` is the one that matters most: the decoder
runs on attacker-influenced bytes with a hard nesting/item ceiling, and a
hostile bundle must return None rather than raise or loop. `test_bpsec_...`
tests the provenance gate's nuance — a BPSec-secured bundle has an
authenticated source, so a novel one must NOT fire the rogue rule.
"""

from __future__ import annotations

import random
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from capture.base import group_into_series
from capture.dtn import DtnSource, cbor_decode, parse_bundle
from core.baseline import SqliteBaseline
from core.model import Context, Direction
from core.primitives import stack_for
from core.score import run
from inspectors import inspectors_for
from ontology import ONTOLOGIES
from tools.make_dtn_pcap import (
    NODE1,
    NODE2,
    PROFILES,
    ROGUE,
    bundle,
    cbor,
    datagram,
    eid_dtn,
    write_pcap,
)

_FLOORS = {"dtn": 1}


def _pcap(tmp: Path, profile: str, seed: int = 1) -> Path:
    path = tmp / f"dtn-{profile}-{seed}.pcap"
    write_pcap(path, PROFILES[profile](random.Random(seed)))
    return path


def _analyse(path: Path, baseline):
    series = list(group_into_series(
        DtnSource(path).observations(), min_observations=1, min_by_domain=_FLOORS))
    ctx = Context(now=max((s.end or 0.0) for s in series), baseline=baseline)
    return run(series, ONTOLOGIES, ctx)


def _rules(findings):
    return {f.rule_id for f in findings}


# -- CBOR + bundle decoding -------------------------------------------------


def test_cbor_roundtrips_the_bundle_structure():
    blocks = cbor_decode(bundle(NODE2, NODE1, 7))
    assert isinstance(blocks, list)
    assert isinstance(blocks[0], list) and blocks[0][0] == 7     # version
    # payload block is the last, type 1
    assert blocks[-1][0] == 1


def test_cbor_malformed_never_raises():
    rng = random.Random(5)
    for _ in range(2000):
        n = rng.randint(0, 48)
        buf = bytes(rng.randint(0, 255) for _ in range(n))
        cbor_decode(buf)                            # must not raise or hang
        parse_bundle(buf)


def test_primary_block_decoded():
    b = parse_bundle(bundle(NODE2, NODE1, 3, payload=b"hello-dtn"))
    assert b is not None
    assert b.version == 7
    assert b.source == "dtn://node1/telemetry"
    assert b.destination == "dtn://node2/sink"
    assert b.payload_len == len(b"hello-dtn")
    assert b.has_bpsec is False


def test_ipn_and_none_endpoint_ids():
    # Build a bundle whose source is an ipn-scheme EID and dest is dtn:none.
    raw = b"\x9f" + cbor([7, 0, 0, [1, 0], [2, [5, 1]], [1, 0], [0, 0],
                          3600000]) + cbor([1, 1, 0, 0, b"x"]) + b"\xff"
    b = parse_bundle(raw)
    assert b is not None
    assert b.source == "ipn:5.1"
    assert b.destination == "dtn:none"


def test_bpsec_block_is_detected():
    b = parse_bundle(bundle(NODE2, NODE1, 1, secured=True))
    assert b is not None
    assert b.has_bpsec is True
    assert 11 in b.block_types                      # BIB present


def test_not_a_bundle_is_none():
    assert parse_bundle(cbor([1, 2, 3])) is None        # not a BPv7 primary
    assert parse_bundle(cbor("just a string")) is None


# -- channel model ----------------------------------------------------------


def test_identity_is_the_source_endpoint_id():
    with tempfile.TemporaryDirectory() as d:
        obs = list(DtnSource(_pcap(Path(d), "normal")).observations())
        assert obs
        assert all(o.channel.initiator.kind == "dtn_eid" for o in obs)
        assert all(o.channel.responder.kind == "dtn_eid" for o in obs)
        assert all(o.direction is Direction.EGRESS for o in obs)


# -- findings ---------------------------------------------------------------


def test_novel_source_is_flagged():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        baseline = SqliteBaseline(tmp / "dtn.db")
        _analyse(_pcap(tmp, "normal"), baseline)
        findings, _ = _analyse(_pcap(tmp, "rogue", seed=2), baseline)
        assert "dtn.provenance.novel_source" in _rules(findings)
        rogue = next(f for f in findings
                     if f.rule_id == "dtn.provenance.novel_source")
        assert rogue.channel.initiator.value == "dtn://rogue/inject"


def test_known_source_is_inventory_not_provenance():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        baseline = SqliteBaseline(tmp / "dtn.db")
        _analyse(_pcap(tmp, "normal"), baseline)
        findings, _ = _analyse(_pcap(tmp, "normal", seed=9), baseline)
        rules = _rules(findings)
        assert "dtn.provenance.novel_source" not in rules
        assert "dtn.inventory.bundle_observed" in rules


def test_secured_novel_source_is_demoted():
    """A BPSec-secured bundle has an authenticated source, so a novel secured
    source must NOT raise the rogue rule — the boost drops it below threshold."""
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        baseline = SqliteBaseline(tmp / "dtn.db")
        _analyse(_pcap(tmp, "normal"), baseline)
        secured_rogue = PROFILES["normal"](random.Random(1)) + [
            datagram(1_795_600_000.0 + i, bundle(NODE2, ROGUE, i, secured=True))
            for i in range(3)
        ]
        path = tmp / "secured-rogue.pcap"
        write_pcap(path, secured_rogue)
        findings, _ = _analyse(path, baseline)
        rogue = [f for f in findings
                 if f.rule_id == "dtn.provenance.novel_source"
                 and f.channel.initiator.value == "dtn://rogue/inject"]
        assert not rogue, "a BPSec-authenticated novel source should not fire"


def test_novel_admin_record_is_flagged_separately():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        baseline = SqliteBaseline(tmp / "dtn.db")
        _analyse(_pcap(tmp, "normal"), baseline)
        findings, _ = _analyse(_pcap(tmp, "admin", seed=2), baseline)
        assert "dtn.provenance.novel_admin_source" in _rules(findings)


def test_domain_added_no_new_primitive():
    assert {p.name for p in stack_for("dtn")} == {
        "periodicity", "burstiness", "rarity", "fanout.dest_eid",
    }
    assert {i.name for i in inspectors_for("dtn")} == {"rf.dtn_bundle"}


def _run_all():
    import traceback

    tests = sorted((n, f) for n, f in globals().items()
                   if n.startswith("test_") and callable(f))
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print(f"  ok    {name}")
        except Exception:
            failed += 1
            print(f"  FAIL  {name}")
            traceback.print_exc()
    print(f"\n{len(tests) - failed}/{len(tests)} passed")
    return failed


if __name__ == "__main__":
    sys.exit(1 if _run_all() else 0)
