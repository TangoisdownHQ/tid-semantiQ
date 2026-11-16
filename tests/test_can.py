"""CAN bus — a native parser for a genuinely BROADCAST domain.

The lesson this domain adds to MAVLink's: there is no sender identity at all,
so the arbitration id IS the channel, and the finding is a novel id — exactly
the ICS "the source is the finding" shape, with the source reduced to nothing
but the id. `test_known_ids_are_inventory_not_injection` is the gate working
both ways; `test_big_endian_id` is the one most likely to catch a real mistake,
because reading the id little-endian yields a plausible wrong id, not an error.
"""

from __future__ import annotations

import os
import random
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from capture.base import group_into_series
from capture.can import CanSource, parse_can_frame
from core.baseline import SqliteBaseline
from core.model import Context, Direction
from core.primitives import stack_for
from core.score import run
from inspectors import inspectors_for
from ontology import ONTOLOGIES
from tools.make_can_pcap import PROFILES, can_record, write_pcap

_FLOORS = {"can": 1}


def _pcap(tmp: Path, profile: str, seed: int = 1) -> Path:
    path = tmp / f"can-{profile}-{seed}.pcap"
    write_pcap(path, PROFILES[profile](random.Random(seed)))
    return path


def _analyse(path: Path, baseline):
    series = list(group_into_series(
        CanSource(path).observations(), min_observations=1, min_by_domain=_FLOORS))
    ctx = Context(now=max((s.end or 0.0) for s in series), baseline=baseline)
    return run(series, ONTOLOGIES, ctx)


def _rules(findings):
    return {f.rule_id for f in findings}


# -- framing ----------------------------------------------------------------


def test_big_endian_id():
    """SocketCAN stores the id big-endian; reading it little-endian yields a
    plausible wrong id rather than an error."""
    frame = parse_can_frame(can_record(0x123, b"\x01\x02"))
    assert frame is not None
    assert frame.arb_id == 0x123
    assert frame.extended is False
    assert frame.data == b"\x01\x02"
    assert frame.dlc == 2


def test_extended_rtr_and_error_flags():
    ext = parse_can_frame(can_record(0x1ABCDEF, b"\x00", extended=True))
    assert ext is not None and ext.extended and ext.arb_id == 0x1ABCDEF

    rtr = parse_can_frame(can_record(0x200, b"\xFF\xFF", rtr=True))
    assert rtr is not None and rtr.rtr and rtr.data == b""   # RTR carries none

    err = parse_can_frame(can_record(0x000, b"", error=True))
    assert err is not None and err.error


def test_truncated_record_is_none_not_guessed():
    assert parse_can_frame(b"\x00\x00") is None


def test_malformed_input_never_raises():
    """A capture is adversarial input. Every random buffer parses to a frame
    (>= 8 bytes) or to None (shorter), but never raises."""
    rng = random.Random(7)
    for _ in range(500):
        n = rng.randint(0, 20)
        buf = bytes(rng.randint(0, 255) for _ in range(n))
        result = parse_can_frame(buf)
        assert result is None if n < 8 else result is not None


# -- channel model ----------------------------------------------------------


def test_id_is_the_channel_identity():
    with tempfile.TemporaryDirectory() as d:
        src = CanSource(_pcap(Path(d), "normal"))
        obs = list(src.observations())
        assert obs
        assert all(o.channel.initiator.kind == "can_id" for o in obs)
        assert all(o.channel.responder.kind == "can_bus" for o in obs)
        # Broadcast: no pair semantics.
        assert all(o.direction is Direction.BROADCAST for o in obs)
        assert all(o.channel.dims == {"proto": "can"} for o in obs)


# -- findings ---------------------------------------------------------------


def test_novel_id_is_flagged():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        baseline = SqliteBaseline(tmp / "can.db")
        _analyse(_pcap(tmp, "normal"), baseline)             # learn the bus
        findings, _ = _analyse(_pcap(tmp, "inject", seed=2), baseline)
        assert "can.injection.novel_id" in _rules(findings)
        injected = next(f for f in findings
                        if f.rule_id == "can.injection.novel_id")
        assert injected.severity.value == "high"
        assert injected.channel.initiator.value == "0x666"


def test_known_ids_are_inventory_not_injection():
    """The gate works both ways: a known id is inventory, never injection."""
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        baseline = SqliteBaseline(tmp / "can.db")
        _analyse(_pcap(tmp, "normal"), baseline)
        findings, _ = _analyse(_pcap(tmp, "normal", seed=9), baseline)
        rules = _rules(findings)
        assert "can.injection.novel_id" not in rules
        assert "can.inventory.id_observed" in rules


def test_error_frame_storm_is_flagged():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        baseline = SqliteBaseline(tmp / "can.db")
        _analyse(_pcap(tmp, "normal"), baseline)
        findings, _ = _analyse(_pcap(tmp, "inject", seed=2), baseline)
        assert "can.error.bus_fault_volume" in _rules(findings)


def test_domain_added_no_new_primitive():
    assert {p.name for p in stack_for("can")} == {
        "periodicity", "jitter", "burstiness", "rarity",
    }
    assert {i.name for i in inspectors_for("can")} == {"rf.can_frame"}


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
