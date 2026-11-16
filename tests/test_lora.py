"""LoRaWAN — a native parser that needs no SDR, read off a gateway's backhaul.

The architectural claim here is `test_no_sdr_plain_udp`: the capture is
ordinary IP/UDP to port 1700, so the whole thing works on a `dumpcap` of a
gateway's uplink. The headline finding is `test_counter_regression_is_high`:
LoRaWAN's replay defence is a cleartext monotonic frame counter, readable with
no key, and a counter that goes backwards is the replay signature.
"""

from __future__ import annotations

import random
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from capture.base import group_into_series
from capture.lora import LoraSource, parse_phypayload
from core.baseline import SqliteBaseline
from core.model import Context, Direction
from core.primitives import stack_for
from core.score import run
from inspectors import inspectors_for
from ontology import ONTOLOGIES
from tools.make_lora_pcap import (
    PROFILES,
    data_up,
    join_request,
    write_pcap,
)

_FLOORS = {"lorawan": 1}


def _pcap(tmp: Path, profile: str, seed: int = 1) -> Path:
    path = tmp / f"lora-{profile}-{seed}.pcap"
    write_pcap(path, PROFILES[profile](random.Random(seed)))
    return path


def _analyse(path: Path, baseline):
    series = list(group_into_series(
        LoraSource(path).observations(), min_observations=1, min_by_domain=_FLOORS))
    ctx = Context(now=max((s.end or 0.0) for s in series), baseline=baseline)
    return run(series, ONTOLOGIES, ctx)


def _rules(findings):
    return {f.rule_id for f in findings}


# -- PHYPayload decoding ----------------------------------------------------


def test_data_up_header_decoded():
    frame = parse_phypayload(data_up(42, fport=2, adr=True))
    assert frame is not None
    assert frame.mtype == 2
    assert frame.dev_addr == "0x26011F88"        # DEV_ADDR reversed for display
    assert frame.fcnt == 42
    assert frame.fport == 2
    assert frame.adr is True
    assert frame.payload_len == 6                # FRMPayload, encrypted


def test_join_request_decoded():
    frame = parse_phypayload(join_request())
    assert frame is not None
    assert frame.mtype == 0
    assert frame.dev_eui == "0x0004A30B001C0530"


def test_truncated_phypayload_is_none():
    assert parse_phypayload(b"\x40\x01") is None
    assert parse_phypayload(b"") is None


def test_malformed_input_never_raises():
    rng = random.Random(11)
    for _ in range(500):
        n = rng.randint(0, 40)
        parse_phypayload(bytes(rng.randint(0, 255) for _ in range(n)))


# -- the architectural claim ------------------------------------------------


def test_no_sdr_plain_udp():
    """The capture is ordinary Ethernet/IP/UDP — a gateway backhaul, not an
    SDR dump — so the frames carry LINKTYPE_ETHERNET and decode via the shared
    IP/UDP path."""
    import capture.lora as module

    assert "tshark" not in module.__dict__
    with tempfile.TemporaryDirectory() as d:
        src = LoraSource(_pcap(Path(d), "normal"))
        obs = list(src.observations())
        assert obs
        # FRMPayload is encrypted: reported as a size, never as plaintext.
        assert all(o.attrs["encrypted"] is True for o in obs)
        assert all("fcnt" in o.attrs for o in obs)


def test_identity_is_the_device_not_the_gateway():
    with tempfile.TemporaryDirectory() as d:
        obs = list(LoraSource(_pcap(Path(d), "normal")).observations())
        assert obs
        assert all(o.channel.initiator.kind == "lorawan_devaddr" for o in obs)
        assert all(o.channel.responder.kind == "lorawan_gateway" for o in obs)
        # An uplink is EGRESS from the device.
        assert all(o.direction is Direction.EGRESS for o in obs)


# -- findings ---------------------------------------------------------------


def test_counter_regression_is_high():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        baseline = SqliteBaseline(tmp / "lora.db")
        findings, _ = _analyse(_pcap(tmp, "replay"), baseline)
        assert "lorawan.replay.counter_regression" in _rules(findings)
        replay = next(f for f in findings
                      if f.rule_id == "lorawan.replay.counter_regression")
        assert replay.severity.value == "high"
        facts = replay.evidence.by_name("rf.lorawan_replay").facts
        assert int(facts["frame_counter"]) < int(facts["previous_counter"])


def test_counter_regression_needs_no_rarity():
    """The replay rule is an integrity rule, not a novelty rule: it fires on a
    cold baseline with nothing learned, because a backwards counter is wrong on
    its own terms."""
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        findings, _ = _analyse(_pcap(tmp, "replay"), SqliteBaseline(tmp / "x.db"))
        assert "lorawan.replay.counter_regression" in _rules(findings)


def test_normal_uplinks_do_not_regress():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        baseline = SqliteBaseline(tmp / "lora.db")
        findings, _ = _analyse(_pcap(tmp, "normal"), baseline)
        assert "lorawan.replay.counter_regression" not in _rules(findings)


def test_novel_join_is_flagged():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        baseline = SqliteBaseline(tmp / "lora.db")
        _analyse(_pcap(tmp, "normal"), baseline)             # learn the device
        findings, _ = _analyse(_pcap(tmp, "join", seed=3), baseline)
        assert "lorawan.device.novel_join" in _rules(findings)


def test_domain_added_no_new_primitive():
    assert {p.name for p in stack_for("lorawan")} == {
        "periodicity", "burstiness", "rarity", "fanout.fport",
    }
    assert {i.name for i in inspectors_for("lorawan")} == {
        "rf.lorawan_replay", "rf.lorawan_device",
    }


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
