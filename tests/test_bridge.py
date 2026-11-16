"""The pcap-encapsulation bridge.

The bridge is the answer to the SDR cliff: it does not demodulate anything, it
takes frames another toolchain has already recovered and wraps each as a UDP
datagram in an ordinary pcap, choosing an encapsulation an existing semantiQ
source already reads. These tests assert the round-trip — recovered frames in,
the same frames out of the matching source — for both off-air LoRa and
RF-carried DTN, which is the whole point: no second analysis path.
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from capture.bridge import ENCAPSULATIONS, DTN_PORT, encapsulate, write_pcap
from capture.dtn import DtnSource
from capture.lora import LoraSource
from capture.pcapfile import LINKTYPE_ETHERNET, read_frames
from tools.make_dtn_pcap import NODE1, NODE2, bundle
from tools.make_lora_pcap import data_up


def test_lorawan_encap_round_trips_through_lora_source():
    """Raw PHYPayloads recovered off the air, wrapped as Semtech backhaul, are
    read by LoraSource exactly as a real gateway capture — counters intact."""
    phys = [(1_795_000_000.0 + i, data_up(i + 1)) for i in range(6)]
    wrapped = encapsulate(phys, "lorawan")
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "lora_air.pcap"
        assert write_pcap(path, wrapped) == 6
        obs = list(LoraSource(path).observations())
        assert [o.attrs["fcnt"] for o in obs] == ["1", "2", "3", "4", "5", "6"]


def test_dtn_encap_round_trips_through_dtn_source():
    bundles = [(1_795_000_000.0 + i, bundle(NODE2, NODE1, i)) for i in range(4)]
    wrapped = encapsulate(bundles, "dtn")
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "dtn.pcap"
        assert write_pcap(path, wrapped) == 4
        obs = list(DtnSource(path).observations())
        assert len(obs) == 4
        assert all(o.attrs["source_eid"] == "dtn://node1/telemetry" for o in obs)


def test_udp_encap_uses_the_given_port():
    frames = [(1_795_000_000.0, b"\x00\x01\x02")]
    wrapped = encapsulate(frames, "udp", port=5555)
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "u.pcap"
        write_pcap(path, wrapped)
        # Read it back and confirm the UDP destination port is 5555.
        from capture.decode import decode_ip, decode_udp

        (_, _, lt, frame), = list(read_frames(path))
        assert lt == LINKTYPE_ETHERNET
        seg = decode_udp(decode_ip(lt, frame).payload)
        assert seg.dport == 5555


def test_dtn_default_port_is_4556():
    frames = [(1_795_000_000.0, bundle(NODE2, NODE1, 0))]
    wrapped = encapsulate(frames, "dtn")
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "d.pcap"
        write_pcap(path, wrapped)
        from capture.decode import decode_ip, decode_udp

        (_, _, lt, frame), = list(read_frames(path))
        seg = decode_udp(decode_ip(lt, frame).payload)
        assert seg.dport == DTN_PORT == 4556


def test_everything_is_ethernet_ipv4_udp():
    """The bridge invents no link type — the pcap is standard Ethernet, so any
    tool reads it, not just semantiQ."""
    frames = [(1_795_000_000.0 + i, b"payload") for i in range(3)]
    wrapped = encapsulate(frames, "udp", port=9000)
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "e.pcap"
        write_pcap(path, wrapped)
        for _, _, linktype, _frame in read_frames(path):
            assert linktype == LINKTYPE_ETHERNET


def test_unknown_encapsulation_is_rejected():
    try:
        encapsulate([(0.0, b"x")], "smoke-signals")
    except ValueError as error:
        assert "smoke-signals" in str(error)
    else:
        raise AssertionError("unknown encapsulation should raise ValueError")


def test_encapsulations_are_the_advertised_set():
    assert set(ENCAPSULATIONS) == {"lorawan", "dtn", "udp"}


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
