#!/usr/bin/env python3
"""Synthesise a DTN / Bundle Protocol v7 capture (bundles over UDP 4556).

Each datagram carries one CBOR-encoded BPv7 bundle — a primary block plus a
payload block, and for the `secured` profile a BPSec integrity block. The
`normal` profile is one node bundling to another; `rogue` adds a bundle from a
source endpoint id the network has never carried; `secured` carries BPSec so
the novel-source rule is demoted; `admin` sends an administrative record from a
new source.

This is ordinary IP/UDP (LINKTYPE_ETHERNET): a DTN agent's convergence-layer
traffic, or the output of `tools/encapsulate.py --encap dtn`. Either way it is
captured with no radio.

    python3 tools/make_dtn_pcap.py out/dtn.pcap --profile normal
    python3 tools/make_dtn_pcap.py out/dtn.pcap --profile rogue
    python3 tools/make_dtn_pcap.py out/dtn.pcap --profile secured
"""

from __future__ import annotations

import argparse
import random
import struct
from pathlib import Path
from typing import Any, List, Tuple

DTN_PORT = 4556
BASE_TS = 1_795_500_000.0
Frame = Tuple[float, bytes]

#: Bundle processing control flags.
FLAG_ADMIN_RECORD = 0x0002


# --------------------------------------------------------------------------
# a minimal CBOR encoder, enough for BPv7
# --------------------------------------------------------------------------


def _head(major: int, arg: int) -> bytes:
    mt = major << 5
    if arg < 24:
        return bytes([mt | arg])
    if arg < 0x100:
        return bytes([mt | 24, arg])
    if arg < 0x10000:
        return bytes([mt | 25]) + arg.to_bytes(2, "big")
    if arg < 0x100000000:
        return bytes([mt | 26]) + arg.to_bytes(4, "big")
    return bytes([mt | 27]) + arg.to_bytes(8, "big")


def cbor(value: Any) -> bytes:
    if isinstance(value, bool):                 # bool before int (bool is int)
        return bytes([0xF5 if value else 0xF4])
    if isinstance(value, int):
        if value >= 0:
            return _head(0, value)
        return _head(1, -1 - value)
    if isinstance(value, (bytes, bytearray)):
        return _head(2, len(value)) + bytes(value)
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _head(3, len(raw)) + raw
    if isinstance(value, list):
        return _head(4, len(value)) + b"".join(cbor(v) for v in value)
    raise TypeError(f"cannot encode {type(value)}")


def cbor_indefinite_array(items: List[bytes]) -> bytes:
    """A CBOR indefinite-length array (0x9f ... 0xff) — the bundle envelope."""
    return b"\x9f" + b"".join(items) + b"\xff"


# --------------------------------------------------------------------------
# BPv7 bundle construction
# --------------------------------------------------------------------------


def eid_dtn(ssp: str) -> list:
    return [1, ssp]              # dtn://...


def eid_none() -> list:
    return [1, 0]               # dtn:none


def primary_block(dest: list, source: list, seq: int, *, flags: int = 0,
                  lifetime_ms: int = 86_400_000) -> bytes:
    # [version, flags, crc_type, dest, source, report_to, [time, seq], lifetime]
    return cbor([7, flags, 0, dest, source, eid_none(), [0, seq], lifetime_ms])


def payload_block(data: bytes) -> bytes:
    # [block_type=1, block_number=1, flags=0, crc_type=0, data]
    return cbor([1, 1, 0, 0, data])


def bpsec_bib_block(block_number: int = 2) -> bytes:
    # A Block Integrity Block (type 11) — its presence is all the reader needs.
    return cbor([11, block_number, 0, 0, b"\x82\x01\x00"])


def bundle(dest: list, source: list, seq: int, *, payload: bytes = b"telemetry",
           flags: int = 0, secured: bool = False) -> bytes:
    blocks = [primary_block(dest, source, seq, flags=flags)]
    if secured:
        blocks.append(bpsec_bib_block())
    blocks.append(payload_block(payload))
    return cbor_indefinite_array(blocks)


# --------------------------------------------------------------------------
# IP/UDP framing
# --------------------------------------------------------------------------


def _eth(payload: bytes) -> bytes:
    return b"\x02\x00\x00\x00\x00\x01\x02\x00\x00\x00\x00\x02\x08\x00" + payload


def _ipv4(src: str, dst: str, payload: bytes) -> bytes:
    return struct.pack(
        ">BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0, 64, 17, 0,
        bytes(int(o) for o in src.split(".")),
        bytes(int(o) for o in dst.split(".")),
    ) + payload


def _udp(sport: int, dport: int, payload: bytes) -> bytes:
    return struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload


def datagram(ts: float, b: bytes) -> Frame:
    return (ts, _eth(_ipv4("10.80.0.9", "10.80.0.1",
                           _udp(40000, DTN_PORT, b))))


# --------------------------------------------------------------------------
# profiles
# --------------------------------------------------------------------------

NODE1 = eid_dtn("//node1/telemetry")
NODE2 = eid_dtn("//node2/sink")
ROGUE = eid_dtn("//rogue/inject")


def profile_normal(rng: random.Random, *, secured: bool = False) -> List[Frame]:
    frames: List[Frame] = []
    ts = BASE_TS
    for seq in range(30):
        frames.append(datagram(ts, bundle(NODE2, NODE1, seq, secured=secured)))
        ts += 20.0 + rng.uniform(-1.0, 1.0)
    return frames


def profile_secured(rng: random.Random) -> List[Frame]:
    return profile_normal(rng, secured=True)


def profile_rogue(rng: random.Random) -> List[Frame]:
    frames = profile_normal(rng)
    ts = BASE_TS + 5.0
    for seq in range(3):
        frames.append(datagram(ts, bundle(NODE2, ROGUE, seq)))
        ts += 2.0
    frames.sort(key=lambda f: f[0])
    return frames


def profile_admin(rng: random.Random) -> List[Frame]:
    """An administrative record from a new source — a forged status/custody
    signal is how a bundle network is misdirected."""
    frames = profile_normal(rng)
    ts = BASE_TS + 5.0
    for seq in range(2):
        frames.append(datagram(ts, bundle(NODE1, ROGUE, seq,
                                           flags=FLAG_ADMIN_RECORD,
                                           payload=b"\x01\x00")))
        ts += 2.0
    frames.sort(key=lambda f: f[0])
    return frames


PROFILES = {"normal": profile_normal, "rogue": profile_rogue,
            "secured": profile_secured, "admin": profile_admin}


def write_pcap(path: Path, frames: List[Frame]) -> None:
    with path.open("wb") as handle:
        handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0,
                                 262144, 1))        # LINKTYPE_ETHERNET
        for ts, data in frames:
            seconds = int(ts)
            handle.write(struct.pack("<IIII", seconds,
                                     int((ts - seconds) * 1_000_000),
                                     len(data), len(data)))
            handle.write(data)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("output")
    parser.add_argument("--profile", choices=sorted(PROFILES), default="normal")
    parser.add_argument("--seed", type=int, default=20261116)
    args = parser.parse_args()

    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    frames = PROFILES[args.profile](random.Random(args.seed))
    write_pcap(out, frames)
    print(f"{out}: {len(frames)} frames, profile={args.profile}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
