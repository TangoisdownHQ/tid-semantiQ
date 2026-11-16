#!/usr/bin/env python3
"""Synthesise a SocketCAN capture (LINKTYPE_CAN_SOCKETCAN).

Each record is one 16-octet `struct can_frame`: the 32-bit id and its flag bits
BIG-ENDIAN (the trap — see capture/can.py), a length, three padding octets, and
eight data octets. The normal profile is a handful of ECUs emitting fixed ids
on fixed cycles; the inject profile adds an arbitration id the bus has never
carried and a short burst of error frames.

    python3 tools/make_can_pcap.py out/can.pcap --profile normal
    python3 tools/make_can_pcap.py out/can.pcap --profile inject
"""

from __future__ import annotations

import argparse
import random
import struct
from pathlib import Path
from typing import List, Tuple

#: LINKTYPE_CAN_SOCKETCAN. Hardcoded rather than imported so the generator runs
#: as a standalone script with nothing on sys.path but itself.
LINKTYPE_CAN_SOCKETCAN = 227

BASE_TS = 1_793_000_000.0
Frame = Tuple[float, bytes]

_FLAG_EFF = 0x80000000
_FLAG_RTR = 0x40000000
_FLAG_ERR = 0x20000000


def can_record(arb_id: int, data: bytes, *, extended: bool = False,
               rtr: bool = False, error: bool = False) -> bytes:
    """One SocketCAN frame. Id and flags big-endian, 8 data octets padded."""
    mask = 0x1FFFFFFF if extended else 0x7FF
    raw = arb_id & mask
    if extended:
        raw |= _FLAG_EFF
    if rtr:
        raw |= _FLAG_RTR
    if error:
        raw |= _FLAG_ERR
    payload = b"" if rtr else data[:8]
    header = raw.to_bytes(4, "big") + bytes([len(payload), 0, 0, len(payload)])
    return header + payload.ljust(8, b"\x00")


#: (arbitration id, period seconds, data) — a plausible powertrain-ish set.
_ECUS = [
    (0x100, 0.010, b"\x01\x02\x03\x04"),     # 100 Hz
    (0x200, 0.100, b"\xAA\xBB"),             # 10 Hz
    (0x3FF, 0.050, b"\x00\x00\x00\x00\x10"), # 20 Hz
]


def profile_normal(rng: random.Random) -> List[Frame]:
    frames: List[Frame] = []
    for arb_id, period, data in _ECUS:
        ts = BASE_TS
        for _ in range(60):
            jitter = rng.uniform(-period * 0.02, period * 0.02)
            frames.append((ts + jitter, can_record(arb_id, data)))
            ts += period
    frames.sort(key=lambda f: f[0])
    return frames


def profile_inject(rng: random.Random) -> List[Frame]:
    """A normal bus, plus an id never seen on it and an error-frame burst."""
    frames = profile_normal(rng)

    ts = BASE_TS + 1.0
    for i in range(8):                            # a novel id, injected fast
        frames.append((ts + i * 0.005,
                       can_record(0x666, b"\xDE\xAD\xBE\xEF")))
    ts = BASE_TS + 2.0
    for i in range(15):                           # an error-frame storm
        frames.append((ts + i * 0.001, can_record(0x000, b"", error=True)))

    frames.sort(key=lambda f: f[0])
    return frames


PROFILES = {"normal": profile_normal, "inject": profile_inject}


def write_pcap(path: Path, frames: List[Frame]) -> None:
    with path.open("wb") as handle:
        handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0,
                                 262144, LINKTYPE_CAN_SOCKETCAN))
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
    parser.add_argument("--seed", type=int, default=20261115)
    args = parser.parse_args()

    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    frames = PROFILES[args.profile](random.Random(args.seed))
    write_pcap(out, frames)
    print(f"{out}: {len(frames)} frames, profile={args.profile}")
    return 0


if __name__ == "__main__":
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    raise SystemExit(main())
