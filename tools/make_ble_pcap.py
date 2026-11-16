#!/usr/bin/env python3
"""Synthesise a BLE advertising capture (LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR).

Each record is a 10-octet sniffer pseudo-header (RF channel, signal, CRC-valid
flags) followed by the link-layer packet: the advertising Access Address, a
two-octet PDU header, the advertiser address and its AD structures, and a CRC.
The normal profile is a public-address beacon and a couple of random-address
phones; the rogue profile adds a NEW public-address advertiser.

    python3 tools/make_ble_pcap.py out/ble.pcap --profile normal
    python3 tools/make_ble_pcap.py out/ble.pcap --profile rogue
"""

from __future__ import annotations

import argparse
import random
import struct
from pathlib import Path
from typing import List, Tuple

#: LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR, hardcoded so the generator is standalone.
LINKTYPE_BLE_PHDR = 256
ADV_ACCESS_ADDRESS = 0x8E89BED6
BASE_TS = 1_793_500_000.0
Frame = Tuple[float, bytes]

#: PHDR flags: dewhitened | CRC checked | CRC valid.
_PHDR_FLAGS = 0x0001 | 0x0400 | 0x0800


def ad(ad_type: int, value: bytes) -> bytes:
    """One AD structure: length, type, value."""
    return bytes([len(value) + 1, ad_type]) + value


def ad_flags(flags: int = 0x06) -> bytes:
    return ad(0x01, bytes([flags]))


def ad_name(name: str) -> bytes:
    return ad(0x09, name.encode("utf-8"))


def ad_manufacturer(company_id: int, data: bytes) -> bytes:
    return ad(0xFF, struct.pack("<H", company_id) + data)


def _mac_le(mac: str) -> bytes:
    """"AA:BB:CC:DD:EE:FF" -> the six octets in wire (little-endian) order."""
    return bytes(int(o, 16) for o in mac.split(":"))[::-1]


def adv_packet(adv_addr: str, adv_data: bytes, *, pdu_type: int = 0x00,
               random_addr: bool = False) -> bytes:
    """A full LL advertising packet: AA, header, AdvA, AdvData, CRC."""
    header0 = (pdu_type & 0x0F) | (0x40 if random_addr else 0x00)
    payload = _mac_le(adv_addr) + adv_data
    header = bytes([header0, len(payload) & 0x3F])
    crc = b"\x00\x00\x00"                          # not validated by the reader
    return struct.pack("<I", ADV_ACCESS_ADDRESS) + header + payload + crc


def record(ts: float, ll: bytes, *, channel: int = 37,
           signal: int = -55) -> Frame:
    # PHDR: channel(u8) signal(s8) noise(s8) aa_offenses(u8) ref_aa(u32 LE)
    # flags(u16 LE).
    phdr = (bytes([channel]) + struct.pack("<b", signal) + struct.pack("<b", -90)
            + bytes([0]) + struct.pack("<I", ADV_ACCESS_ADDRESS)
            + struct.pack("<H", _PHDR_FLAGS))
    return (ts, phdr + ll)


#: (advertiser address, address is random?, AdvData, period seconds)
_DEVICES = [
    ("C8:1B:AA:11:22:33", False,
     ad_flags() + ad_name("EnvSensor-1") + ad_manufacturer(0x0499, b"\x03\x41"),
     1.0),
    ("6F:2A:3B:4C:5D:6E", True,
     ad_flags() + ad_manufacturer(0x004C, b"\x02\x15" + b"\x00" * 10), 0.5),
    ("7A:9B:1C:2D:3E:4F", True,
     ad_flags() + ad_name("Pixel"), 0.8),
]


def _stream(rng: random.Random, devices) -> List[Frame]:
    frames: List[Frame] = []
    for addr, is_random, data, period in devices:
        ts = BASE_TS
        for _ in range(40):
            jitter = rng.uniform(-period * 0.03, period * 0.03)
            frames.append(record(ts + jitter,
                                  adv_packet(addr, data, random_addr=is_random),
                                  channel=rng.choice((37, 38, 39))))
            ts += period
    frames.sort(key=lambda f: f[0])
    return frames


def profile_normal(rng: random.Random) -> List[Frame]:
    return _stream(rng, _DEVICES)


def profile_rogue(rng: random.Random) -> List[Frame]:
    """Normal traffic, plus a NEW public-address device that appears partway
    through — a stable identity that was not here before."""
    rogue = ("DE:AD:BE:EF:00:01", False,
             ad_flags() + ad_name("rogue-node") + ad_manufacturer(0xFFFF, b"\x00"),
             0.3)
    return _stream(rng, _DEVICES + [rogue])


PROFILES = {"normal": profile_normal, "rogue": profile_rogue}


def write_pcap(path: Path, frames: List[Frame]) -> None:
    with path.open("wb") as handle:
        handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0,
                                 262144, LINKTYPE_BLE_PHDR))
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
    raise SystemExit(main())
