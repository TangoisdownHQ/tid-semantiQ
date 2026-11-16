#!/usr/bin/env python3
"""Synthesise a LoRaWAN capture as a gateway's Semtech UDP backhaul.

This is ordinary IP/UDP (LINKTYPE_ETHERNET) to port 1700 — the point of the
LoRaWAN parser is that no SDR is involved. Each datagram is a Semtech PUSH_DATA
carrying a JSON `rxpk` array whose `data` field is a base64 LoRaWAN PHYPayload.
The normal profile is one device uplinking with a rising frame counter; the
replay profile resends an old frame (a counter regression); the join profile
adds a join request from a new device EUI.

    python3 tools/make_lora_pcap.py out/lora.pcap --profile normal
    python3 tools/make_lora_pcap.py out/lora.pcap --profile replay
    python3 tools/make_lora_pcap.py out/lora.pcap --profile join
"""

from __future__ import annotations

import argparse
import base64
import json
import random
import struct
from pathlib import Path
from typing import List, Tuple

GATEWAY_IP = "10.60.0.2"
SERVER_IP = "10.60.0.1"
LORA_PORT = 1700
BASE_TS = 1_794_000_000.0
Frame = Tuple[float, bytes]

# Human-readable (MSB-first) forms. LoRaWAN transmits both least-significant-
# byte first, so they go on the wire reversed and the reader reverses them back.
DEV_ADDR = bytes.fromhex("26011F88")
DEV_EUI = bytes.fromhex("0004A30B001C0530")
_DEV_ADDR_WIRE = DEV_ADDR[::-1]
_DEV_EUI_WIRE = DEV_EUI[::-1]


# -- LoRaWAN PHYPayload -----------------------------------------------------


def data_up(fcnt: int, *, fport: int = 2, confirmed: bool = False,
            adr: bool = True) -> bytes:
    """An uplink data PHYPayload. FRMPayload is 6 opaque (would-be encrypted)
    bytes; the MIC is 4 zero bytes — the reader validates neither."""
    mtype = 4 if confirmed else 2
    mhdr = (mtype << 5)
    fctrl = 0x80 if adr else 0x00
    fhdr = _DEV_ADDR_WIRE + bytes([fctrl]) + struct.pack("<H", fcnt)
    frm = b"\xDE\xAD\xBE\xEF\x12\x34"
    mic = b"\x00\x00\x00\x00"
    return bytes([mhdr]) + fhdr + bytes([fport]) + frm + mic


def join_request() -> bytes:
    # MHDR(0x00) AppEUI(8) DevEUI(8) DevNonce(2) MIC(4). Both EUIs on the wire
    # least-significant-byte first.
    app_eui = bytes.fromhex("0000000000000001")[::-1]
    dev_nonce = b"\xAB\xCD"
    mic = b"\x00\x00\x00\x00"
    return b"\x00" + app_eui + _DEV_EUI_WIRE + dev_nonce + mic


# -- Semtech packet-forwarder framing ---------------------------------------


def push_data(phy: bytes, rng: random.Random) -> bytes:
    rxpk = {"rxpk": [{
        "tmst": rng.randint(0, 2**32 - 1),
        "freq": 868.1,
        "chan": 0,
        "rfch": 0,
        "stat": 1,
        "modu": "LORA",
        "datr": "SF7BW125",
        "codr": "4/5",
        "rssi": -42,
        "lsnr": 9.0,
        "size": len(phy),
        "data": base64.b64encode(phy).decode("ascii"),
    }]}
    body = json.dumps(rxpk).encode("utf-8")
    token = struct.pack("<H", rng.randint(0, 0xFFFF))
    gateway_eui = bytes.fromhex("00006CC3EFFF1234")
    return b"\x02" + token + b"\x00" + gateway_eui + body


# -- IP/UDP framing ---------------------------------------------------------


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


def datagram(ts: float, udp_payload: bytes) -> Frame:
    inner = _udp(40000, LORA_PORT, udp_payload)
    return (ts, _eth(_ipv4(GATEWAY_IP, SERVER_IP, inner)))


# -- profiles ---------------------------------------------------------------


def profile_normal(rng: random.Random) -> List[Frame]:
    frames: List[Frame] = []
    ts = BASE_TS
    for fcnt in range(1, 41):                      # a device every ~30 s
        frames.append(datagram(ts, push_data(data_up(fcnt), rng)))
        ts += 30.0 + rng.uniform(-0.5, 0.5)
    return frames


def profile_replay(rng: random.Random) -> List[Frame]:
    """Normal uplinks, then a captured frame resent — an old counter after a
    higher one has already been seen."""
    frames = profile_normal(rng)
    ts = BASE_TS + 40 * 30.0 + 5.0
    frames.append(datagram(ts, push_data(data_up(7), rng)))   # fcnt 7 again
    frames.sort(key=lambda f: f[0])
    return frames


def profile_join(rng: random.Random) -> List[Frame]:
    """Normal uplinks, plus a join request from a device EUI not seen before."""
    frames = profile_normal(rng)
    ts = BASE_TS + 10.0
    for _ in range(2):
        frames.append(datagram(ts, push_data(join_request(), rng)))
        ts += 6.0
    frames.sort(key=lambda f: f[0])
    return frames


PROFILES = {"normal": profile_normal, "replay": profile_replay,
            "join": profile_join}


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
