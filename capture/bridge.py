"""The pcap-encapsulation bridge.

THE PROBLEM IT SOLVES. Some frames arrive outside IP and outside anything
`dumpcap` can record: a LoRa PHYPayload demodulated off the air by an SDR, a
DTN bundle recovered from an RF convergence layer, a CCSDS frame from a space
link. The demodulation is the real cliff — different mathematics, a radio
front end — and this tool does not attempt it. But once another toolchain
(gr-lora, a BPv7 agent, a CCSDS demux) has recovered the *frames*, the hard
part for THIS tool is over: a frame is a frame, and the parser/narrator engine
does not care how it was captured.

So the bridge is deliberately small. It takes recovered frames and wraps each
as a UDP datagram in an ordinary Ethernet pcap, choosing an encapsulation that
an existing semantiQ source already reads:

    lorawan   -> Semtech packet-forwarder PUSH_DATA on UDP 1700  (LoraSource)
    dtn       -> one bundle per UDP datagram on UDP 4556         (DtnSource)
    udp       -> raw payload on a chosen UDP port                (generic)

The result is that off-air LoRa and RF-carried DTN flow through the exact same
report as their IP-carried forms, with no second analysis path. The bridge
adds framing and nothing else: it does not parse, score, or interpret, and it
invents no pcap link type — everything it emits is standard Ethernet/IPv4/UDP.
"""

from __future__ import annotations

import base64
import json
import struct
from pathlib import Path
from typing import Iterable, List, Sequence, Tuple

__all__ = ["encapsulate", "write_pcap", "ENCAPSULATIONS",
           "LORAWAN_PORT", "DTN_PORT"]

LORAWAN_PORT = 1700
DTN_PORT = 4556
ENCAPSULATIONS = ("lorawan", "dtn", "udp")

#: A locally-administered source MAC/IP pair, so an encapsulated capture never
#: looks like it came from a real host. The addresses are arbitrary and only
#: need to be well-formed for the IP/UDP parsers.
_SRC_IP = "10.70.0.2"
_DST_IP = "10.70.0.1"
_SRC_MAC = b"\x02\x00\x00\x00\x00\x01"
_DST_MAC = b"\x02\x00\x00\x00\x00\x02"

Frame = Tuple[float, bytes]


# --------------------------------------------------------------------------
# IP/UDP framing
# --------------------------------------------------------------------------


def _eth(payload: bytes) -> bytes:
    return _DST_MAC + _SRC_MAC + b"\x08\x00" + payload


def _ipv4(src: str, dst: str, payload: bytes) -> bytes:
    return struct.pack(
        ">BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0, 64, 17, 0,
        bytes(int(o) for o in src.split(".")),
        bytes(int(o) for o in dst.split(".")),
    ) + payload


def _udp(sport: int, dport: int, payload: bytes) -> bytes:
    # UDP checksum left zero — legal for IPv4 and ignored by the readers.
    return struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload


def _datagram(src_port: int, dst_port: int, udp_payload: bytes) -> bytes:
    return _eth(_ipv4(_SRC_IP, _DST_IP,
                      _udp(src_port, dst_port, udp_payload)))


# --------------------------------------------------------------------------
# per-encapsulation payload builders
# --------------------------------------------------------------------------


def _semtech_push_data(phypayload: bytes, index: int) -> bytes:
    """Wrap a raw LoRaWAN PHYPayload in a Semtech PUSH_DATA datagram, so the
    existing LoraSource reads it exactly as a real gateway's backhaul."""
    rxpk = {"rxpk": [{
        "tmst": index * 1000,
        "freq": 868.1,
        "chan": 0,
        "rfch": 0,
        "stat": 1,
        "modu": "LORA",
        "datr": "SF7BW125",
        "codr": "4/5",
        "rssi": -42,
        "lsnr": 9.0,
        "size": len(phypayload),
        "data": base64.b64encode(phypayload).decode("ascii"),
    }]}
    body = json.dumps(rxpk).encode("utf-8")
    token = struct.pack("<H", index & 0xFFFF)
    gateway_eui = bytes.fromhex("00006CC3EFFF0001")
    return b"\x02" + token + b"\x00" + gateway_eui + body


def encapsulate(frames: Sequence[Frame], encap: str,
                port: int = 0) -> List[Frame]:
    """Wrap each recovered `(ts, payload)` frame into an Ethernet/IPv4/UDP
    pcap frame under the chosen encapsulation.

    `encap` is one of ENCAPSULATIONS. For "udp", `port` selects the UDP
    destination; the others use their protocol's well-known port.
    """
    if encap not in ENCAPSULATIONS:
        raise ValueError(f"unknown encapsulation {encap!r}; "
                         f"choose from {', '.join(ENCAPSULATIONS)}")
    out: List[Frame] = []
    for index, (ts, payload) in enumerate(frames):
        if encap == "lorawan":
            udp = _semtech_push_data(payload, index)
            frame = _datagram(40000, LORAWAN_PORT, udp)
        elif encap == "dtn":
            frame = _datagram(40000, DTN_PORT, payload)
        else:                                   # raw udp
            dst = port or 9999
            frame = _datagram(40000, dst, payload)
        out.append((ts, frame))
    return out


# --------------------------------------------------------------------------
# pcap output
# --------------------------------------------------------------------------


def write_pcap(path: Path | str, frames: Iterable[Frame]) -> int:
    """Write Ethernet frames to a classic pcap. Returns the frame count."""
    count = 0
    with Path(path).open("wb") as handle:
        handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0,
                                 262144, 1))        # LINKTYPE_ETHERNET
        for ts, data in frames:
            seconds = int(ts)
            handle.write(struct.pack("<IIII", seconds,
                                     int((ts - seconds) * 1_000_000),
                                     len(data), len(data)))
            handle.write(data)
            count += 1
    return count
