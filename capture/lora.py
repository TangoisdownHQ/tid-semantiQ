"""LoRaWAN — a NATIVE parser that needs NO software-defined radio.

THE INSIGHT THAT MAKES THIS POSSIBLE WITHOUT AN SDR. Demodulating LoRa off the
air is the real cliff — chirp-spread-spectrum maths and a radio front end. But
a LoRaWAN gateway does that demodulation in hardware and then forwards every
packet it heard to the network server over an ORDINARY UDP BACKHAUL: the
Semtech packet-forwarder protocol, UDP port 1700, carrying the already-decoded
PHYPayload base64-encoded inside JSON. That backhaul is plain IP, so `dumpcap`
captures it with no special hardware — tap the gateway's uplink and you have
every frame it received. This parser reads THAT, which is why it is a native
parser on the same footing as MAVLink rather than an SDR project.

WHAT IS AND IS NOT READABLE WITHOUT KEYS. The LoRaWAN MAC header is cleartext:
message type, device address, the frame counter, the port, the ADR bit, uplink
vs downlink. The application payload (FRMPayload) is AES-encrypted under keys
this tool does not have, so it is reported as a size and nothing more — the
same honesty the TLS path keeps. The cleartext header is enough for the
finding that matters, because LoRaWAN's whole replay defence rests on ONE
cleartext field: the frame counter must only ever increase. A counter that
stalls or goes backwards is the visible signature of a replayed or rolled-back
frame, and it is readable with no key at all.

COUNTER REGRESSION IS COMPUTED HERE, not in a primitive — the same move as the
MAVLink position jump. This layer is the one holding the previous counter per
device, so it stamps the regression onto the observation and lets an inspector
judge it.

ADVERSARIAL INPUT. The UDP payload, the JSON, the base64 and the PHYPayload are
all attacker-influenced, so every step is bounds-checked and a parse failure
drops the frame rather than raising.
"""

from __future__ import annotations

import base64
import binascii
import json
from pathlib import Path
from typing import Any, Dict, Iterator, List, NamedTuple, Optional

from capture.base import CaptureSource
from capture.decode import PROTO_UDP, decode_ip, decode_udp
from capture.pcapfile import read_frames
from core.model import Channel, Direction, Entity, Locus, Observation

__all__ = ["LoraSource", "LoraFrame", "parse_phypayload", "MTYPES",
           "DEFAULT_PORTS"]

#: The Semtech packet-forwarder listens here on the network server. A frame is
#: tried if either endpoint is this port; `any_port` overrides for an odd link.
DEFAULT_PORTS = (1700,)

#: Semtech UDP packet types (byte 3 of the header).
_PUSH_DATA = 0x00         # gateway -> server, carries rxpk (received uplinks)
_PULL_RESP = 0x03         # server -> gateway, carries txpk (a downlink to send)

#: LoRaWAN message types (MHDR bits 7-5).
MTYPES = {
    0: "JOIN_REQUEST",
    1: "JOIN_ACCEPT",
    2: "UNCONFIRMED_DATA_UP",
    3: "UNCONFIRMED_DATA_DOWN",
    4: "CONFIRMED_DATA_UP",
    5: "CONFIRMED_DATA_DOWN",
    6: "RFU",
    7: "PROPRIETARY",
}
_UPLINK_TYPES = {0, 2, 4}             # join request and data up
_DATA_TYPES = {2, 3, 4, 5}


class LoraFrame(NamedTuple):
    mtype: int
    dev_addr: Optional[str]           # data frames: "0x01234567"
    dev_eui: Optional[str]            # join requests: the device EUI
    fcnt: Optional[int]               # 16-bit frame counter (data frames)
    fport: Optional[int]
    adr: bool
    payload_len: int                  # encrypted FRMPayload length, 0 if none
    confirmed: bool


def _hex_le(data: bytes) -> str:
    """A little-endian identifier rendered big-endian for display, 0x-prefixed.
    DevAddr and the EUIs are transmitted least-significant-byte first."""
    return "0x" + bytes(reversed(data)).hex().upper()


def parse_phypayload(phy: bytes) -> Optional[LoraFrame]:
    """Decode a LoRaWAN PHYPayload's cleartext MAC header.

    Returns None if the buffer is too short to hold a valid frame of its
    declared type. The application payload is left encrypted and only its
    length is reported.
    """
    if len(phy) < 1:
        return None
    mhdr = phy[0]
    mtype = (mhdr >> 5) & 0x07

    if mtype == 0:                                 # JOIN_REQUEST
        # MHDR(1) AppEUI(8) DevEUI(8) DevNonce(2) MIC(4) = 23 bytes
        if len(phy) < 23:
            return None
        dev_eui = _hex_le(phy[9:17])
        return LoraFrame(mtype=mtype, dev_addr=None, dev_eui=dev_eui,
                         fcnt=None, fport=None, adr=False, payload_len=0,
                         confirmed=False)

    if mtype in _DATA_TYPES:
        # MHDR(1) FHDR[ DevAddr(4) FCtrl(1) FCnt(2) FOpts(0..15) ] FPort(0/1)
        # FRMPayload(..) MIC(4)
        if len(phy) < 1 + 7 + 4:                   # MHDR + minimal FHDR + MIC
            return None
        dev_addr = _hex_le(phy[1:5])
        fctrl = phy[5]
        fopts_len = fctrl & 0x0F
        adr = bool(fctrl & 0x80)
        fcnt = int.from_bytes(phy[6:8], "little")
        fhdr_end = 8 + fopts_len
        # Everything after the FHDR, minus the 4-byte MIC, is FPort + payload.
        remainder = len(phy) - fhdr_end - 4
        if remainder < 0:
            return None
        fport: Optional[int] = None
        payload_len = 0
        if remainder >= 1:
            fport = phy[fhdr_end]
            payload_len = remainder - 1
        return LoraFrame(mtype=mtype, dev_addr=dev_addr, dev_eui=None,
                         fcnt=fcnt, fport=fport, adr=adr,
                         payload_len=max(0, payload_len),
                         confirmed=mtype in (4, 5))

    # JOIN_ACCEPT is encrypted end to end; RFU/PROPRIETARY have no layout.
    return LoraFrame(mtype=mtype, dev_addr=None, dev_eui=None, fcnt=None,
                     fport=None, adr=False, payload_len=0, confirmed=False)


def _semtech_phypayloads(udp_payload: bytes) -> List[bytes]:
    """Pull every base64 PHYPayload out of one Semtech packet-forwarder
    datagram. Returns [] for keepalives (PULL_DATA/ACK) and anything that does
    not parse."""
    if len(udp_payload) < 4:
        return []
    version, ptype = udp_payload[0], udp_payload[3]
    if version != 2:
        return []

    if ptype == _PUSH_DATA:
        # version(1) token(2) type(1) gatewayEUI(8) then JSON
        json_bytes = udp_payload[12:]
    elif ptype == _PULL_RESP:
        json_bytes = udp_payload[4:]
    else:
        return []

    try:
        doc = json.loads(json_bytes.decode("utf-8", "replace"))
    except (ValueError, json.JSONDecodeError):
        return []
    if not isinstance(doc, dict):
        return []

    entries: List[dict] = []
    rxpk = doc.get("rxpk")
    if isinstance(rxpk, list):
        entries.extend(e for e in rxpk if isinstance(e, dict))
    txpk = doc.get("txpk")
    if isinstance(txpk, dict):
        entries.append(txpk)

    out: List[bytes] = []
    for entry in entries:
        data = entry.get("data")
        if not isinstance(data, str):
            continue
        try:
            out.append(base64.b64decode(data, validate=False))
        except (binascii.Error, ValueError):
            continue
    return out


class LoraSource(CaptureSource):
    """Observations from a LoRaWAN gateway's Semtech UDP backhaul.

    CHANNEL GRANULARITY. The device address (or, for a join, the device EUI) is
    the identity, not any IP — the gateway's address is incidental and a device
    may be heard by several gateways. `Rarity` then answers "a device address
    never seen on this network just transmitted", and the frame-counter
    regression stamped here feeds the replay inspector.
    """

    domain = "lorawan"

    def __init__(self, path: Path | str, ports=DEFAULT_PORTS,
                 any_port: bool = False):
        self.path = Path(path)
        self.ports = tuple(ports)
        self.any_port = any_port
        #: dev_addr -> last frame counter seen, for regression detection
        self._last_fcnt: Dict[str, int] = {}
        self.stats = {"frames": 0, "datagrams": 0, "messages": 0,
                      "joins": 0, "counter_regressions": 0}

    def observations(self) -> Iterator[Observation]:
        for frame_number, ts, linktype, frame in read_frames(self.path):
            self.stats["frames"] += 1
            packet = decode_ip(linktype, frame)
            if packet is None or packet.proto != PROTO_UDP:
                continue
            segment = decode_udp(packet.payload)
            if segment is None or not segment.payload:
                continue
            if not self.any_port and not (
                segment.sport in self.ports or segment.dport in self.ports
            ):
                continue
            self.stats["datagrams"] += 1

            for phy in _semtech_phypayloads(segment.payload):
                frame_obj = parse_phypayload(phy)
                if frame_obj is None:
                    continue
                self.stats["messages"] += 1
                if frame_obj.mtype == 0:
                    self.stats["joins"] += 1
                yield self._observation(frame_obj, ts, packet, frame_number)

    def _observation(self, frame: LoraFrame, ts: float, packet,
                     frame_number: int) -> Observation:
        uplink = frame.mtype in _UPLINK_TYPES
        identity = frame.dev_addr or frame.dev_eui or "unknown"
        kind_entity = "lorawan_devaddr" if frame.dev_addr else "lorawan_deveui"

        attrs: Dict[str, Any] = {
            "encrypted": True,           # FRMPayload is AES-encrypted
            "mtype": str(frame.mtype),
            "mtype_name": MTYPES.get(frame.mtype, f"MTYPE {frame.mtype}"),
            "direction_label": "uplink" if uplink else "downlink",
            "confirmed": "1" if frame.confirmed else "0",
            "adr": "1" if frame.adr else "0",
            "payload_len": str(frame.payload_len),
            "gateway_ip": packet.dst if uplink else packet.src,
        }
        if frame.dev_addr is not None:
            attrs["dev_addr"] = frame.dev_addr
        if frame.dev_eui is not None:
            attrs["dev_eui"] = frame.dev_eui
        if frame.fport is not None:
            attrs["fport"] = str(frame.fport)
        if frame.fcnt is not None:
            attrs["fcnt"] = str(frame.fcnt)
            # Counter regression: the field LoRaWAN replay protection depends
            # on. Held per device here because this is the layer with the
            # previous value; an inspector decides what it means.
            previous = self._last_fcnt.get(identity)
            if previous is not None:
                attrs["prev_fcnt"] = str(previous)
                if frame.fcnt <= previous:
                    attrs["fcnt_regressed"] = "1"
                    attrs["fcnt_delta"] = str(frame.fcnt - previous)
                    self.stats["counter_regressions"] += 1
            # Track the high-water mark, so a single replayed low counter does
            # not lower the bar for every frame after it.
            self._last_fcnt[identity] = max(previous or 0, frame.fcnt)

        return Observation(
            ts=ts,
            channel=Channel(
                domain="lorawan",
                dims={"proto": "lorawan"},
                initiator=Entity(kind_entity, identity),
                responder=Entity("lorawan_gateway", attrs["gateway_ip"]),
            ),
            direction=Direction.EGRESS if uplink else Direction.INGRESS,
            size=frame.payload_len,
            kind="lorawan_message",
            wire_size=frame.payload_len,
            attrs=attrs,
            locus=Locus(source=self.path.name, frames=(frame_number,)),
        )
