"""CAN bus — a NATIVE parser, and the first genuinely BROADCAST domain.

WHY NATIVE. A SocketCAN capture is not IP. Wireshark dissects the frame, but
the capture itself comes off a `can0` interface (or a `$20` USB-CAN adapter in
`slcand`), carries LINKTYPE_CAN_SOCKETCAN, and has no Ethernet, no addresses
and no ports. So the same split as MAVLink applies — a parser, not a tshark
field list — with one thing neither IP nor MAVLink had: there is no
initiator/responder pair at all. A CAN frame is put on the wire and every node
sees it. Identity is the ARBITRATION ID, nothing else.

WHAT THE ID IS, AND WHY IT IS THE CHANNEL. On a vehicle bus an ECU emits a
fixed set of arbitration ids on fixed cycles — 0x1A0 every 10 ms, 0x2C1 every
100 ms — and a receiver tells frames apart by id alone. So the id is the
natural channel: grouping by it lets `Periodicity` measure each message's own
cadence (the bus as a whole is not periodic; each id is), and lets `Rarity`
answer the question that matters on a bus with no authentication of any kind —
"an arbitration id that has never appeared on this bus just did". That is the
signature of frame injection and of a fuzzer walking the id space, because CAN
has no sender identity to spoof: putting a new id on the wire IS the attack.

ENDIANNESS IS THE TRAP. The Linux `struct can_frame` stores the 32-bit id in
host byte order, but LINKTYPE_CAN_SOCKETCAN normalises it to BIG-ENDIAN on the
wire. Reading it little-endian yields a plausible-looking but wrong id, which
(as with MAVLink field order) is worse than an error — so it is read big-endian
and the flag bits are masked off explicitly.

NOTHING IS VALIDATED OR ACTED ON. This reads frames. It does not transmit, so
it cannot confirm that an injected id does anything; the finding says so.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Iterator, NamedTuple, Optional

from capture.base import CaptureSource
from capture.pcapfile import LINKTYPE_CAN_SOCKETCAN, read_frames
from core.model import Channel, Direction, Entity, Locus, Observation

__all__ = ["CanSource", "CanFrame", "parse_can_frame"]

#: Flag bits carried in the top of the 32-bit id field (SocketCAN).
_FLAG_EFF = 0x80000000      # extended (29-bit) frame format
_FLAG_RTR = 0x40000000      # remote transmission request (asks for data)
_FLAG_ERR = 0x20000000      # error frame (a bus fault, not a message)
_MASK_EXT = 0x1FFFFFFF      # 29-bit extended id
_MASK_STD = 0x7FF           # 11-bit standard id

#: Classic CAN carries at most 8 data bytes; CAN FD up to 64. The header is 8
#: octets either way, so the payload is whatever follows, capped at 64.
_HEADER_LEN = 8
_MAX_DATA = 64


class CanFrame(NamedTuple):
    arb_id: int
    extended: bool
    rtr: bool
    error: bool
    dlc: int                 # declared data length (the DLC field)
    data: bytes              # actual bytes present, never longer than dlc
    fd: bool                 # CAN FD frame (flags byte set)


def parse_can_frame(record: bytes) -> Optional[CanFrame]:
    """One SocketCAN frame, or None if the record is too short to be one.

    Bounds-checked throughout: a capture is adversarial input, so a truncated
    or malformed record returns None rather than raising. The id is read
    big-endian — see the module docstring.
    """
    if len(record) < _HEADER_LEN:
        return None
    raw_id = int.from_bytes(record[0:4], "big")
    dlc = record[4]
    fd_flags = record[5]

    extended = bool(raw_id & _FLAG_EFF)
    rtr = bool(raw_id & _FLAG_RTR)
    error = bool(raw_id & _FLAG_ERR)
    arb_id = raw_id & (_MASK_EXT if extended else _MASK_STD)

    # A remote-request frame carries no data regardless of its DLC. Everything
    # else carries min(dlc, what is actually in the record), capped at the FD
    # maximum so a corrupt length cannot ask for an unbounded slice.
    available = len(record) - _HEADER_LEN
    want = 0 if rtr else min(dlc, available, _MAX_DATA)
    data = record[_HEADER_LEN:_HEADER_LEN + want]
    return CanFrame(
        arb_id=arb_id,
        extended=extended,
        rtr=rtr,
        error=error,
        dlc=dlc,
        data=bytes(data),
        fd=bool(fd_flags),
    )


class CanSource(CaptureSource):
    """Observations from a SocketCAN capture, with no external tools.

    CHANNEL GRANULARITY. The arbitration id is the whole identity. `initiator`
    is a `can_id` entity; `responder` is a single constant bus entity, so the
    channel key is one per id and `Periodicity`/`Rarity` key on the id exactly
    as the bus itself does. There is no pair to fill INGRESS, so every frame is
    BROADCAST — which is why the `can` primitive stack drops `Asymmetry`
    (it would decline on a one-sided channel anyway) and leans on timing.
    """

    domain = "can"

    def __init__(self, path: Path | str, bus: str = "can"):
        self.path = Path(path)
        #: the bus identity every id is seen on. A capture names one bus; a
        #: multi-bus merge would pass a distinct name per source.
        self.bus = bus
        self._responder = Entity("can_bus", bus)
        self.stats = {"frames": 0, "can_frames": 0, "error_frames": 0,
                      "remote_frames": 0}

    def observations(self) -> Iterator[Observation]:
        for frame_number, ts, linktype, record in read_frames(self.path):
            self.stats["frames"] += 1
            if linktype != LINKTYPE_CAN_SOCKETCAN:
                continue
            frame = parse_can_frame(record)
            if frame is None:
                continue
            self.stats["can_frames"] += 1
            if frame.error:
                self.stats["error_frames"] += 1
            if frame.rtr:
                self.stats["remote_frames"] += 1
            yield self._observation(frame, ts, frame_number)

    def _observation(self, frame: CanFrame, ts: float,
                     frame_number: int) -> Observation:
        id_str = f"0x{frame.arb_id:X}"
        attrs: Dict[str, Any] = {
            "encrypted": False,          # CAN has no transport security at all
            "can_id": id_str,
            "id_bits": "29" if frame.extended else "11",
            "extended": "1" if frame.extended else "0",
            "rtr": "1" if frame.rtr else "0",
            "error_frame": "1" if frame.error else "0",
            "fd": "1" if frame.fd else "0",
            "dlc": str(frame.dlc),
            "data": frame.data.hex(),
            "bus": self.bus,
        }
        return Observation(
            ts=ts,
            channel=Channel(
                domain="can",
                dims={"proto": "can"},
                initiator=Entity("can_id", id_str),
                responder=self._responder,
            ),
            direction=Direction.BROADCAST,
            size=len(frame.data),
            kind="can_frame",
            wire_size=_HEADER_LEN + len(frame.data),
            attrs=attrs,
            locus=Locus(source=self.path.name, frames=(frame_number,)),
        )
