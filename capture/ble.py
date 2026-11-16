"""Bluetooth Low Energy advertising — a NATIVE parser.

WHY NATIVE, AND WHY ONLY ADVERTISING. A BLE capture comes off a sniffer
(Nordic nRF52840 dongle, TI CC2540, Ubertooth — all around $20) as
LINKTYPE_BLUETOOTH_LE_LL or, more usually, LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR,
which prepends a 10-octet pseudo-header of radio metadata the sniffer adds.
Wireshark dissects it, but the capture is not IP and never touches tshark here
for the same reason MAVLink does not: the frame is a few dozen bytes of
struct, and owning the parser keeps the stdlib-only, no-root posture.

This reads the ADVERTISING physical channel only — the broadcast packets every
device emits on channels 37/38/39 before any connection exists. That is
deliberate and it is most of what passive BLE reconnaissance sees:

  * advertising needs no connection to follow, no per-connection hop sequence,
    and no dewhitening key, so it is readable from any single captured packet;
  * data-channel PDUs after a CONNECT_IND require following the connection's
    channel map and are frequently encrypted — out of scope for a passive,
    keyless first pass, and a data PDU is simply skipped rather than guessed at.

WHAT THE IDENTITY IS. The advertiser address (AdvA) plus its type. BLE address
PRIVACY matters here and the parser records it rather than papering over it: a
`public` address is stable and burned into the device, so a public address
never seen before is a real "new device"; a `random` address is very often a
resolvable private address that ROTATES every ~15 minutes by design, so a new
random address is the expected case and must not read as a finding on its own.
The ontology gates on exactly that distinction.

ADDRESS BYTE ORDER. AdvA is little-endian on the wire; the human form is the
six octets reversed and colon-joined. Getting this backwards produces a
plausible but wrong MAC, so it is reversed explicitly.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Iterator, List, NamedTuple, Optional, Tuple

from capture.base import CaptureSource
from capture.pcapfile import (
    LINKTYPE_BLUETOOTH_LE_LL,
    LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR,
    read_frames,
)
from core.model import Channel, Direction, Entity, Locus, Observation

__all__ = ["BleSource", "BleAdvertisement", "parse_ble_ll", "ADV_PDU_TYPES"]

#: The fixed Access Address of every advertising-channel packet. A data-channel
#: packet carries the connection's own (random) access address instead, which
#: is how the two are told apart with no other context.
ADV_ACCESS_ADDRESS = 0x8E89BED6

#: Advertising PDU types (header bits 0-3). The flags that matter for a report
#: are whether the advertiser is connectable and whether it carries AdvData.
ADV_PDU_TYPES = {
    0x0: "ADV_IND",            # connectable, scannable, undirected
    0x1: "ADV_DIRECT_IND",     # connectable, directed at one scanner
    0x2: "ADV_NONCONN_IND",    # non-connectable (a pure beacon)
    0x3: "SCAN_REQ",           # a scanner asking for more
    0x4: "SCAN_RSP",           # the advertiser's answer, more AdvData
    0x5: "CONNECT_IND",        # a scanner opening a connection
    0x6: "ADV_SCAN_IND",       # scannable, non-connectable
    0x7: "ADV_EXT_IND",        # BLE 5 extended advertising
}
#: Types that carry AdvA + AdvData we can read. DIRECT_IND/SCAN_REQ/CONNECT_IND
#: carry two addresses and no AdvData; EXT_IND uses the 5.0 extended header.
_ADVDATA_TYPES = {0x0, 0x2, 0x4, 0x6}
_CONNECTABLE = {0x0, 0x1, 0x5}

#: A handful of Bluetooth SIG company identifiers, enough to name the common
#: beacons on any desk. Unknown ids are reported by number.
COMPANY_IDS = {
    0x004C: "Apple",
    0x0006: "Microsoft",
    0x00E0: "Google",
    0x0075: "Samsung",
    0x0059: "Nordic Semiconductor",
    0x0157: "Xiaomi/Huami",
    0x0499: "Ruuvi",
    0x0171: "Amazon",
    0x038F: "Tile",
}

#: AD structure type codes we name (Core Supplement, Part A).
_AD_FLAGS = 0x01
_AD_UUID16_INC, _AD_UUID16_ALL = 0x02, 0x03
_AD_UUID128_INC, _AD_UUID128_ALL = 0x06, 0x07
_AD_NAME_SHORT, _AD_NAME_FULL = 0x08, 0x09
_AD_TX_POWER = 0x0A
_AD_MANUFACTURER = 0xFF

#: PHDR flag bits (LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR).
_PHDR_CRC_CHECKED = 0x0400
_PHDR_CRC_VALID = 0x0800
_PHDR_LEN = 10


class BleAdvertisement(NamedTuple):
    pdu_type: int
    tx_add_random: bool        # True = random address, False = public
    adv_addr: str              # colon-joined, wire order reversed
    adv_data: bytes            # the raw AD structures (may be empty)
    pdu_len: int               # declared PDU payload length
    total_len: int             # LL bytes consumed (AA + header + payload)


def _mac(six_le: bytes) -> str:
    return ":".join(f"{b:02X}" for b in reversed(six_le))


def parse_ble_ll(ll: bytes) -> Optional[BleAdvertisement]:
    """Parse one BLE link-layer packet, returning the advertisement if it is
    an advertising-channel PDU that carries an advertiser address.

    Returns None for data-channel packets (a non-advertising Access Address),
    for the two-address PDU types this pass does not decode, and for anything
    too short or malformed — a capture is adversarial input, so every field
    read is bounds-checked and the function never raises.
    """
    if len(ll) < 4 + 2 + 6:                       # AA + header + AdvA minimum
        return None
    access_address = int.from_bytes(ll[0:4], "little")
    if access_address != ADV_ACCESS_ADDRESS:
        return None                                # a data-channel PDU

    header0 = ll[4]
    header1 = ll[5]
    pdu_type = header0 & 0x0F
    tx_add_random = bool(header0 & 0x40)
    pdu_len = header1 & 0x3F                        # 6-bit length (BLE 4.x)

    payload = ll[6:6 + pdu_len]
    if len(payload) < 6:
        return None                                # no room for an AdvA

    adv_addr = _mac(payload[0:6])
    adv_data = payload[6:] if pdu_type in _ADVDATA_TYPES else b""
    return BleAdvertisement(
        pdu_type=pdu_type,
        tx_add_random=tx_add_random,
        adv_addr=adv_addr,
        adv_data=bytes(adv_data),
        pdu_len=pdu_len,
        total_len=6 + len(payload),
    )


def parse_ad_structures(data: bytes) -> Dict[str, Any]:
    """Decode the AD structures of an advertisement into named facts.

    Each structure is `length, type, value[length-1]`. A zero or over-long
    length terminates the walk rather than raising — padding bytes at the end
    of an advertisement are legal and common.
    """
    out: Dict[str, Any] = {}
    uuids16: List[str] = []
    offset = 0
    end = len(data)
    while offset < end:
        length = data[offset]
        if length == 0:
            break                                   # padding — AD data is done
        if offset + 1 + length > end:
            break                                   # truncated final structure
        ad_type = data[offset + 1]
        value = data[offset + 2:offset + 1 + length]
        offset += 1 + length

        if ad_type == _AD_FLAGS and value:
            out["flags"] = f"0x{value[0:1].hex()}"
        elif ad_type in (_AD_NAME_SHORT, _AD_NAME_FULL):
            out["local_name"] = value.decode("utf-8", "replace")
            out["name_complete"] = "1" if ad_type == _AD_NAME_FULL else "0"
        elif ad_type == _AD_TX_POWER and value:
            out["tx_power_dbm"] = str(int.from_bytes(value[0:1], "big",
                                                     signed=True))
        elif ad_type in (_AD_UUID16_INC, _AD_UUID16_ALL):
            for i in range(0, len(value) - 1, 2):
                uuids16.append(f"0x{int.from_bytes(value[i:i+2], 'little'):04X}")
        elif ad_type == _AD_MANUFACTURER and len(value) >= 2:
            company = int.from_bytes(value[0:2], "little")
            out["company_id"] = f"0x{company:04X}"
            out["company_name"] = COMPANY_IDS.get(company, f"0x{company:04X}")
            out["mfg_data"] = value[2:].hex()
    if uuids16:
        out["service_uuids"] = " ".join(uuids16)
    return out


class BleSource(CaptureSource):
    """Observations from a BLE advertising capture, with no external tools.

    CHANNEL GRANULARITY. The advertiser address is the identity; the responder
    is a constant "advertising" channel entity, so each device is one channel
    and `Periodicity` measures its beacon cadence while `Fanout(adv_payload)`
    measures how much its payload varies — a static iBeacon against a tracker
    that rewrites its data every interval. Every advertisement is BROADCAST.
    """

    domain = "ble"

    def __init__(self, path: Path | str):
        self.path = Path(path)
        self._channel = Entity("ble_channel", "advertising")
        self.stats = {"frames": 0, "advertisements": 0, "data_pdus": 0,
                      "crc_failed": 0}

    def observations(self) -> Iterator[Observation]:
        for frame_number, ts, linktype, frame in read_frames(self.path):
            self.stats["frames"] += 1
            ll, meta = self._strip(linktype, frame)
            if ll is None:
                continue
            adv = parse_ble_ll(ll)
            if adv is None:
                self.stats["data_pdus"] += 1
                continue
            self.stats["advertisements"] += 1
            if meta.get("crc_ok") == "0":
                self.stats["crc_failed"] += 1
            yield self._observation(adv, meta, ts, frame_number)

    def _strip(self, linktype: int,
               frame: bytes) -> Tuple[Optional[bytes], Dict[str, str]]:
        """Return the bare LL bytes and whatever radio metadata the link type
        carried. The PHDR variant gives channel and CRC validity; the bare
        variant gives nothing, which is reported as such."""
        if linktype == LINKTYPE_BLUETOOTH_LE_LL:
            return frame, {}
        if linktype == LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR:
            if len(frame) < _PHDR_LEN:
                return None, {}
            rf_channel = frame[0]
            signal = int.from_bytes(frame[1:2], "big", signed=True)
            flags = int.from_bytes(frame[8:10], "little")
            meta = {"rf_channel": str(rf_channel), "rssi_dbm": str(signal)}
            if flags & _PHDR_CRC_CHECKED:
                meta["crc_ok"] = "1" if flags & _PHDR_CRC_VALID else "0"
            return frame[_PHDR_LEN:], meta
        return None, {}

    def _observation(self, adv: BleAdvertisement, meta: Dict[str, str],
                     ts: float, frame_number: int) -> Observation:
        attrs: Dict[str, Any] = {
            "encrypted": False,          # advertising data is never encrypted
            "adv_type": str(adv.pdu_type),
            "adv_type_name": ADV_PDU_TYPES.get(adv.pdu_type,
                                               f"TYPE {adv.pdu_type}"),
            "adv_addr": adv.adv_addr,
            "addr_type": "random" if adv.tx_add_random else "public",
            "connectable": "1" if adv.pdu_type in _CONNECTABLE else "0",
            # The raw AdvData, hex-encoded. `Fanout(attr="adv_payload")` counts
            # distinct values per device, so a beacon that never changes scores
            # one and a rotating payload scores many.
            "adv_payload": adv.adv_data.hex(),
        }
        attrs.update(meta)
        attrs.update(parse_ad_structures(adv.adv_data))

        return Observation(
            ts=ts,
            channel=Channel(
                domain="ble",
                dims={"proto": "ble"},
                initiator=Entity("ble_device", adv.adv_addr),
                responder=self._channel,
            ),
            direction=Direction.BROADCAST,
            size=len(adv.adv_data),
            kind="ble_adv",
            wire_size=adv.total_len,
            attrs=attrs,
            locus=Locus(source=self.path.name, frames=(frame_number,)),
        )
