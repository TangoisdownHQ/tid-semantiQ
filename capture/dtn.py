"""DTN / Bundle Protocol v7 (RFC 9171) — a NATIVE parser, read over a
convergence layer or across the pcap-encapsulation bridge.

WHAT DTN IS, AND WHY IT IS HERE. Delay/Disruption-Tolerant Networking moves
data as self-contained *bundles* that are stored and forwarded hop by hop
across links that may never be up end to end at once — deep-space relays,
sensor fields, ships. Bundle Protocol v7 is the current standard, and a bundle
is a CBOR-encoded structure whose header (source and destination endpoint ids,
lifetime, processing flags) is cleartext unless BPSec is applied.

WHERE THE BYTES COME FROM. A bundle travels over a *convergence layer*. The
terrestrial ones are IP — TCPCL on TCP 4556, a minimal UDP convergence layer
one-bundle-per-datagram — so a bundle agent's traffic is capturable with
`dumpcap` and needs no special anything. The RF convergence layers (a space
link, a CCSDS frame) are the SDR cliff: demodulation needs a radio. For those,
the pcap-encapsulation bridge (capture/bridge.py) takes bundles a separate
SDR/BP toolchain has already recovered and wraps each as a UDP datagram, so the
frames reach THIS parser unchanged. Either way, DtnSource reads one bundle per
UDP payload on the DTN port — exactly the arrangement LoRaWAN uses for its
gateway backhaul.

NO KEYS, NO VALIDATION. The CRC is not checked (a corrupt bundle produces a
visible oddity, which for an analysis tool beats dropping it silently), and
the payload is not interpreted. The finding is provenance: an endpoint id the
network has never carried, on a bundle with no BPSec block to authenticate it.

ADVERSARIAL INPUT. The CBOR decoder is bounds-checked on every read and has a
hard nesting/item ceiling, so a malformed or hostile bundle returns None
rather than raising or looping.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Iterator, List, NamedTuple, Optional, Tuple

from capture.base import CaptureSource
from capture.decode import PROTO_UDP, decode_ip, decode_udp
from capture.pcapfile import read_frames
from core.model import Channel, Direction, Entity, Locus, Observation

__all__ = ["DtnSource", "Bundle", "parse_bundle", "cbor_decode",
           "DEFAULT_PORTS", "BLOCK_TYPES"]

#: TCPCL/UDPCL both use 4556; the bridge emits here too. `any_port` overrides.
DEFAULT_PORTS = (4556,)

#: BPv7 canonical block type codes worth naming (RFC 9171 §9.1, RFC 9172).
BLOCK_TYPES = {
    1: "payload",
    6: "previous-node",
    7: "bundle-age",
    10: "hop-count",
    11: "BIB",        # Block Integrity Block (BPSec, RFC 9172)
    12: "BCB",        # Block Confidentiality Block (BPSec, RFC 9172)
}

#: Bundle processing control flags (RFC 9171 §4.2.3) we surface.
_FLAG_IS_FRAGMENT = 0x0001
_FLAG_ADMIN_RECORD = 0x0002
_FLAG_NO_FRAGMENT = 0x0004
_FLAG_ACK_REQUESTED = 0x0020

#: A ceiling on decode work so a crafted bundle cannot exhaust memory or stack.
_MAX_ITEMS = 10_000
_MAX_DEPTH = 32

#: Sentinel returned by the CBOR reader for the indefinite-length break (0xFF).
_BREAK = object()


class _Cursor:
    """A bounded CBOR reader. Raises _Malformed on anything it cannot trust."""

    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0
        self.items = 0

    def _need(self, n: int) -> bytes:
        end = self.pos + n
        if end > len(self.data):
            raise _Malformed("truncated")
        chunk = self.data[self.pos:end]
        self.pos = end
        return chunk

    def _count(self) -> None:
        self.items += 1
        if self.items > _MAX_ITEMS:
            raise _Malformed("too many items")

    def _argument(self, info: int) -> Optional[int]:
        """Decode the additional-info field into its integer argument."""
        if info < 24:
            return info
        if info == 24:
            return self._need(1)[0]
        if info == 25:
            return int.from_bytes(self._need(2), "big")
        if info == 26:
            return int.from_bytes(self._need(4), "big")
        if info == 27:
            return int.from_bytes(self._need(8), "big")
        if info == 31:
            return None               # indefinite length
        raise _Malformed(f"reserved additional info {info}")

    def decode(self, depth: int = 0) -> Any:
        if depth > _MAX_DEPTH:
            raise _Malformed("too deep")
        self._count()
        initial = self._need(1)[0]
        major = initial >> 5
        info = initial & 0x1F

        if major == 7 and info == 31:
            return _BREAK
        arg = self._argument(info)

        if major in (0, 1):                     # unsigned / negative integer
            value = arg or 0
            return value if major == 0 else -1 - value
        if major == 2:                          # byte string
            return self._bytes(arg, depth, text=False)
        if major == 3:                          # text string
            return self._bytes(arg, depth, text=True)
        if major == 4:                          # array
            return self._array(arg, depth)
        if major == 5:                          # map
            return self._map(arg, depth)
        if major == 7:                          # simple / float
            if info in (20, 21):
                return info == 21               # false / true
            if info == 22:
                return None                     # null
            return arg                          # float arg left as raw int
        raise _Malformed(f"major type {major}")

    def _bytes(self, arg: Optional[int], depth: int, text: bool) -> Any:
        if arg is None:                         # indefinite: chunks until break
            out = bytearray()
            while True:
                chunk = self.decode(depth + 1)
                if chunk is _BREAK:
                    break
                out.extend(chunk if isinstance(chunk, (bytes, bytearray))
                           else str(chunk).encode())
            raw = bytes(out)
        else:
            raw = self._need(arg)
        return raw.decode("utf-8", "replace") if text else raw

    def _array(self, arg: Optional[int], depth: int) -> List[Any]:
        out: List[Any] = []
        if arg is None:
            while True:
                item = self.decode(depth + 1)
                if item is _BREAK:
                    break
                out.append(item)
        else:
            for _ in range(arg):
                self._count()
                out.append(self.decode(depth + 1))
        return out

    def _map(self, arg: Optional[int], depth: int) -> Dict[Any, Any]:
        out: Dict[Any, Any] = {}
        if arg is None:
            while True:
                key = self.decode(depth + 1)
                if key is _BREAK:
                    break
                out[_hashable(key)] = self.decode(depth + 1)
        else:
            for _ in range(arg):
                self._count()
                key = self.decode(depth + 1)
                out[_hashable(key)] = self.decode(depth + 1)
        return out


class _Malformed(Exception):
    pass


def _hashable(key: Any) -> Any:
    """Make a decoded CBOR value usable as a dict key. Maps can nest maps and
    arrays as keys, both unhashable in Python, so this recurses — a crafted
    bundle must not raise, and `TypeError: unhashable type` is a raise."""
    if isinstance(key, list):
        return tuple(_hashable(k) for k in key)
    if isinstance(key, dict):
        return tuple((k, _hashable(v)) for k, v in key.items())
    return key


def cbor_decode(data: bytes) -> Optional[Any]:
    """Decode one top-level CBOR item. None on any malformation — never raises.

    A BPv7 bundle is a CBOR indefinite-length array, so this returns a list of
    the bundle's blocks (each itself a list)."""
    try:
        return _Cursor(data).decode()
    except (_Malformed, ValueError, IndexError, RecursionError):
        return None


# --------------------------------------------------------------------------
# bundle interpretation
# --------------------------------------------------------------------------


def _eid(value: Any) -> str:
    """Render a BPv7 endpoint id `[scheme, ssp]` as a URI string."""
    if not isinstance(value, list) or len(value) != 2:
        return "dtn:none"
    scheme, ssp = value
    if scheme == 1:                             # dtn scheme
        if ssp == 0:
            return "dtn:none"
        return "dtn:" + str(ssp)
    if scheme == 2:                             # ipn scheme
        if isinstance(ssp, list) and len(ssp) >= 2:
            return f"ipn:{ssp[0]}.{ssp[1]}"
        return f"ipn:{ssp}"
    return f"scheme{scheme}:{ssp}"


class Bundle(NamedTuple):
    version: int
    flags: int
    source: str
    destination: str
    report_to: str
    creation_time: int        # DTN time (ms since 2000-01-01), 0 if unset
    sequence: int
    lifetime_ms: int
    block_types: Tuple[int, ...]
    payload_len: int
    has_bpsec: bool           # a BIB or BCB block is present
    is_admin: bool


def parse_bundle(data: bytes) -> Optional[Bundle]:
    """Decode a BPv7 bundle's cleartext structure, or None if it is not one.

    Only the primary block and the list of canonical block types are
    interpreted; payloads and CRCs are left alone.
    """
    blocks = cbor_decode(data)
    # A bundle is an array whose first element is the primary block (itself an
    # array of at least 8 elements).
    if (not isinstance(blocks, list) or not blocks
            or not isinstance(blocks[0], list) or len(blocks[0]) < 8):
        return None
    primary = blocks[0]
    version = primary[0]
    if version != 7:
        return None                             # not BPv7

    flags = primary[1] if isinstance(primary[1], int) else 0
    destination = _eid(primary[3])
    source = _eid(primary[4])
    report_to = _eid(primary[5])

    creation = primary[6]
    if isinstance(creation, list) and len(creation) >= 2:
        creation_time, sequence = int(creation[0] or 0), int(creation[1] or 0)
    else:
        creation_time, sequence = 0, 0
    lifetime = primary[7] if isinstance(primary[7], int) else 0

    block_types: List[int] = []
    payload_len = 0
    for block in blocks[1:]:
        if not isinstance(block, list) or len(block) < 5:
            continue
        btype = block[0] if isinstance(block[0], int) else -1
        block_types.append(btype)
        if btype == 1 and isinstance(block[4], (bytes, bytearray)):
            payload_len = len(block[4])

    return Bundle(
        version=version,
        flags=flags,
        source=source,
        destination=destination,
        report_to=report_to,
        creation_time=creation_time,
        sequence=sequence,
        lifetime_ms=lifetime,
        block_types=tuple(block_types),
        payload_len=payload_len,
        has_bpsec=any(b in (11, 12) for b in block_types),
        is_admin=bool(flags & _FLAG_ADMIN_RECORD),
    )


class DtnSource(CaptureSource):
    """Observations from DTN bundles carried one-per-UDP-datagram.

    CHANNEL GRANULARITY. The source endpoint id is the identity, the
    destination endpoint id is the responder. `Rarity` then answers "a bundle
    from an endpoint id the network has never carried", which — on a protocol
    whose header authenticates nothing without BPSec — is the provenance
    signal the whole ontology rests on.
    """

    domain = "dtn"

    def __init__(self, path: Path | str, ports=DEFAULT_PORTS,
                 any_port: bool = False):
        self.path = Path(path)
        self.ports = tuple(ports)
        self.any_port = any_port
        self.stats = {"frames": 0, "datagrams": 0, "bundles": 0,
                      "unsecured": 0, "admin_records": 0}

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

            bundle = parse_bundle(segment.payload)
            if bundle is None:
                continue
            self.stats["bundles"] += 1
            if not bundle.has_bpsec:
                self.stats["unsecured"] += 1
            if bundle.is_admin:
                self.stats["admin_records"] += 1
            yield self._observation(bundle, ts, packet, frame_number)

    def _observation(self, bundle: Bundle, ts: float, packet,
                     frame_number: int) -> Observation:
        named = [BLOCK_TYPES.get(b, str(b)) for b in bundle.block_types]
        attrs: Dict[str, Any] = {
            # The header is cleartext; the payload may not be, but we never
            # read it, so "encrypted" describes what we report: metadata only.
            "encrypted": bundle.has_bpsec,
            "bp_version": str(bundle.version),
            "source_eid": bundle.source,
            "dest_eid": bundle.destination,
            "report_to_eid": bundle.report_to,
            "lifetime_s": f"{bundle.lifetime_ms / 1000.0:g}",
            "creation_time": str(bundle.creation_time),
            "sequence": str(bundle.sequence),
            "payload_len": str(bundle.payload_len),
            "blocks": " ".join(named),
            "bpsec": "1" if bundle.has_bpsec else "0",
            "admin_record": "1" if bundle.is_admin else "0",
            "no_fragment": "1" if bundle.flags & _FLAG_NO_FRAGMENT else "0",
            "ack_requested": "1" if bundle.flags & _FLAG_ACK_REQUESTED else "0",
        }
        return Observation(
            ts=ts,
            channel=Channel(
                domain="dtn",
                dims={"proto": "dtn"},
                initiator=Entity("dtn_eid", bundle.source),
                responder=Entity("dtn_eid", bundle.destination),
            ),
            direction=Direction.EGRESS,
            size=bundle.payload_len,
            kind="dtn_bundle",
            wire_size=len(packet.payload) if packet.payload else bundle.payload_len,
            attrs=attrs,
            locus=Locus(source=self.path.name, frames=(frame_number,)),
        )
