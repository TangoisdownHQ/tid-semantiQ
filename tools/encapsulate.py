#!/usr/bin/env python3
"""Wrap externally-recovered frames into a pcap semantiQ can read.

This is the operator-facing front of the pcap-encapsulation bridge. Point your
SDR / DTN toolchain's output at it and it produces a pcap that
`semantiq.py read --lorawan` or `--dtn` interprets as if the frames had been
captured over IP.

INPUT FORMATS (one frame per line, or length-delimited binary):

    --format hex       each line is hex, e.g.  40 26 01 1f 88 80 07 00 ...
    --format base64    each line is base64 of one frame
    --format lines     alias for hex (whitespace ignored)
    --format binary    a stream of u16-big-endian length + that many bytes

Examples:

    # off-air LoRa: gr-lora dumped PHYPayloads as hex, one per line
    python3 tools/encapsulate.py --encap lorawan --format hex \\
        phypayloads.hex out/lora_air.pcap
    python3 semantiq.py read out/lora_air.pcap --lorawan --baseline lora.db

    # DTN bundles recovered from a space link, base64 per line
    python3 tools/encapsulate.py --encap dtn --format base64 \\
        bundles.b64 out/dtn.pcap
    python3 semantiq.py read out/dtn.pcap --dtn --baseline dtn.db
"""

from __future__ import annotations

import argparse
import base64
import binascii
import sys
from pathlib import Path
from typing import List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from capture.bridge import ENCAPSULATIONS, encapsulate, write_pcap

Frame = Tuple[float, bytes]

#: Deterministic timestamps so the same input always yields the same pcap.
_BASE_TS = 1_795_000_000.0


def _read_frames(path: Path, fmt: str) -> List[bytes]:
    if fmt == "binary":
        return _read_binary(path.read_bytes())
    frames: List[bytes] = []
    for lineno, line in enumerate(path.read_text().splitlines(), start=1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            if fmt in ("hex", "lines"):
                frames.append(bytes.fromhex(line.replace(" ", "")))
            elif fmt == "base64":
                frames.append(base64.b64decode(line, validate=True))
            else:
                raise ValueError(f"unknown format {fmt!r}")
        except (binascii.Error, ValueError) as error:
            raise SystemExit(f"{path}:{lineno}: not valid {fmt}: {error}")
    return frames


def _read_binary(data: bytes) -> List[bytes]:
    frames: List[bytes] = []
    offset = 0
    while offset + 2 <= len(data):
        length = int.from_bytes(data[offset:offset + 2], "big")
        offset += 2
        if offset + length > len(data):
            raise SystemExit("binary stream truncated mid-frame")
        frames.append(data[offset:offset + length])
        offset += length
    return frames


def main() -> int:
    parser = argparse.ArgumentParser(
        description="wrap recovered frames into a pcap semantiQ can read")
    parser.add_argument("input", help="file of recovered frames")
    parser.add_argument("output", help="pcap to write")
    parser.add_argument("--encap", choices=ENCAPSULATIONS, required=True,
                        help="how to wrap each frame")
    parser.add_argument("--format", default="hex",
                        choices=("hex", "lines", "base64", "binary"),
                        help="input frame format (default: hex)")
    parser.add_argument("--port", type=int, default=0,
                        help="UDP destination port for --encap udp")
    parser.add_argument("--interval", type=float, default=1.0,
                        help="seconds between frames in the output (default: 1)")
    args = parser.parse_args()

    payloads = _read_frames(Path(args.input), args.format)
    if not payloads:
        raise SystemExit(f"{args.input}: no frames read")

    frames: List[Frame] = [
        (_BASE_TS + i * args.interval, p) for i, p in enumerate(payloads)
    ]
    wrapped = encapsulate(frames, args.encap, port=args.port)
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    count = write_pcap(out, wrapped)
    print(f"{out}: {count} frames, encap={args.encap} "
          f"(read with semantiq.py read {out} --{args.encap})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
