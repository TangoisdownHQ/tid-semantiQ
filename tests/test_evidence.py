"""Evidence seal — the manifest binds provenance to exact bytes.

THE POINT OF THIS FILE is that the seal is checkable and honest: the hashes
must be real SHA-256 over the actual bytes, a live capture (no retained file)
must leave the source hash null rather than inventing one, and the manifest
round-trips to JSON so a reviewer can recompute everything. Hashing reads a
file and nothing else.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.evidence import (
    build_manifest,
    manifest_to_dict,
    render_manifest,
    sha256_bytes,
    sha256_file,
    write_manifest,
)


class _Identity:
    """A stand-in HostIdentity — build_manifest only calls .summary() and
    reads .hostname/.kernel."""

    hostname = "testbox"
    kernel = "Linux 6.0-test"

    def summary(self):
        return "testbox (eth0 10.0.0.5)"


def test_sha256_bytes_matches_hashlib():
    data = b"the quick brown fox"
    assert sha256_bytes(data) == hashlib.sha256(data).hexdigest()


def test_sha256_file_hashes_the_real_bytes():
    with tempfile.NamedTemporaryFile("wb", delete=False) as fh:
        fh.write(b"A" * 5000)
        path = fh.name
    try:
        digest, size = sha256_file(path)
        assert size == 5000
        assert digest == hashlib.sha256(b"A" * 5000).hexdigest()
    finally:
        os.unlink(path)


def test_manifest_seals_source_and_report_for_a_file_read():
    with tempfile.NamedTemporaryFile("wb", suffix=".pcap", delete=False) as fh:
        fh.write(b"\xd4\xc3\xb2\xa1 pretend pcap")
        source = fh.name
    try:
        m = build_manifest(
            source=source, report_text="REPORT BODY",
            artifact_paths=[], stats={"host_identity": _Identity()})
    finally:
        os.unlink(source)

    assert m.source == source
    assert m.source_sha256 == hashlib.sha256(
        b"\xd4\xc3\xb2\xa1 pretend pcap").hexdigest()
    assert m.host == "testbox" and m.vantage == "testbox (eth0 10.0.0.5)"
    # the report the operator saw is sealed too, by its own bytes
    report_art = [a for a in m.artifacts if a.name == "report (stdout)"]
    assert report_art and report_art[0].sha256 == sha256_bytes(b"REPORT BODY")


def test_manifest_for_a_live_capture_has_no_source_hash():
    m = build_manifest(source=None, report_text="X", artifact_paths=[],
                       stats={})
    assert m.source is None and m.source_sha256 is None
    text = render_manifest(m)
    assert "no retained file" in text


def test_manifest_hashes_named_artifacts_and_skips_missing():
    with tempfile.NamedTemporaryFile("wb", suffix=".html", delete=False) as fh:
        fh.write(b"<html></html>")
        html = fh.name
    try:
        m = build_manifest(
            source=None, report_text="", artifact_paths=[html, "/no/such/file"],
            stats={})
    finally:
        os.unlink(html)
    names = {a.name for a in m.artifacts}
    assert os.path.basename(html) in names
    assert all("no" not in a.name for a in m.artifacts)   # missing one skipped


def test_manifest_round_trips_through_json():
    m = build_manifest(source=None, report_text="R", artifact_paths=[], stats={})
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        path = fh.name
    try:
        write_manifest(m, path)
        data = json.load(open(path))
    finally:
        os.unlink(path)
    assert data["schema"] == 1
    assert data["tool"] == "tid-semantiQ"
    assert data["artifacts"][0]["sha256"] == sha256_bytes(b"R")


def test_manifest_to_dict_carries_provenance_fields():
    m = build_manifest(source=None, report_text="", artifact_paths=[], stats={})
    d = manifest_to_dict(m)
    for key in ("tool", "version", "git_commit", "created_at", "operator",
                "artifacts", "scope_ref"):
        assert key in d, key


def _run_all():
    import traceback

    tests = sorted((n, f) for n, f in globals().items()
                   if n.startswith("test_") and callable(f))
    failed = 0
    for name_, fn in tests:
        try:
            fn()
            print(f"  ok    {name_}")
        except Exception:
            failed += 1
            print(f"  FAIL  {name_}")
            traceback.print_exc()
    print(f"\n{len(tests) - failed}/{len(tests)} passed")
    return failed


if __name__ == "__main__":
    sys.exit(1 if _run_all() else 0)
