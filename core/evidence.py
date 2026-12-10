"""Evidence seal — a tamper-evident record of what was analysed.

A REPORT IS AN ASSERTION; THIS MAKES IT CHECKABLE. The tool already stamps a
report with its own provenance (vantage, host, capture time). The seal goes
one step further and binds that provenance to the exact bytes it describes:
the SHA-256 of the source capture, the SHA-256 of the report that was
produced from it, the tool's own version and git commit, the operator, and
the engagement reference. Anyone handed the capture and the manifest can
recompute the hashes and know nothing was altered between capture and report
— the chain-of-custody property an assessment or an incident write-up needs
and that a bare text report cannot offer.

IT PROVES INTEGRITY, NOT INNOCENCE. The manifest records what was seen and
that it was unaltered; it does not and cannot prove the capture itself was
lawful or complete. That honesty is the point — an overclaiming seal is worse
than none. Signing is optional (a detached GPG signature) and best-effort:
its absence is reported, never hidden.

Hashing is the only thing here that touches a file, and it only reads.
"""

from __future__ import annotations

import dataclasses
import hashlib
import os
import subprocess
import time
from typing import List, Optional

__all__ = [
    "Artifact", "Manifest", "sha256_file", "sha256_bytes",
    "build_manifest", "manifest_to_dict", "write_manifest",
    "render_manifest", "sign_manifest", "TOOL_VERSION",
]

#: Best-effort tool version. The git commit (resolved at seal time) is the
#: precise identifier; this is the human-facing release line.
TOOL_VERSION = "0.1"

_CHUNK = 1024 * 1024


@dataclasses.dataclass
class Artifact:
    """One file (or stream) the analysis produced, with its hash."""

    name: str                           # e.g. "report (stdout)", "out.html"
    sha256: str
    bytes: int


@dataclasses.dataclass
class Manifest:
    """The sealed record: provenance plus the hashes it is bound to."""

    tool: str
    version: str
    git_commit: str
    created_at: float
    operator: str
    host: str
    kernel: str
    vantage: str
    scope_ref: str
    source: Optional[str]
    source_sha256: Optional[str]
    source_bytes: Optional[int]
    artifacts: List[Artifact]
    note: str


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path) -> "tuple[str, int]":
    """`(hexdigest, byte_count)` for a file, read in chunks so a large
    capture does not have to fit in memory."""
    digest = hashlib.sha256()
    total = 0
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(_CHUNK)
            if not chunk:
                break
            digest.update(chunk)
            total += len(chunk)
    return digest.hexdigest(), total


def _git_commit() -> str:
    """The tool's own commit, for provenance — best-effort, '' off a repo."""
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return ""
    return result.stdout.strip() if result.returncode == 0 else ""


def build_manifest(
    source: Optional[str],
    report_text: str,
    artifact_paths: "list[str]",
    stats: Optional[dict] = None,
    scope=None,
    note: str = "",
) -> Manifest:
    """Assemble a manifest from the analysis outputs and provenance.

    `source` is hashed when it is a real file (a `read`; a live capture has
    no retained source and leaves the hash null). `report_text` is hashed as
    the "report (stdout)" artifact so the exact bytes the operator saw are
    sealed even though they were printed, not written. Each existing path in
    `artifact_paths` is hashed too.
    """
    stats = stats or {}
    identity = stats.get("host_identity")
    host = kernel = vantage = ""
    if identity is not None:
        host = getattr(identity, "hostname", "") or ""
        kernel = getattr(identity, "kernel", "") or ""
        try:
            vantage = identity.summary()
        except Exception:                # pragma: no cover - defensive
            vantage = ""

    source_sha = source_bytes = None
    source_name = None
    if source and os.path.exists(source) and os.path.isfile(source):
        source_name = source
        source_sha, source_bytes = sha256_file(source)

    artifacts: List[Artifact] = []
    if report_text:
        data = report_text.encode("utf-8", "replace")
        artifacts.append(Artifact("report (stdout)", sha256_bytes(data), len(data)))
    seen = set()
    for path in artifact_paths:
        if not path or path in seen or not os.path.exists(path):
            continue
        seen.add(path)
        try:
            digest, size = sha256_file(path)
        except OSError:
            continue
        artifacts.append(Artifact(os.path.basename(path), digest, size))

    return Manifest(
        tool="tid-semantiQ",
        version=TOOL_VERSION,
        git_commit=_git_commit(),
        created_at=time.time(),
        operator=os.environ.get("USER") or os.environ.get("USERNAME") or "",
        host=host,
        kernel=kernel,
        vantage=vantage,
        scope_ref=(getattr(scope, "ref", "") or "") if scope else "",
        source=source_name,
        source_sha256=source_sha,
        source_bytes=source_bytes,
        artifacts=artifacts,
        note=note,
    )


def manifest_to_dict(manifest: Manifest) -> dict:
    data = dataclasses.asdict(manifest)
    data["schema"] = 1
    return data


def write_manifest(manifest: Manifest, path) -> None:
    import json

    with open(path, "w", encoding="utf-8") as handle:
        json.dump(manifest_to_dict(manifest), handle, indent=2, sort_keys=False)


def render_manifest(manifest: Manifest) -> str:
    """A short human summary of the seal, for the terminal."""
    lines = [f"evidence seal — {manifest.tool} {manifest.version}"]
    if manifest.git_commit:
        lines.append(f"  commit    {manifest.git_commit[:12]}")
    when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(manifest.created_at))
    lines.append(f"  sealed    {when}")
    if manifest.operator:
        lines.append(f"  operator  {manifest.operator}")
    if manifest.vantage:
        lines.append(f"  vantage   {manifest.vantage}")
    if manifest.scope_ref:
        lines.append(f"  scope     {manifest.scope_ref}")
    if manifest.source_sha256:
        lines.append(f"  source    {manifest.source} "
                     f"({manifest.source_bytes:,} bytes)")
        lines.append(f"            sha256 {manifest.source_sha256}")
    else:
        lines.append("  source    (live capture — no retained file to hash)")
    for art in manifest.artifacts:
        lines.append(f"  artifact  {art.name} ({art.bytes:,} bytes)")
        lines.append(f"            sha256 {art.sha256}")
    return "\n".join(lines)


def sign_manifest(path) -> Optional[str]:
    """Detached-GPG-sign the manifest file, best-effort. Returns the signature
    path on success, or None (with the reason left to the caller to report) —
    a failed signature never invalidates the manifest, which stands on its
    hashes alone."""
    sig = f"{path}.asc"
    try:
        result = subprocess.run(
            ["gpg", "--batch", "--yes", "--armor", "--detach-sign",
             "--output", sig, str(path)],
            capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    return sig if result.returncode == 0 and os.path.exists(sig) else None
