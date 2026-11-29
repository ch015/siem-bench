"""Download the pinned SigmaHQ rules (network step; ``siem-bench fetch-sigma``).

GitHub's source archive for a commit is downloaded to a temporary file.
Only the members listed in the committed manifest
(``specs/sigma/sigmahq-rules.json``: path -> SHA-256) are extracted, each
is verified, and they are written to ``data/sigma/sigma-<commit12>/``
(git-ignored). The archive's own bytes are not pinned because GitHub does
not promise stable archive checksums; the per-file hashes are the check.
The rules are DRL-1.1 licensed and are not redistributed by this project.
"""

from __future__ import annotations

import hashlib
import os
import tarfile
import tempfile
import urllib.request
from pathlib import Path, PurePosixPath

from siem_bench.datasets.fetch import USER_AGENT, ChecksumError
from siem_bench.detection.rules import SigmaSource


def _member_rel(name: str) -> str | None:
    """Strip the archive's top directory; reject absolute or parent paths."""
    p = PurePosixPath(name)
    if p.is_absolute() or ".." in p.parts or len(p.parts) < 2:
        return None
    return PurePosixPath(*p.parts[1:]).as_posix()


def extract_verified(archive: Path, src: SigmaSource, data_dir: Path) -> dict[str, int]:
    dest = src.local_dir(data_dir)
    wanted = dict(src.manifest)
    written = 0
    with tarfile.open(archive, "r:gz") as tf:
        for m in tf:
            if not m.isfile():
                continue
            rel = _member_rel(m.name)
            if rel is None or rel not in wanted:
                continue
            fh = tf.extractfile(m)
            if fh is None:
                continue
            data = fh.read()
            digest = hashlib.sha256(data).hexdigest()
            if digest != wanted[rel]:
                raise ChecksumError(f"{rel}: sha256 {digest} != expected {wanted[rel]}")
            out = dest / rel
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(data)
            written += 1
            del wanted[rel]
    if wanted:
        raise ChecksumError(f"{len(wanted)} manifest file(s) not in the archive, e.g. {sorted(wanted)[:3]}")
    return {"written": written}


def fetch_sigma(src: SigmaSource, data_dir: Path, *, timeout: int = 300) -> dict[str, int]:
    dest = src.local_dir(data_dir)
    if dest.exists():
        bad = 0
        for rel, sha in src.manifest.items():
            p = dest / rel
            if not p.is_file() or hashlib.sha256(p.read_bytes()).hexdigest() != sha:
                bad += 1
                break
        if not bad:
            return {"written": 0, "cached": len(src.manifest)}
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(src.archive_url, headers={"User-Agent": USER_AGENT})
    fd, tmp = tempfile.mkstemp(dir=dest.parent, suffix=".tar.gz.part")
    try:
        with os.fdopen(fd, "wb") as out, urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            while block := resp.read(1 << 20):
                out.write(block)
        return extract_verified(Path(tmp), src, data_dir)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
