"""Checksum-verified download (network step; never used by the tests' default path)."""

from __future__ import annotations

import os
import tempfile
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from siem_bench import jsonutil
from siem_bench.datasets.registry import DatasetFile, Registry

USER_AGENT = "siem-bench-fetch"


class ChecksumError(Exception):
    pass


@dataclass(frozen=True)
class FetchResult:
    id: str
    path: Path
    status: str  # "downloaded" | "cached"


def fetch_file(registry: Registry, f: DatasetFile, data_dir: Path, *, base_url: str | None = None, timeout: int = 120) -> FetchResult:
    dest = registry.local_path(data_dir, f)
    if dest.exists() and jsonutil.sha256_file(dest) == f.sha256:
        return FetchResult(f.id, dest, "cached")
    dest.parent.mkdir(parents=True, exist_ok=True)
    url = (base_url or registry.base_url) + urllib.parse.quote(f.path)  # paths may hold spaces (EVTX-ATTACK-SAMPLES)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    fd, tmp = tempfile.mkstemp(dir=dest.parent, suffix=".part")
    try:
        with os.fdopen(fd, "wb") as out, urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            while block := resp.read(1 << 20):
                out.write(block)
        digest = jsonutil.sha256_file(tmp)
        if digest != f.sha256:
            raise ChecksumError(f"{f.id}: sha256 {digest} != expected {f.sha256}")
        os.replace(tmp, dest)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return FetchResult(f.id, dest, "downloaded")


def verify_local(registry: Registry, f: DatasetFile, data_dir: Path) -> Path:
    dest = registry.local_path(data_dir, f)
    if not dest.exists():
        raise FileNotFoundError(f"{f.id}: {dest} not found; run `siem-bench fetch` first")
    digest = jsonutil.sha256_file(dest)
    if digest != f.sha256:
        raise ChecksumError(f"{f.id}: sha256 {digest} != expected {f.sha256}")
    return dest
