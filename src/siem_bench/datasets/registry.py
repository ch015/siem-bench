"""Dataset registry files (specs/datasets/*.yaml)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml


@dataclass(frozen=True)
class DatasetFile:
    id: str
    path: str
    sha256: str
    size: int
    metadata: str | None


@dataclass(frozen=True)
class Registry:
    id: str
    repo: str
    commit: str
    base_url: str
    format: str
    license_note: str
    files: tuple[DatasetFile, ...]

    def get(self, file_id: str) -> DatasetFile:
        for f in self.files:
            if f.id == file_id:
                return f
        raise KeyError(f"{file_id!r} not in registry {self.id}")

    def local_path(self, data_dir: Path, f: DatasetFile) -> Path:
        return data_dir / "raw" / self.id / Path(f.path).name.replace(".zip", "") / Path(f.path).name


def load_registry(path: str | Path) -> Registry:
    with open(path, encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)
    files = tuple(
        DatasetFile(id=f["id"], path=f["path"], sha256=f["sha256"], size=int(f["size"]), metadata=f.get("metadata"))
        for f in raw["files"]
    )
    ids = [f.id for f in files]
    if len(ids) != len(set(ids)):
        raise ValueError(f"duplicate dataset ids in {path}")
    return Registry(
        id=raw["id"],
        repo=raw["repo"],
        commit=raw["commit"],
        base_url=raw["base_url"],
        format=raw["format"],
        license_note=raw.get("license_note", ""),
        files=files,
    )
