"""Dataset registry files (specs/datasets/*.yaml)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path, PurePosixPath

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
        """Mirror the repository-relative path, so different files never share a path (review M2)."""
        rel = PurePosixPath(f.path)
        if rel.is_absolute() or ".." in rel.parts:
            raise ValueError(f"unsafe dataset path {f.path!r}")
        return Path(data_dir) / "raw" / self.id / Path(*rel.parts)


def load_registry(path: str | Path) -> Registry:
    with open(path, encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)
    files = tuple(
        DatasetFile(id=f["id"], path=f["path"], sha256=f["sha256"], size=int(f["size"]), metadata=f.get("metadata"))
        for f in raw["files"]
    )
    for label, values in (("ids", [f.id for f in files]), ("paths", [f.path for f in files])):
        dupes = sorted({v for v in values if values.count(v) > 1})
        if dupes:
            raise ValueError(f"duplicate dataset {label} in {path}: {dupes[:5]}")
    return Registry(
        id=raw["id"],
        repo=raw["repo"],
        commit=raw["commit"],
        base_url=raw["base_url"],
        format=raw["format"],
        license_note=raw.get("license_note", ""),
        files=files,
    )
