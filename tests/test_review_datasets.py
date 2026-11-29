"""Regression tests for IMPL-REVIEW M2, M3, m9 (download paths, splits, selection)."""

import hashlib
import json
from collections import defaultdict
from pathlib import PurePosixPath

import pytest

from siem_bench import splits
from siem_bench.datasets.fetch import fetch_file, verify_local
from siem_bench.datasets.registry import DatasetFile, Registry, load_registry


def _registry(tmp_path, files):
    up = tmp_path / "upstream"
    entries = []
    for path, payload in files:
        dest = up / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(payload)
        entries.append(DatasetFile(id=path.removesuffix(".zip"), path=path, sha256=hashlib.sha256(payload).hexdigest(), size=len(payload), metadata=None))
    return Registry(id="t", repo="r", commit="0" * 40, base_url=up.as_uri() + "/", format="otrf-zip", license_note="", files=tuple(entries))


def test_m2_same_basename_files_do_not_collide(tmp_path):
    reg = _registry(tmp_path, [("a/host/same.zip", b"host"), ("a/network/same.zip", b"network")])
    data = tmp_path / "data"
    for f in reg.files:
        fetch_file(reg, f, data)
    paths = [verify_local(reg, f, data) for f in reg.files]
    assert paths[0] != paths[1]
    assert [p.read_bytes() for p in paths] == [b"host", b"network"]
    assert all(fetch_file(reg, f, data).status == "cached" for f in reg.files)


def test_m2_registry_rejects_duplicate_paths(tmp_path):
    p = tmp_path / "r.yaml"
    p.write_text(
        "id: t\nrepo: r\ncommit: c\nbase_url: u\nformat: otrf-zip\nfiles:\n"
        "  - {id: a, path: x/y.zip, sha256: s, size: 1}\n  - {id: b, path: x/y.zip, sha256: s, size: 1}\n"
    )
    with pytest.raises(ValueError):
        load_registry(p)


def test_m3_related_zips_share_a_split(root):
    reg = load_registry(root / "specs/datasets/otrf-atomic-windows.yaml")
    a = splits.assign_registry(reg, seed="siem-bench-v0.1", test_fraction=0.3)
    groups = defaultdict(set)
    for f in reg.files:
        groups[("name", PurePosixPath(f.path).name)].add(a[f.id])
        if f.metadata:
            groups[("meta", f.metadata)].add(a[f.id])
    split_groups = {k: v for k, v in groups.items() if len(v) > 1}
    assert split_groups == {}


def test_m3_assignment_is_stable_when_datasets_are_added():
    keys = {f"ds{i}": f"k{i}" for i in range(50)}
    before = splits.assign_keys(keys, seed="s", test_fraction=0.3)
    more = dict(keys, extra1="kx1", extra2="kx2")
    after = splits.assign_keys(more, seed="s", test_fraction=0.3)
    assert {k: after[k] for k in keys} == before


def test_m3_pinned_split_file_matches_recomputation(root):
    pinned = json.loads((root / "specs/splits/otrf-atomic-windows.json").read_text())
    reg = load_registry(root / "specs/datasets/otrf-atomic-windows.yaml")
    a = splits.assign_registry(reg, seed=pinned["seed"], test_fraction=pinned["test_fraction"])
    assert pinned["assignment"] == a
    assert pinned["registry_sha256"] == hashlib.sha256((root / "specs/datasets/otrf-atomic-windows.yaml").read_bytes()).hexdigest()


def test_m9_selection_is_stratified_by_tactic(root):
    reg = load_registry(root / "specs/datasets/otrf-atomic-windows.yaml")
    a = splits.assign_registry(reg, seed="siem-bench-v0.1", test_fraction=0.3)
    dev = splits.split_ids(a, "dev")
    chosen = splits.select(dev, n=12, seed="v0.1-select")
    assert len(chosen) == 12 and chosen == splits.select(dev, n=12, seed="v0.1-select")
    assert len({c.split("/", 1)[0] for c in chosen}) >= 6
