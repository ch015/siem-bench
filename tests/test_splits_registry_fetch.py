import hashlib

import pytest

from siem_bench import splits
from siem_bench.datasets.fetch import ChecksumError, fetch_file, verify_local
from siem_bench.datasets.registry import DatasetFile, Registry, load_registry


def test_split_is_dataset_level_and_deterministic():
    ids = [f"ds{i}" for i in range(200)]
    a = splits.assign(ids, seed="s", test_fraction=0.3)
    assert a == splits.assign(list(reversed(ids)), seed="s", test_fraction=0.3)
    assert 40 <= len(splits.split_ids(a, "test")) <= 80  # per-key threshold, not an exact count
    assert set(splits.split_ids(a, "dev")).isdisjoint(splits.split_ids(a, "test"))
    assert a != splits.assign(ids, seed="other", test_fraction=0.3)


def test_committed_registry(root):
    reg = load_registry(root / "specs/datasets/otrf-atomic-windows.yaml")
    assert len(reg.files) == 155 and len(reg.commit) == 40
    assert sum(1 for f in reg.files if f.metadata) == 142
    assert all(len(f.sha256) == 64 for f in reg.files)


def _local_registry(tmp_path, payload: bytes, digest: str | None = None) -> Registry:
    src = tmp_path / "upstream" / "datasets"
    src.mkdir(parents=True)
    (src / "x.zip").write_bytes(payload)
    f = DatasetFile(id="x", path="datasets/x.zip", sha256=digest or hashlib.sha256(payload).hexdigest(), size=len(payload), metadata=None)
    return Registry(id="t", repo="r", commit="0" * 40, base_url=(tmp_path / "upstream").as_uri() + "/", format="otrf-zip", license_note="", files=(f,))


def test_fetch_verifies_checksum_offline(tmp_path):
    """Uses a file:// URL: no network."""
    reg = _local_registry(tmp_path, b"payload")
    data = tmp_path / "data"
    assert fetch_file(reg, reg.files[0], data).status == "downloaded"
    assert fetch_file(reg, reg.files[0], data).status == "cached"
    assert verify_local(reg, reg.files[0], data).read_bytes() == b"payload"


def test_fetch_rejects_bad_checksum(tmp_path):
    reg = _local_registry(tmp_path, b"payload", digest="0" * 64)
    with pytest.raises(ChecksumError):
        fetch_file(reg, reg.files[0], tmp_path / "data")
    assert not reg.local_path(tmp_path / "data", reg.files[0]).exists()
