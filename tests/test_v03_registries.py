"""v0.3 real-use registries (EVTX-ATTACK-SAMPLES, Splunk attack_data) and URL quoting in fetch (offline)."""

from __future__ import annotations

import hashlib
import io
import re
from pathlib import Path

import pytest

from siem_bench.datasets import fetch
from siem_bench.datasets.registry import load_registry

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("name,commit,count", [
    ("evtx-attack-samples", "4ceed2f4706daf601c212a8f91c113dd85349a2c", 278),
    ("splunk-attack-data", "282ddc739c551822584515f10fc7849d1f736bba", 174),
])
def test_registries_are_pinned_and_well_formed(name, commit, count, tmp_path):
    reg = load_registry(ROOT / "specs" / "datasets" / f"{name}.yaml")
    assert reg.commit == commit and commit in reg.base_url and len(reg.files) == count
    for f in reg.files:
        assert re.fullmatch(r"[0-9a-f]{64}", f.sha256) and f.size > 0
        assert reg.local_path(tmp_path, f).is_relative_to(tmp_path)


def test_fetch_quotes_paths_with_spaces(tmp_path, monkeypatch):
    reg = load_registry(ROOT / "specs" / "datasets" / "evtx-attack-samples.yaml")
    data = b"ElfFile\0synthetic"
    f = reg.files[0].__class__(id="x", path="Credential Access/a b&c.evtx", sha256=hashlib.sha256(data).hexdigest(), size=len(data), metadata=None)
    seen = {}

    def fake_urlopen(req, timeout=0):
        seen["url"] = req.full_url
        return io.BytesIO(data)

    monkeypatch.setattr(fetch.urllib.request, "urlopen", fake_urlopen)
    res = fetch.fetch_file(reg, f, tmp_path)
    assert seen["url"].endswith("/Credential%20Access/a%20b%26c.evtx")
    assert res.path.read_bytes() == data
