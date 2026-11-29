"""Regression tests for IMPL-REVIEW M4, m13 (fingerprints and pins)."""

import json
import shutil

import pytest

from siem_bench.experiment import load_experiment, run
from siem_bench.ocsf import schema as schema_mod


def _run(root, tmp_path, name, specs_dir=None):
    exp = load_experiment(root / "experiments/sample.yaml")
    exp.resamples = 50
    if specs_dir is not None:
        exp.specs_dir = specs_dir
    run(exp, tmp_path / name)
    return json.loads((tmp_path / name / "report.json").read_text()), json.loads((tmp_path / name / "manifest.json").read_text())


def test_m4_include_file_change_changes_spec_fingerprint(root, tmp_path):
    specs = tmp_path / "specs"
    shutil.copytree(root / "specs/gold/dev", specs)
    r1, _ = _run(root, tmp_path, "a", specs)
    inc = specs / "_windows_system.yaml"
    inc.write_text(inc.read_text().replace("to: device.hostname, tier: 2", "to: device.hostname, tier: 1"))
    r2, _ = _run(root, tmp_path, "b", specs)
    assert r1["specs"]["sysmon:1"] != r2["specs"]["sysmon:1"]


def test_m4_report_and_manifest_identify_inputs(root, tmp_path):
    r, m = _run(root, tmp_path, "a")
    fp = r["fingerprints"]
    assert set(fp["mappers"]) == {"rule-ref", "unmapped-baseline", "llm-direct-mock", "llm-spec-author-mock"}
    assert all(len(v) == 64 for v in fp["mappers"].values())
    assert len(fp["ocsf_schema"]) == 64
    assert fp["uv_lock"] is None or len(fp["uv_lock"]) == 64
    assert set(m["git"]) == {"commit", "dirty"}
    _, m2 = _run(root, tmp_path, "b")
    assert m["run_id"] != m2["run_id"]  # unique per execution


def test_m13_vendored_schema_hash_is_checked(root, tmp_path):
    schema_mod.verify_vendored(root / "specs/ocsf/CONFIG")
    bad = tmp_path / "CONFIG"
    bad.write_text((root / "specs/ocsf/CONFIG").read_text().replace("vendored_sha256: ", "vendored_sha256: 00"))
    with pytest.raises(ValueError):
        schema_mod.verify_vendored(bad)
