"""v0.3 cross-check with the official OCSF JSON Schemas (vendored from the OCSF schema server)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from siem_bench.cli import main
from siem_bench.convert import converter as cv
from siem_bench.inputs import windows as win
from siem_bench.ocsf import official
from siem_bench.ocsf.schema import load_schema

ROOT = Path(__file__).resolve().parent.parent
LOGS = ROOT / "examples" / "logs" / "synthetic-windows.xml"


def test_vendored_json_schemas_match_manifest_and_cover_the_mapping_set():
    assert official.verify_files() == []
    uids = {s.doc.class_uid for s in cv.load_mapping_set().values()} | {0}
    assert uids <= set(official.classes())
    m = official.manifest()
    assert m["ocsf_version"] == "1.10.0" and m["query"] == "profiles=host&extensions=win"


def test_official_validator_detects_problems_independently():
    good = {"class_uid": 1007, "activity_id": 1, "type_uid": 100701, "category_uid": 1, "severity_id": 1, "time": 1,
            "metadata": {"version": "1.10.0", "product": {"name": "x"}}, "device": {"type_id": 0, "hostname": "WS01"},
            "actor": {"process": {"pid": 1}}, "process": {"pid": 2}}
    assert official.validate(good) == []
    bad = json.loads(json.dumps(good))
    del bad["actor"]
    bad["not_an_attribute"] = 1
    bad["process"]["pid"] = "two"
    errs = official.validate(bad)
    assert "actor: required" in errs and "not_an_attribute: additionalProperties" in errs and "process.pid: type" in errs
    assert official.validate({"class_uid": 999999}) == ["class_uid: no vendored JSON Schema for class 999999"]


def test_own_and_official_validators_agree_on_the_synthetic_conversions():
    conv = cv.Converter(load_schema("C1"))
    for ev in win.iter_events([LOGS]):
        res = conv.convert(ev)
        own_ok = not res.issues
        off = official.validate(res.record)
        assert own_ok == (not off), (res.type_key, res.issues, off)


def test_convert_with_both_validators_reports_agreement(tmp_path):
    out = tmp_path / "o"
    assert main(["convert", str(LOGS), "--out-dir", str(out), "--validate", "both", "--quiet"]) == 0
    rep = json.loads((out / "convert-report.json").read_text())
    assert rep["official_validation"]["invalid_records"] == rep["validation"]["invalid_records"] == 1
    assert rep["official_validation"]["agreement_with_own_validator"] == {"own_invalid/official_invalid": 1, "own_valid/official_valid": 17}


@pytest.mark.parametrize("flag", [[], ["--official"]])
def test_validate_command(tmp_path, flag):
    out = tmp_path / "o"
    main(["convert", str(LOGS), "--out-dir", str(out), "--quiet", "--unsupported", "skip"])
    assert main(["validate", "--input", str(out / "ocsf.ndjson"), *flag]) == 1  # the Sysmon 5 record has no actor
