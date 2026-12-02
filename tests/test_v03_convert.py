"""v0.3 converter: conversion statistics, Base Event, reports, CLI exit codes, resume."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from siem_bench.cli import main
from siem_bench.convert import converter as cv
from siem_bench.inputs import windows as win
from siem_bench.ocsf.schema import load_schema

ROOT = Path(__file__).resolve().parent.parent
LOGS = ROOT / "examples" / "logs"
XML = LOGS / "synthetic-windows.xml"


@pytest.fixture(scope="module")
def schema():
    return load_schema("C1")


def test_field_statuses_and_not_judged_fields_are_kept(schema):
    c = cv.Converter(schema)
    ev = next(e for e in win.iter_events([XML]) if e["type_key"] == "sysmon:10")
    ev["EventData"]["BrandNewField"] = "x"
    rec = c.convert(ev).record
    assert rec["unmapped"]["BrandNewField"] == "x"  # nothing is lost silently
    assert rec["unmapped"]["CallTrace"].startswith("C:\\Windows")
    assert rec["actual_permissions"] == 0x1410
    fields = {f["field"]: f["status"] for f in c.type_rows()[0]["fields"]}
    assert fields["EventData.BrandNewField"] == "not_judged"
    assert fields["EventData.CallTrace"] == "unmapped"
    assert fields["EventData.GrantedAccess"] == "mapped"


def test_caption_siblings_are_written(schema):
    c = cv.Converter(schema)
    recs = {e["type_key"]: c.convert(e).record for e in win.iter_events([XML])}
    r = recs["security:4625"]
    assert (r["class_name"], r["category_name"], r["activity_name"], r["type_name"]) == ("Authentication", "Identity & Access Management", "Logon", "Authentication: Logon")
    assert (r["severity"], r["status"]) == ("Informational", "Failure")
    assert recs["sysmon:4"]["type_name"] == "Base Event: Unknown"


def test_unsupported_types_base_event_or_skip(schema):
    ev = next(e for e in win.iter_events([XML]) if e["type_key"] == "sysmon:4")
    base = cv.Converter(schema).convert(ev)
    assert not base.supported and base.record["class_uid"] == 0 and base.record["type_uid"] == 0
    assert base.record["unmapped"]["State"] == "Started" and base.issues == []
    assert cv.Converter(schema, unsupported="skip").convert(ev).record is None


def test_every_synthetic_record_is_schema_valid_except_missing_actor(schema):
    c = cv.Converter(schema)
    for ev in win.iter_events([XML]):
        c.convert(ev)
    issues = {k for k in c.issues}
    # Sysmon 5 has no actor in the source and nothing is invented for it.
    assert issues == {"sysmon:5 required_missing actor"}


def test_convert_cli_outputs_reports_and_exit_codes(tmp_path, capsys):
    out = tmp_path / "out"
    assert main(["convert", str(XML), "--out-dir", str(out), "--quiet"]) == 0
    lines = (out / "ocsf.ndjson").read_text().splitlines()
    assert len(lines) == 18 and all(json.loads(x)["metadata"]["version"] == "1.10.0" for x in lines)
    rep = json.loads((out / "convert-report.json").read_text())
    assert rep["input"]["records_read"] == 18 and rep["output"]["records_base_event"] == 1
    assert rep["validation"]["invalid_records"] == 1
    assert {t["type_key"] for t in rep["types"]} >= {"sysmon:1", "security:4625", "microsoft-windows-powershell:4104"}
    assert rep["tiers"]["file"] == "sigmahq-r2026-07-01.json"
    md = (out / "convert-report.md").read_text()
    assert "Tier-1 fields that do not reach an OCSF attribute" in md
    assert (out / "convert-report.html").read_text().startswith("<!doctype html>")
    # --fail-on: the Sysmon 5 record fails "required: actor"; the Sysmon 4 record has no mapping
    assert main(["convert", str(XML), "--out-dir", str(out), "--quiet", "--fail-on", "invalid"]) == 1
    assert main(["convert", str(XML), "--out-dir", str(out), "--quiet", "--fail-on", "unsupported"]) == 1
    assert main(["convert", str(XML), "--out-dir", str(out), "--quiet", "--fail-on", "skipped"]) == 0
    assert main(["convert", str(tmp_path / "nope.evtx"), "--out-dir", str(out)]) == 2
    assert main(["convert", str(XML), "--out-dir", str(out), "--resume"]) == 2  # --resume needs --per-file
    err = capsys.readouterr().err
    assert "no such file" in err and "--resume needs --per-file" in err


def test_html_report_escapes_log_values(tmp_path):
    text = XML.read_text().replace("cmd.exe /c whoami /all", "<script>alert(1)</script>")
    src = tmp_path / "x.xml"
    src.write_text(text)
    out = tmp_path / "o"
    # put the hostile value where the report prints it: an unreadable record's message
    src2 = tmp_path / "bad.ndjson"
    src2.write_text('{"Event": {"System": "<script>alert(2)</script>"}}\n')
    assert main(["convert", str(src), str(src2), "--out-dir", str(out), "--quiet"]) == 0
    html = (out / "convert-report.html").read_text()
    assert "<script>" not in html


def test_per_file_resume(tmp_path):
    inp = tmp_path / "in"
    inp.mkdir()
    for name in ("a.xml", "b.xml"):
        (inp / name).write_text(XML.read_text())
    out = tmp_path / "out"
    assert main(["convert", str(inp), "--out-dir", str(out), "--per-file", "--quiet"]) == 0
    first = json.loads((out / "convert-report.json").read_text())
    assert sorted(p.name for p in (out / "ocsf").glob("*.ndjson")) == ["a.xml.ndjson", "b.xml.ndjson"]
    (out / "ocsf" / "b.xml.ndjson").unlink()  # "interrupted" before b finished
    assert main(["convert", str(inp), "--out-dir", str(out), "--per-file", "--resume", "--quiet"]) == 0
    second = json.loads((out / "convert-report.json").read_text())
    assert second["output"]["resumed_files"] == 1
    assert second["output"]["records_written"] == first["output"]["records_written"] == 36
    assert second["types"] == first["types"]
