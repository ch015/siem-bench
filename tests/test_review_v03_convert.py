"""Regression tests for IMPL-REVIEW-v0.3: convert (K1, K3, m8 transforms, m9, m10, n1, n2)."""

from __future__ import annotations

import json
import os
from pathlib import Path

from siem_bench.cli import main
from siem_bench.convert import converter as cv
from siem_bench.inputs import windows as win
from siem_bench.mapping import transforms
from siem_bench.ocsf.schema import load_schema
from siem_bench.userreport import render_markdown

ROOT = Path(__file__).resolve().parents[1]
LOGS = ROOT / "examples" / "logs"
XML = LOGS / "synthetic-windows.xml"


def _ecs_only(tmp_path: Path) -> Path:
    docs = [json.loads(x) for x in (LOGS / "synthetic-winlogbeat.ndjson").read_text().splitlines()]
    for d in docs[:3]:  # sysmon 1, 3, 4: as Elastic's ingest pipelines leave them (ECS fields only)
        del d["winlog"]["event_data"]
        d["process"] = {"executable": "C:\\x.exe"}
    p = tmp_path / "ecs.ndjson"
    p.write_text("\n".join(json.dumps(d) for d in docs) + "\n")
    return p


# --- K1: ECS-only documents are not turned into near-empty "valid" records -------------------------------


def test_k1_ecs_only_documents_are_skipped_and_reported(tmp_path):
    src = _ecs_only(tmp_path)
    out = tmp_path / "o"
    assert main(["convert", str(src), "--out-dir", str(out), "--quiet"]) == 0
    rep = json.loads((out / "convert-report.json").read_text())
    # sysmon 1 and 3 have mappings and lost all their fields; sysmon 4 has no mapping either way
    assert rep["input"]["skip_reasons"] == {"no_event_data": 2}
    assert rep["output"]["records_written"] == 16
    assert "without winlog.event_data" in (out / "convert-report.md").read_text()
    assert main(["convert", str(src), "--out-dir", str(out), "--quiet", "--fail-on", "skipped"]) == 1


def test_k1_tier1_rate_is_zero_when_no_tier1_field_is_present():
    c = cv.Converter(load_schema("C1"))
    ev = next(e for e in win.iter_events([XML]) if e["type_key"] == "sysmon:22")
    for f in ("QueryName", "Image"):
        ev["EventData"].pop(f)
    c.convert(ev)
    row = c.type_rows({"sysmon:22": {"EventData.QueryName", "EventData.Image"}})[0]
    assert row["tier1_mapping_rate"] == 0.0 and row["tier1_fields_absent"] == ["EventData.Image", "EventData.QueryName"]


# --- K3: --per-file output names never collide; --resume checks the input --------------------------------


def _two_inputs(tmp_path: Path, a: str, b: str) -> Path:
    root = tmp_path / "in"
    lines = XML.read_text().splitlines()
    for rel, n in ((a, 9), (b, 1)):
        f = root / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("\n".join(lines[1:1 + n]) + "\n")
    return root


def test_k3_per_file_names_do_not_collide(tmp_path):
    for a, b in (("본사/Security.xml", "지사/Security.xml"), ("x y/a.xml", "x_y/a.xml"), ("A.xml", "a.xml")):
        root = _two_inputs(tmp_path / a.replace("/", "-"), a, b)
        if len([q for q in root.rglob("*") if q.is_file()]) < 2:
            continue  # case-insensitive file system: A.xml and a.xml are the same file
        out = root.parent / "o"
        assert main(["convert", str(root), "--out-dir", str(out), "--per-file", "--quiet"]) == 0
        written = sum(len(p.read_text().splitlines()) for p in (out / "ocsf").rglob("*.ndjson"))
        rep = json.loads((out / "convert-report.json").read_text())
        assert written == rep["output"]["records_written"] == 10, (a, b)
        assert main(["convert", str(root), "--out-dir", str(out), "--per-file", "--resume", "--quiet"]) == 0
        rep2 = json.loads((out / "convert-report.json").read_text())
        assert rep2["output"]["records_written"] == 10 and rep2["output"]["resumed_files"] == 2
        assert rep2["types"] == rep["types"]


def test_k3_resume_redoes_a_file_that_changed(tmp_path):
    root = _two_inputs(tmp_path, "a.xml", "b.xml")
    out = tmp_path / "o"
    assert main(["convert", str(root), "--out-dir", str(out), "--per-file", "--quiet"]) == 0
    lines = XML.read_text().splitlines()
    (root / "b.xml").write_text("\n".join(lines[1:4]) + "\n")  # b grew from 1 to 3 events
    st = os.stat(root / "b.xml")
    os.utime(root / "b.xml", ns=(st.st_atime_ns, st.st_mtime_ns + 10**9))
    assert main(["convert", str(root), "--out-dir", str(out), "--per-file", "--resume", "--quiet"]) == 0
    rep = json.loads((out / "convert-report.json").read_text())
    assert rep["output"]["resumed_files"] == 1 and rep["output"]["records_written"] == 12


# --- m8: rendered token elevation text ---------------------------------------------------------------------


def test_m8_rendered_token_elevation_type():
    assert transforms.t_token_elevation_type_id("%%1937") == 2
    assert transforms.t_token_elevation_type_id("TokenElevationTypeFull (2)") == 2
    assert transforms.t_token_elevation_type_id("TokenElevationTypeDefault (1)") == 1


# --- m9: an output path that cannot be created is a usage error ------------------------------------------------


def test_m9_bad_out_dir_is_exit_2(tmp_path, capsys):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    assert main(["convert", str(XML), "--out-dir", str(blocker / "sub"), "--quiet"]) == 2
    assert "internal error" not in capsys.readouterr().err


# --- m10: NOTICE lists every vendored OCSF file ----------------------------------------------------------------------


def test_m10_notice_lists_vendored_ocsf_files():
    notice = (ROOT / "NOTICE").read_text()
    for f in (ROOT / "src" / "siem_bench" / "ocsf" / "data").glob("*.json"):
        assert f.name in notice, f.name


# --- n1, n2: Markdown escaping and throughput ------------------------------------------------------------------------


def test_n1_markdown_escapes_html():
    md = render_markdown("t", "s", [("table", ["a"], [["T <img src=x onerror=alert(9)>"]]), ("list", ["<b>x</b>"])])
    assert "<img" not in md and "<b>" not in md and "&lt;img" in md


def test_n2_throughput_is_not_reported_for_tiny_or_resumed_runs(tmp_path):
    out = tmp_path / "o"
    assert main(["convert", str(XML), "--out-dir", str(out), "--quiet"]) == 0
    rep = json.loads((out / "convert-report.json").read_text())
    assert rep["throughput"]["records_per_second"] is None  # 18 records in well under a second
    assert rep["throughput"]["records_this_run"] == 18


def test_n2_cli_summary_line_has_no_none_rate(tmp_path, capsys):
    (tmp_path / "in").mkdir()
    (tmp_path / "in" / "a.xml").write_text(XML.read_text())
    (tmp_path / "in" / "agent.log").write_text("not a log\n")
    assert main(["convert", str(tmp_path / "in"), "--out-dir", str(tmp_path / "o"), "--quiet"]) == 0
    line = capsys.readouterr().out.splitlines()[0]
    assert "None" not in line and "rate n/a (under 1 s)" in line and "1 files skipped" in line
