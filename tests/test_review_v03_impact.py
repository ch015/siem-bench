"""Regression tests for IMPL-REVIEW-v0.3: sigma-impact (K1 impact side, K2, m6, m7) and docs (n3, n4)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from siem_bench.cli import main
from siem_bench.detection import rules as rules_mod
from siem_bench.detection import user_impact as ui

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "tests" / "fixtures" / "v03-rules"
LOGS = ROOT / "examples" / "logs"
XML = LOGS / "synthetic-windows.xml"


def _rules(tmp_path: Path, names: list[str]) -> Path:
    d = tmp_path / "rules"
    d.mkdir()
    for n in names:
        shutil.copy(RULES / "windows" / n, d / n)
    return d


# --- K2: two rules with the same id are kept apart -------------------------------------------------------------


def test_k2_duplicate_rule_ids_are_not_merged(tmp_path):
    d = _rules(tmp_path, ["r1_granted_access.yml", "r3_whoami.yml"])
    text = (d / "r3_whoami.yml").read_text().replace("5e1a0001-0000-4000-8000-000000000003", "5e1a0001-0000-4000-8000-000000000001")
    (d / "r3_whoami.yml").write_text(text)  # copied rule kept the original's id
    rep = ui.run_sigma_impact(ui.ImpactOptions(rules_dir=d, logs=[str(XML)], out_dir=tmp_path / "o"))
    rows = {r["path"]: r for r in rep["rules"]}
    assert rows["r1_granted_access.yml"]["native"] == 1 and rows["r1_granted_access.yml"]["lost"] == 1
    assert rows["r3_whoami.yml"]["native"] == 1 and rows["r3_whoami.yml"]["lost"] == 0
    assert rep["summary"]["alerts"]["native"] == 2
    assert rep["rules_input"]["duplicate_ids"] == {"5e1a0001-0000-4000-8000-000000000001": ["r1_granted_access.yml", "r3_whoami.yml"]}
    ui.exit_code(rep, [])
    sarif = ui.sarif(rep, d)
    ids = [r["ruleId"] for r in sarif["runs"][0]["results"]]
    assert len(ids) == len(set(ids))


def test_k2_unique_ids_keep_their_plain_rule_id():
    sel = rules_mod.select_rules(rules_mod.load_rule_files(RULES), rules_mod.Scope.load(ROOT / "src/siem_bench/data/sigma/logsources.yaml"), ["test", "stable"])
    assert all("@" not in r.rule_id for r in sel.rules) and sel.duplicate_ids == {}


# --- K1 (impact side) and m6: nothing evaluated is an input error, not a pass ------------------------------------


def test_m6_no_rules_evaluated_is_exit_2(tmp_path, capsys):
    d = tmp_path / "r"
    d.mkdir()
    (d / "x.yml").write_text("foo: bar\n")
    out = tmp_path / "o"
    assert main(["sigma-impact", "--rules", str(d), "--logs", str(XML), "--out-dir", str(out), "--fail-on", "lost"]) == 2
    assert "no rule was evaluated" in capsys.readouterr().err
    assert (out / "sigma-impact.md").exists()  # the report still explains what was excluded


def test_m6_no_records_evaluated_is_exit_2(tmp_path, capsys):
    docs = [json.loads(x) for x in (LOGS / "synthetic-winlogbeat.ndjson").read_text().splitlines()]
    for d in docs:
        d["winlog"].pop("event_data", None)
    p = tmp_path / "ecs.ndjson"
    p.write_text("\n".join(json.dumps(d) for d in docs) + "\n")
    assert main(["sigma-impact", "--rules", str(RULES), "--logs", str(p), "--out-dir", str(tmp_path / "o"), "--fail-on", "lost"]) == 2
    assert "no record was evaluated" in capsys.readouterr().err


# --- m7: which records lost alerts, and which fields changed when no single cause was found ------------------------


def test_m7_lost_alerts_name_their_records(tmp_path):
    rep = ui.run_sigma_impact(ui.ImpactOptions(rules_dir=RULES, logs=[str(XML)], out_dir=tmp_path / "o"))
    t1 = next(r for r in rep["rules"] if r["title"].startswith("T1 "))
    assert t1["lost_examples"] == [{"record": "synthetic-windows.xml:7", "event_record_id": "1007", "type": "sysmon:10"}]
    ui.exit_code(rep, [])
    ui.write_reports(tmp_path / "o", rep, RULES, with_sarif=True)
    assert "synthetic-windows.xml:7" in (tmp_path / "o" / "sigma-impact.md").read_text()


def test_m7_multiple_field_causes_are_listed(tmp_path):
    d = tmp_path / "rules"
    d.mkdir()
    # needs two fields that both have no OCSF place (CallTrace, RuleName): putting back either one alone
    # does not bring the alert back, so no single-field cause exists
    (d / "two.yml").write_text(
        "title: T two fields\nid: 5e1a0001-0000-4000-8000-0000000000a1\nstatus: test\n"
        "logsource: {product: windows, category: process_access}\n"
        "detection:\n  a: {CallTrace|contains: dbghelp}\n  b: {RuleName: '-'}\n  condition: a and b\n")
    rep = ui.run_sigma_impact(ui.ImpactOptions(rules_dir=d, logs=[str(XML)], out_dir=tmp_path / "o"))
    (row,) = rep["rules"]
    assert row["native"] == 1
    assert row["causes"]["schema_lost"] == {"multiple: CallTrace + RuleName": 1}
