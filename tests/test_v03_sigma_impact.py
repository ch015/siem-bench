"""v0.3 sigma-impact on synthetic rules and logs; expected values worked out by hand.

Rules (tests/fixtures/v03-rules) against examples/logs/synthetic-windows.xml:

T1 GrantedAccess '0x1410'   native fires on Sysmon 10. The converter writes the integer
                            actual_permissions, so the native rule on converted values misses
                            (value step); pySigma-pipeline-ocsf reads unmapped.GrantedAccess,
                            which is absent -> lost.
T2 CallTrace contains ...   CallTrace has no OCSF attribute (schema step loses it), but the
                            converter keeps it in unmapped.CallTrace and the OCSF pipeline reads
                            exactly that path (pipeline step gains it back) -> same.
T3 cmd.exe + whoami         same on both.
T4 ScriptBlockText          same (Script Activity, type_uid 100901).
T5 7045 ImagePath           same (Windows Service Activity, type_uid 20100401).
T6 4625 Status              the OCSF pipeline adds type_uid = 3002001, which is not an OCSF
                            class/activity -> lost, conversion flagged "invalid type_uid".
T7 ParentImage + Image      the pipeline reads process.parent_process.file.path; the converter
                            writes actor.process.file.path (G1's choice) -> lost.
T10 dns_query QueryName       the pipeline selects DNS Activity by class_name; the converter writes the
                            caption siblings (class_name ...) -> same.
T11 image_load ImageLoaded   the pipeline expects class_name "Process Activity" with module.file.path;
                            the converter writes Module Activity (1005) -> lost, cause class_name.
T8 correlation rule, T9 Linux rule: not evaluated.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from siem_bench.cli import main
from siem_bench.convert import converter as cv
from siem_bench.detection import impact
from siem_bench.detection import rules as rules_mod
from siem_bench.detection.tiers import SCOPE_FILE
from siem_bench.inputs import windows as win
from siem_bench.ocsf.schema import load_schema
from siem_bench.detection import user_impact as ui

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "tests" / "fixtures" / "v03-rules"
LOGS = ROOT / "examples" / "logs" / "synthetic-windows.xml"


@pytest.fixture(scope="module")
def report(tmp_path_factory):
    out = tmp_path_factory.mktemp("impact")
    rep = ui.run_sigma_impact(ui.ImpactOptions(rules_dir=RULES, logs=[str(LOGS)], out_dir=out))
    ui.exit_code(rep, [])
    ui.write_reports(out, rep, RULES, with_sarif=True)
    return rep, out


def _by_title(rep):
    return {r["title"].split(" ")[0]: r for r in rep["rules"]}


def test_hand_computed_results(report):
    rep, _ = report
    s = rep["summary"]
    assert rep["rules_input"]["files"] == 11
    assert rep["rules_input"]["excluded"] == {"correlation": 1, "out_of_scope_logsource": 1}
    assert s["rules_evaluated"] == 9
    assert s["alerts"]["native"] == 9 and s["alerts"]["ocsf"] == 5
    assert (s["lost"], s["gained"]) == (4, 0)
    r = _by_title(rep)
    assert {k: r[k]["result"] for k in ("T1", "T2", "T3", "T4", "T5", "T6", "T7", "T10", "T11")} == {
        "T1": "lost (all)", "T2": "same", "T3": "same", "T4": "same", "T5": "same", "T6": "lost (all)", "T7": "lost (all)",
        "T10": "same", "T11": "lost (all)"}
    assert "logsource:class_name=Process Activity (record Module Activity)" in r["T11"]["causes"]["pipeline_lost"]
    assert r["T1"]["causes"] == {"value_lost": {"EventData.GrantedAccess (value_changed)": 1}}
    assert r["T2"]["causes"]["schema_lost"] == {"EventData.CallTrace (unmapped)": 1}
    assert r["T2"]["causes"]["pipeline_gained"] == {"alerts": 1}
    assert r["T6"]["ocsf_conversion"] == "invalid type_uid [3002001]"
    assert "logsource:type_uid=3002001 (gold 300201)" in r["T6"]["causes"]["pipeline_lost"]
    assert r["T7"]["causes"]["pipeline_lost"] == {"g1_alt_not_populated:ParentImage pipeline=process.parent_process.file.path": 1}
    assert s["steps"]["schema"]["lost"] == 1 and s["steps"]["value"]["lost"] == 1
    assert rep["logs_input"]["records_without_mapping"] == {"sysmon:4": 1}


def test_reports_and_sarif(report):
    rep, out = report
    md = (out / "sigma-impact.md").read_text()
    assert "Rules whose alerts change (4)" in md
    assert "<script" not in (out / "sigma-impact.html").read_text()
    sarif = json.loads((out / "sigma-impact.sarif").read_text())
    assert sarif["version"] == "2.1.0"
    results = sarif["runs"][0]["results"]
    assert {x["ruleId"] for x in results} == {"5e1a0001-0000-4000-8000-000000000001", "5e1a0001-0000-4000-8000-000000000006",
                                              "5e1a0001-0000-4000-8000-000000000007", "5e1a0001-0000-4000-8000-000000000011"}
    assert all(x["level"] == "warning" for x in results)
    assert results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uriBaseId"] == "RULES"


def test_exit_codes(tmp_path, capsys):
    base = ["sigma-impact", "--rules", str(RULES), "--logs", str(LOGS), "--out-dir", str(tmp_path / "o")]
    assert main(base) == 0
    assert main(base + ["--fail-on", "lost"]) == 1
    assert main(base + ["--fail-on", "gained"]) == 0
    assert main(base + ["--fail-on", "not-converted"]) == 1
    assert main(["sigma-impact", "--rules", str(tmp_path / "none"), "--logs", str(LOGS)]) == 2
    assert main(base + ["--fail-on", "everything"]) == 2
    assert "not a directory of Sigma rules" in capsys.readouterr().err


def test_ci_user_command_step_runs_in_a_fresh_checkout(tmp_path, monkeypatch):
    """The CI step after `uv tool install .` calls the installed `siem-bench`; same commands, fresh directory."""
    work = tmp_path / "checkout"
    work.mkdir()
    for name in ("examples", "tests"):
        (work / name).symlink_to(ROOT / name)
    monkeypatch.chdir(work)
    text = (ROOT / ".github/workflows/ci.yml").read_text()
    cmds = [line.strip().split()[1:] for line in text.splitlines() if line.strip().startswith("siem-bench ") and "--version" not in line]
    assert [c[0] for c in cmds] == ["convert", "sigma-impact"]
    for argv in cmds:
        assert main(argv) == 0, argv
    assert (work / "out" / "convert" / "convert-report.html").exists() and (work / "out" / "impact" / "sigma-impact.sarif").exists()


def test_prefilter_on_converter_output_with_class_name_conditions():
    """v0.3 records carry class_name; rules selected by class_name (dns_query, image_load) must give the same sets."""
    schema = load_schema("C1")
    conv = cv.Converter(schema, validate=False)
    events, gold = [], {}
    for e in win.iter_events([LOGS]):
        res = conv.convert(e)
        if res.supported:
            events.append(e)
            gold[e["uid"]] = res.record
    scope = rules_mod.Scope.load(SCOPE_FILE)
    sel = rules_mod.select_rules(rules_mod.load_rule_files(RULES), scope, ["stable", "test"])
    prep = impact.prepare(sel, schema, sorted({s.doc.class_uid for s in conv.specs.values()}))
    assert any(impact.required_field_values(p.ocsf.conv.trees, "class_name") for p in prep.rules if p.ocsf.conv.ok)
    types = {r.rule_id: frozenset(scope.types_for(r.category, r.service)) for r in sel.rules}
    a, da = impact.compute(prep, impact.DetectionInput(events, gold, {"m": gold}, conv.specs))
    b, db = impact.compute(prep, impact.DetectionInput(events, gold, {"m": gold}, conv.specs, rule_types=types))
    assert da["alerts"] == db["alerts"] and da["mapper_alerts"] == db["mapper_alerts"] and a == b
