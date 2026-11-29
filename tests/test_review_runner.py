"""Regression tests for IMPL-REVIEW m5, m6, m7, m15 (runner, report and CLI)."""

import json
import shutil

from siem_bench.cli import main
from siem_bench.experiment import load_experiment, run


def test_m5_invalid_gold_is_excluded_from_scoring(root, tmp_path):
    specs = tmp_path / "specs"
    shutil.copytree(root / "specs/gold/dev", specs)
    p = specs / "sysmon-11.yaml"
    p.write_text(p.read_text().replace("  category_uid: 1\n", "  category_uid: 1\n  status_id: 42\n", 1))
    exp = load_experiment(root / "experiments/sample.yaml")
    exp.resamples = 50
    exp.specs_dir = specs
    report = run(exp, tmp_path / "r")
    assert report["counts"]["gold_invalid_by_type"] == {"sysmon:11": 18}
    assert report["counts"]["scored_events"] == 90
    assert "sysmon:11" not in report["mappers"]["rule-ref"]["by_type"]


def test_m6_validate_skips_null_rows(tmp_path, capsys):
    p = tmp_path / "n.jsonl"
    p.write_text('{"ocsf": null}\n{"ocsf": null}\n')
    rc = main(["validate", "--input", str(p)])
    out = capsys.readouterr().out
    assert "2 skipped" in out and "0/0 valid" in out
    assert rc == 0


def test_m15_config_paths_resolve_from_config_location(root, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert main(["run", str(root / "experiments/sample.yaml"), "--out", str(tmp_path / "out")]) == 0
    assert (tmp_path / "out/report.json").exists()


def test_m7_report_has_sensitivity_and_macro_metrics(root, tmp_path):
    exp = load_experiment(root / "experiments/sample.yaml")
    exp.resamples = 50
    run(exp, tmp_path / "r")
    m = json.loads((tmp_path / "r/report.json").read_text())["mappers"]["rule-ref"]["metrics"]
    assert m["weighted_retention_unmapped_0"] <= m["weighted_retention"] <= m["weighted_retention_unmapped_1"]
    assert 0 <= m["equal_weight_retention"] <= 1
    assert 0 <= m["field_f1_macro_by_type"] <= 1
