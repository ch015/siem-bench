import json

from siem_bench.cli import main
from siem_bench.experiment import load_experiment, run


def test_sample_run_is_deterministic(root, tmp_path, monkeypatch):
    monkeypatch.chdir(root)
    exp = load_experiment(root / "experiments/sample.yaml")
    exp.resamples = 200
    r1 = run(exp, tmp_path / "a")
    run(exp, tmp_path / "b")
    assert (tmp_path / "a/report.json").read_bytes() == (tmp_path / "b/report.json").read_bytes()
    assert r1["counts"]["scored_events"] == 108
    assert r1["counts"]["gold_invalid_by_type"] == {}
    rr, base = r1["mappers"]["rule-ref"]["metrics"], r1["mappers"]["unmapped-baseline"]["metrics"]
    assert rr["class_accuracy"] == 1.0 and rr["schema_validity_rate"] == 1.0
    assert rr["field_f1"] > base["field_f1"]
    assert base["source_field_coverage"] == 1.0 and base["queryable_coverage"] < rr["queryable_coverage"]
    manifest = json.loads((tmp_path / "a/manifest.json").read_text())
    assert manifest["report_sha256"] and "started_unix" in manifest
    assert "started" not in (tmp_path / "a/report.json").read_text()


def test_cli_commands(root, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(root)
    assert main(["lint-specs"]) == 0
    assert main(["map", "--input", "tests/fixtures/otrf_layouts.jsonl"]) == 0
    out = capsys.readouterr().out.strip().splitlines()
    rows = [json.loads(line) for line in out[1:]]
    assert len(rows) == 5 and rows[0]["ocsf"]["class_uid"] == 1007
    mapped = tmp_path / "m.jsonl"
    mapped.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    assert main(["validate", "--input", str(mapped)]) == 0
    assert capsys.readouterr().out.strip().endswith("5/5 valid (C1), 0 skipped (no output)")
    assert main(["splits"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert len(doc["assignment"]) == 155
    assert main(["profile", "--input", "examples/sample/synthetic-a.jsonl"]) == 0
