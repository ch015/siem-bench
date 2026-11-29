"""Detection impact end to end on the synthetic sample, plus selection, pipelines, attribution and fetch (offline)."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path

import pytest

from siem_bench.datasets.fetch import ChecksumError
from siem_bench.detection import evaluator as ev
from siem_bench.detection import fetch as sfetch
from siem_bench.detection import impact, pipelines as pl, rules as rules_mod
from siem_bench.experiment import load_experiment, run
from siem_bench.gold.spec import load_specs

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "examples" / "sigma"
SCOPE = ROOT / "specs" / "sigma" / "logsources.yaml"


@pytest.fixture(scope="module")
def sample_report(tmp_path_factory):
    out = tmp_path_factory.mktemp("det")
    exp = load_experiment(ROOT / "experiments" / "sample.yaml")
    rep = run(exp, out)
    return rep, out


def test_selection_reasons_on_synthetic_rules():
    sel = rules_mod.select_rules(rules_mod.load_rule_dir(RULES), rules_mod.Scope.load(SCOPE), ["stable", "test"])
    assert len(sel.rules) == 10
    assert sel.excluded == {"not_single_event": 1, "status": 1}


def test_native_variants_add_logsource_conditions():
    text = (RULES / "proc_creation_powershell.yml").read_text()
    conv = pl.convert_native(text, "process_creation", None)
    assert set(conv) == {"sysmon", "security"}
    sysmon_ev = {"System": {"EventID": "1", "Channel": "Microsoft-Windows-Sysmon/Operational"},
                 "EventData": {"Image": "C:\\x\\powershell.exe", "ParentImage": "C:\\Windows\\services.exe"}}
    assert conv["sysmon"].predicate(ev.NativeAccessor(sysmon_ev))
    wrong_channel = {**sysmon_ev, "System": {"EventID": "1", "Channel": "Security"}}
    assert not conv["sysmon"].predicate(ev.NativeAccessor(wrong_channel))


def test_ocsf_pipeline_type_uid_for_4624_is_not_a_valid_class(sample_report):
    # pySigma-pipeline-ocsf at 3a84aec8 adds type_uid 3002001 for EventID 4624; Authentication logon is 300201.
    rep, _ = sample_report
    det = rep["detection"]
    assert det["convertibility"]["invalid_type_uid_conditions"] == {"3002001": 1}
    assert det["attribution"]["delta_pipeline_lost"] == {"security:4624 logsource:type_uid=3002001 (gold 300201)": 8}


def test_g1_table_judgments():
    specs = load_specs(ROOT / "specs" / "gold" / "dev")
    t = pl.G1Table(specs["sysmon:1"])
    assert t.info("Image").kind == "map" and t.get("Image") == "process.file.path"
    assert t.info("OriginalFileName").kind == "unmapped" and t.get("OriginalFileName") is None
    assert t.info("User").kind == "map_transformed"
    assert t.get("EventID") == "metadata.event_code"
    assert t.info("NoSuchField").kind == "absent"
    assert t.sources_of_path("process.parent_process.file.path") == ["EventData.ParentImage"]  # alternative path
    assert t.sources_of_path("process.file.hashes.value") == ["EventData.Hashes"]


def test_sample_alert_sets_and_schema_attribution(sample_report):
    rep, out = sample_report
    det = rep["detection"]
    assert det["alerts"] == {"native": 61, "gold_star_repr": 56, "gold_star": 41, "gold": 36}
    # Δ_schema counts only fields G1 cannot place in OCSF (review J2); value changes are Δ_g1_value.
    assert det["delta_schema"]["lost"] == 5 and det["delta_schema"]["gained"] == 0
    assert det["attribution"]["delta_schema_lost"] == {"sysmon:1 EventData.OriginalFileName (unmapped)": 5}
    assert det["delta_g1_value"]["lost"] == 15
    assert det["attribution"]["delta_g1_value_lost"] == {
        "sysmon:13 EventData.TargetObject (reg_key_path)": 11,
        "sysmon:1 EventData.User (user_name)": 3,
        "sysmon:1 EventData.Hashes (sysmon_hashes)": 1,
    }
    detail = json.loads((out / "detection.json").read_text())
    per = detail["per_rule"]
    # the PE OriginalFileName rule fires natively but never on OCSF
    assert per["bb03f163-5449-4bd3-b19e-d5b863851dc7"].get("native", 0) == 5
    assert per["bb03f163-5449-4bd3-b19e-d5b863851dc7"].get("gold_star", 0) == 0


def test_unmapped_baseline_loses_every_alert_by_classification(sample_report):
    rep, _ = sample_report
    m = rep["detection"]["mappers"]["unmapped-baseline"]
    assert m["alerts"] == 0
    assert all(k.endswith("classification") for k in m["attribution_lost"])


def test_review_form_is_blank_and_marked_pending(sample_report):
    _, out = sample_report
    lines = (out / "review-gained-alerts.csv").read_text().splitlines()
    assert lines[0].startswith("# Review form (status: PENDING")
    assert lines[1].split(",")[-3:] == ["review_cause", "reviewer", "notes"]
    assert all(row.endswith(",,,") for row in lines[2:])


def test_mapper_attribution_single_path():
    text = (RULES / "file_event_dat.yml").read_text()
    from siem_bench.ocsf import load_schema

    sel = rules_mod.select_rules([rules_mod.RuleFile("r.yml", text)], rules_mod.Scope.load(SCOPE), ["test"])
    prep = impact.prepare(sel, load_schema("C1"), [1001])
    pr = prep.rules[0]
    gold = {"class_uid": 1001, "activity_id": 1, "type_uid": 100101, "file": {"path": "C:\\Users\\a\\AppData\\Local\\Temp\\x.dat"}}
    pred = {"class_uid": 1001, "activity_id": 1, "type_uid": 100101, "file": {"name": "x.dat"}}
    res = impact.attribute_mapper(pr, gold, pred)
    assert res == {"cause": "paths", "paths": ["file.path"], "method": "single"}
    wrong = {**pred, "activity_id": 2}
    assert impact.attribute_mapper(pr, gold, wrong)["cause"] == "classification"


def test_ddmin_finds_minimal_subset_within_budget():
    need = {"b", "d"}
    found = impact._ddmin(list("abcdef"), lambda s: need <= set(s), [200])
    assert set(found) == need
    assert impact._ddmin(list("abcdef"), lambda s: need <= set(s), [1]) is None


def test_report_is_deterministic(tmp_path):
    exp = load_experiment(ROOT / "experiments" / "sample.yaml")
    a = run(exp, tmp_path / "a")
    b = run(exp, tmp_path / "b")
    assert (tmp_path / "a" / "report.json").read_bytes() == (tmp_path / "b" / "report.json").read_bytes()
    assert (tmp_path / "a" / "detection.json").read_bytes() == (tmp_path / "b" / "detection.json").read_bytes()
    assert a["detection"]["pipelines"]["pysigma_pipeline_ocsf_commit"] == "3a84aec8723431341ab4d6f082e4fade33289960"


# --- pinned SigmaHQ source and fetch ----------------------------------------------


def test_sigmahq_source_is_pinned():
    src = rules_mod.load_source(ROOT / "specs" / "sigma" / "sigmahq.yaml")
    assert src.commit == "552f3fee420ef232a8e5790c4fae591847e32347"
    assert src.release == "r2026-07-01"
    assert len(src.manifest) == 2403
    assert all(p.startswith("rules/windows/") for p in src.manifest)


def _source(tmp_path: Path, files: dict[str, bytes]) -> rules_mod.SigmaSource:
    return rules_mod.SigmaSource(
        id="t", repo="r", release="x", commit="c" * 40, license="DRL-1.1", archive_url="", subdirs=["rules"],
        manifest={k: hashlib.sha256(v).hexdigest() for k, v in files.items()}, path=tmp_path / "s.yaml",
    )


def _tar(tmp_path: Path, members: dict[str, bytes]) -> Path:
    p = tmp_path / "a.tar.gz"
    with tarfile.open(p, "w:gz") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return p


def test_extract_verified_writes_only_manifest_files(tmp_path):
    good = {"rules/a.yml": b"title: a\n"}
    src = _source(tmp_path, good)
    arc = _tar(tmp_path, {"sigma-x/rules/a.yml": b"title: a\n", "sigma-x/rules/extra.yml": b"x", "../evil.yml": b"x"})
    sfetch.extract_verified(arc, src, tmp_path / "data")
    base = src.local_dir(tmp_path / "data")
    assert (base / "rules/a.yml").read_bytes() == b"title: a\n"
    assert not (base / "rules/extra.yml").exists()
    assert not (tmp_path / "evil.yml").exists()
    assert len(rules_mod.load_source_rules(src, tmp_path / "data")) == 1


def test_extract_verified_rejects_changed_file(tmp_path):
    src = _source(tmp_path, {"rules/a.yml": b"title: a\n"})
    arc = _tar(tmp_path, {"sigma-x/rules/a.yml": b"title: changed\n"})
    with pytest.raises(ChecksumError):
        sfetch.extract_verified(arc, src, tmp_path / "data")


def test_load_source_rules_fails_when_not_fetched(tmp_path):
    src = _source(tmp_path, {"rules/a.yml": b"title: a\n"})
    with pytest.raises(FileNotFoundError, match="fetch-sigma"):
        rules_mod.load_source_rules(src, tmp_path / "nodata")


def test_native_evaluator_agrees_with_sqlite_backend():
    from siem_bench.detection import crosscheck
    from siem_bench.adapters import otrf
    from siem_bench.ocsf import load_schema

    specs = load_specs(ROOT / "specs" / "gold" / "dev")
    events = [e for p in sorted((ROOT / "examples" / "sample").glob("*.jsonl")) for e in otrf.iter_jsonl(p, p.stem) if e["type_key"] in specs]
    sel = rules_mod.select_rules(rules_mod.load_rule_dir(RULES), rules_mod.Scope.load(SCOPE), ["stable", "test"])
    prep = impact.prepare(sel, load_schema("C1"), [1001, 1007, 3002, 4001, 201002])
    res = crosscheck.crosscheck(prep, events)
    assert res["rules_backend_failed"] == 0
    assert res["alerts_evaluator"] == res["alerts_sqlite"] == res["agree"] == 61
