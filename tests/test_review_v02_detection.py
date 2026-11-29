"""Regression tests for IMPL-REVIEW-v0.2 J2, m1, m4, m5, m6 (detection analysis). Hand-computed expectations."""

from __future__ import annotations

import copy
import json
import re
import threading
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from siem_bench.detection import evaluator as ev
from siem_bench.detection import impact, pipelines as pl, rules as rules_mod
from siem_bench.gold.spec import generate, load_specs
from siem_bench.ocsf import load_schema

ROOT = Path(__file__).resolve().parents[1]
SCOPE = ROOT / "specs" / "sigma" / "logsources.yaml"
SPECS = load_specs(ROOT / "specs" / "gold" / "dev")
CLASSES = sorted({s.doc.class_uid for s in SPECS.values()})


IDS: dict[str, str] = {}


def _rule(name: str, body: str, logsource: str = "{category: process_creation, product: windows}") -> rules_mod.RuleFile:
    """Synthetic rule; the id is a UUID (pySigma rejects other ids), mapped back by title in RID()."""
    rid = IDS.setdefault(name, str(uuid.uuid5(uuid.NAMESPACE_URL, f"siem-bench-test/{name}")))
    text = f"title: {name}\nid: {rid}\nstatus: test\nlogsource: {logsource}\ndetection:\n{body}\n"
    return rules_mod.RuleFile(f"{name}.yml", text)


def RID(name: str) -> str:  # noqa: N802
    return IDS[name]


def _prepare(files):
    sel = rules_mod.select_rules(files, rules_mod.Scope.load(SCOPE), ["test"])
    return impact.prepare(sel, load_schema("C1"), CLASSES)


# --- J2 / m4: hand-computed golden for the four sets and the split of Δ_schema ---------------------


def _golden_event():
    return {
        "uid": "g:1", "dataset": "g", "source_format": "otrf-other", "type_key": "sysmon:1", "provider_from": "record",
        "System": {"ProviderName": "Microsoft-Windows-Sysmon", "EventID": "1", "Channel": "Microsoft-Windows-Sysmon/Operational",
                   "Computer": "h.example.test"},
        "EventData": {"UtcTime": "2026-01-01 00:00:00.000", "Image": "C:\\w\\tool.exe", "CommandLine": "tool run abc",
                      "User": "DOM\\u", "ParentImage": "C:\\w\\p.exe", "OriginalFileName": "x.exe", "ProcessId": "10"},
        "collector": {},
    }


GOLDEN_RULES = [
    _rule("r1-unmapped", "  s:\n    OriginalFileName: 'x.exe'\n  condition: s"),          # G1: unmapped
    _rule("r2-transformed", "  s:\n    User|startswith: 'DOM\\'\n  condition: s"),          # G1: user_name transform
    _rule("r3-pipeline", "  s:\n    ParentImage|endswith: '\\p.exe'\n  condition: s"),     # pipeline path differs from G1
    _rule("r4-mapper", "  s:\n    CommandLine|contains: 'abc'\n  condition: s"),           # mapper omits cmd_line
]


def test_j2_m4_hand_computed_sets_and_deltas():
    e = _golden_event()
    gold, _ = generate(SPECS["sysmon:1"], e)
    pred = copy.deepcopy(gold)
    del pred["process"]["cmd_line"]
    prep = _prepare(GOLDEN_RULES)
    s, d = impact.compute(prep, impact.DetectionInput(events=[e], gold={"g:1": gold}, outputs={"m": {"g:1": pred}}, specs=SPECS))
    assert sorted(map(tuple, d["alerts"]["native"])) == sorted((RID(r), "g:1") for r in ("r1-unmapped", "r2-transformed", "r3-pipeline", "r4-mapper"))
    a = s["alerts"]
    assert (a["native"], a["gold_star_repr"], a["gold_star"], a["gold"]) == (4, 3, 2, 1)
    assert s["delta_schema"]["lost"] == 1 and s["delta_schema"]["gained"] == 0          # r1 only: OCSF/G1 cannot hold it
    assert s["delta_g1_value"]["lost"] == 1 and s["delta_g1_value"]["gained"] == 0      # r2 only: G1 changed the value
    assert s["delta_pipeline"]["lost"] == 1                                             # r3
    assert s["mappers"]["m"]["delta_mapper"]["lost"] == 1                               # r4
    assert s["attribution"]["delta_schema_lost"] == {"sysmon:1 EventData.OriginalFileName (unmapped)": 1}
    assert s["attribution"]["delta_g1_value_lost"] == {"sysmon:1 EventData.User (user_name)": 1}
    assert s["mappers"]["m"]["attribution_lost"] == {"sysmon:1 EventData.CommandLine": 1}


def test_j2_normalized_empty_value_is_not_a_schema_gain():
    # IpAddress '-' is normalized away by G1; a NOT filter on it then passes in gold*.
    e = {"uid": "s:1", "dataset": "s", "source_format": "otrf-other", "type_key": "security:4624", "provider_from": "record",
         "System": {"ProviderName": "Microsoft-Windows-Security-Auditing", "EventID": "4624", "Channel": "Security"},
         "EventData": {"LogonType": "3", "IpAddress": "-", "TargetUserName": "u"}, "collector": {}}
    gold, _ = generate(SPECS["security:4624"], e)
    r = _rule("smb", "  s:\n    EventID: 4624\n    LogonType: 3\n  f:\n    IpAddress: '-'\n  condition: s and not f",
              "{product: windows, service: security}")
    s, _ = impact.compute(_prepare([r]), impact.DetectionInput(events=[e], gold={"s:1": gold}, outputs={}, specs=SPECS))
    assert s["delta_schema"]["gained"] == 0
    assert s["delta_g1_value"]["gained"] == 1
    assert s["attribution"]["delta_g1_value_gained"] == {"security:4624 EventData.IpAddress (normalized_empty)": 1}


# --- m1: invalid type_uid is its own reason and counted per rule ---------------------------------


def test_m1_invalid_type_uid_is_not_convertible_and_counted_per_rule():
    r = _rule("x4624", "  s:\n    EventID: [4624, 4625]\n    LogonType: 10\n  condition: s", "{product: windows, service: security}")
    prep = _prepare([r])
    c = prep.convertibility
    assert c["ocsf_pipeline"] == {"invalid_logsource_condition": 1}
    assert c["invalid_type_uid_conditions"] == {"3002001": 1}
    assert c["rule_convertibility"] == 0.0


# --- m5: Δ_pipeline cause labels ----------------------------------------------------------------------


def test_m5_pipeline_causes_distinguish_alt_paths_and_missing_g1_paths():
    table = pl.G1Table(SPECS["sysmon:1"])
    pmap = {"ParentImage": ["process.parent_process.file.path"], "OriginalFileName": ["process.file.internal_name"],
            "Image": ["actor.process.file.path"]}
    assert impact.path_cause("ParentImage", pmap, table) == "g1_alt_not_populated:ParentImage pipeline=process.parent_process.file.path"
    assert impact.path_cause("OriginalFileName", pmap, table) == "g1_has_no_path:OriginalFileName (unmapped) pipeline=process.file.internal_name"
    assert impact.path_cause("Image", pmap, table) == "path_differs:Image pipeline=actor.process.file.path g1=process.file.path"
    assert impact.path_cause("CommandLine", {}, table) == "field_not_mapped_by_pipeline:CommandLine"


# --- m6: predicate exceptions are counted ---------------------------------------------------------------


def test_m6_predicate_errors_are_counted():
    errors: dict = {}

    def boom(_acc):
        raise TypeError("x")

    assert impact._safe(boom, ev.OcsfAccessor({}), errors) is False
    assert errors == {"TypeError": 1}


def test_m6_report_has_predicate_error_count(tmp_path):
    from siem_bench.experiment import load_experiment, run

    rep = run(load_experiment(ROOT / "experiments/sample.yaml"), tmp_path / "o")
    assert rep["detection"]["predicate_errors"] == {}


