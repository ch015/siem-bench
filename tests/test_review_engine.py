"""Regression tests for IMPL-REVIEW m10, m11, m12 (engine, transforms, adapter)."""

from siem_bench.adapters import otrf
from siem_bench.mapping import engine, transforms


def _doc(rule):
    return engine.parse_doc({"type_key": "t:1", "class_uid": 1007, "activity_id": 1, "map": [rule]})


def test_m10_fallback_sources_are_tried_before_default():
    doc = _doc({"src": ["EventData.A", "EventData.B"], "to": "severity_id", "transform": "win_level_severity_id", "default": 1})
    out, _ = engine.apply_doc(doc, {"EventData": {"A": "", "B": "2"}})
    assert out["severity_id"] == 4
    out, assignments = engine.apply_doc(doc, {"EventData": {}})
    assert out["severity_id"] == 1 and assignments == []


def test_m11_space_separated_timestamp_with_zone():
    assert transforms.t_epoch_ms("2020-11-02 04:12:58.165Z") == transforms.t_epoch_ms("2020-11-02T04:12:58.165Z") == 1604290378165


def test_m12_adapter_keeps_colliding_system_keys():
    raw = {"SourceName": "Microsoft-Windows-Sysmon", "ProviderName": "Other-Provider", "ExecutionProcessID": "10", "ProcessID": "20", "EventID": "1"}
    ev = otrf.to_g0(raw, dataset="d", uid="u")
    assert ev["System"]["ProviderName"] == "Microsoft-Windows-Sysmon"
    assert ev["System"]["ProcessID"] == "10"
    assert ev["collector"]["dup.ProviderName"] == "Other-Provider"
    assert ev["collector"]["dup.ProcessID"] == "20"
    assert ev["type_key"] == "sysmon:1"
