"""Regression tests for IMPL-REVIEW M1, m8, m12 (loss accounting)."""

import copy

from siem_bench.gold.spec import generate
from siem_bench.mappers import get_mapper
from siem_bench.scoring import loss


def _field_statuses(spec, ev, pred):
    _, assignments = generate(spec, ev)
    return loss.field_statuses(ev, spec, assignments, pred)


def test_m1_constant_and_classification_values_are_not_misplaced(specs, layout_events):
    ev = layout_events[0]  # sysmon:1: Task "1", Opcode "0", TerminalSessionId "1", Version "5"
    pred = get_mapper("rule-ref").map(ev)
    st = _field_statuses(specs["sysmon:1"], ev, pred)
    for src in ("System.Task", "System.Opcode", "EventData.TerminalSessionId", "System.Version"):
        assert st[src] == "lost", (src, st[src])


def test_m1_bool_derived_value_does_not_match_integer(specs, sample_events):
    ev = next(e for e in sample_events if e["type_key"] == "security:4624" and e["EventData"].get("ElevatedToken") == "%%1842")
    pred = {"class_uid": 3002, "activity_id": 1, "category_uid": 3, "severity_id": 1, "status_id": 1}
    st = _field_statuses(specs["security:4624"], ev, pred)
    assert st["EventData.ElevatedToken"] == "lost"


def test_m1_real_misplacement_is_still_detected(specs, layout_events):
    ev = layout_events[0]
    gold, _ = generate(specs["sysmon:1"], ev)
    moved = copy.deepcopy(gold)
    moved["process"]["working_directory"] = moved["process"].pop("cmd_line")
    assert _field_statuses(specs["sysmon:1"], ev, moved)["EventData.CommandLine"] == "misplaced"


def test_m8_critical_field_loss_excludes_unrepresentable_fields(specs, layout_events):
    ev = layout_events[0]
    spec = specs["sysmon:1"]
    gold, assignments = generate(spec, ev)
    c = loss.score_record(ev, spec, assignments, copy.deepcopy(gold))
    assert c["tier1_not_queryable"] == 0  # a perfect mapper loses nothing it could keep
    assert c["tier1_unrepresentable"] == 1  # OriginalFileName has no OCSF 1.10 attribute


def test_m12_unmapped_key_comparison_is_case_sensitive(specs, layout_events):
    ev = layout_events[0]
    pid = ev["EventData"]["ProcessId"]
    pred = {"class_uid": 0, "unmapped": {"ProcessID": pid}}  # System-style name, EventData value
    st = _field_statuses(specs["sysmon:1"], ev, pred)
    assert st["EventData.ProcessId"] != "unmapped"


def test_m1_value_equal_to_another_correctly_placed_field_is_not_misplaced(specs, layout_events):
    """OriginalFileName "Cmd.Exe" equals file.name "cmd.exe" (from Image), a correct placement of another field."""
    ev = layout_events[0]
    pred = get_mapper("rule-ref").map(ev)
    st = _field_statuses(specs["sysmon:1"], ev, pred)
    assert st["EventData.OriginalFileName"] == "lost"
    assert st["EventData.User"] == "misplaced"  # "LAB\\alice" kept unsplit in process.user.name: a real misplacement
