import copy

from siem_bench.gold.spec import generate
from siem_bench.scoring import loss


def _status(specs, ev, pred, field):
    spec = specs[ev["type_key"]]
    _, assignments = generate(spec, ev)
    return loss.field_statuses(ev, spec, assignments, pred)[field]


def test_statuses(specs, layout_events):
    ev = layout_events[0]
    gold, _ = generate(specs["sysmon:1"], ev)
    assert _status(specs, ev, gold, "EventData.CommandLine") == "queryable"
    assert _status(specs, ev, gold, "EventData.OriginalFileName") == "unmapped"
    moved = copy.deepcopy(gold)
    cmd = moved["process"].pop("cmd_line")
    moved["process"]["working_directory"] = cmd
    assert _status(specs, ev, moved, "EventData.CommandLine") == "misplaced"
    raw = {"class_uid": 0, "raw_data": 'CommandLine="C:\\Windows\\System32\\cmd.exe" /c whoami'}
    assert _status(specs, ev, raw, "EventData.CommandLine") == "raw_only"
    assert _status(specs, ev, {"class_uid": 0}, "EventData.CommandLine") == "lost"


def test_record_counters_and_weights(specs, layout_events):
    ev = layout_events[0]
    spec = specs["sysmon:1"]
    gold, assignments = generate(spec, ev)
    c = loss.score_record(ev, spec, assignments, gold)
    assert c["fields"] == c["fields_queryable"] + c["fields_unmapped"]
    assert c["fields_lost"] == 0
    # OriginalFileName has no OCSF home: unrepresentable, not a mapper loss (IMPL-REVIEW m8)
    assert c["tier1_not_queryable"] == 0 and c["tier1_unrepresentable"] == 1
    empty = loss.score_record(ev, spec, assignments, None)
    assert empty["fields_lost"] == empty["fields"] and empty["weight_retained"] == 0
