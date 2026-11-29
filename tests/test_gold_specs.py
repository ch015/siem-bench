"""Spec quality gates and an independent check of the gold generator."""

from siem_bench.gold.spec import generate, lint, uncovered_fields
from siem_bench.ocsf import validate_event


def test_all_specs_lint_clean(specs, schema):
    assert sorted(specs) == ["security:4624", "security:4688", "sysmon:1", "sysmon:11", "sysmon:13", "sysmon:3"]
    for spec in specs.values():
        assert lint(spec, schema) == []


def test_specs_cover_every_sample_field(specs, sample_events):
    for key, spec in specs.items():
        evs = [e for e in sample_events if e["type_key"] == key]
        assert evs, key
        assert uncovered_fields(spec, evs) == {}, key


def test_generated_gold_is_schema_valid(specs, schema, sample_events, layout_events):
    for ev in sample_events + layout_events:
        spec = specs.get(ev["type_key"])
        if spec:
            gold, _ = generate(spec, ev)
            assert validate_event(gold, schema) == [], ev["uid"]


def test_gold_for_hand_checked_record(specs, layout_events):
    """Expected values written by hand from the fixture, not from the generator."""
    gold, _ = generate(specs["sysmon:1"], layout_events[0])
    assert gold["class_uid"] == 1007 and gold["activity_id"] == 1 and gold["type_uid"] == 100701
    assert gold["time"] == 1767323045123  # EventData.UtcTime, not the collector time
    assert gold["device"] == {"hostname": "ws01.lab.example.test", "type_id": 0}
    p = gold["process"]
    assert p["pid"] == 3824 and p["uid"] == "{12345678-1234-1234-1234-123456789abc}"
    assert p["file"]["path"] == "C:\\Windows\\System32\\cmd.exe" and p["file"]["name"] == "cmd.exe"
    assert p["file"]["hashes"] == [{"algorithm_id": 2, "value": "A" * 40}, {"algorithm_id": 1, "value": "B" * 32}]
    assert p["user"] == {"name": "alice", "domain": "LAB"}
    assert p["integrity_id"] == 4 and p["integrity"] == "High"
    assert gold["actor"]["process"]["pid"] == 2088
    assert gold["actor"]["process"]["file"] == {"path": "C:\\Windows\\explorer.exe", "name": "explorer.exe", "type_id": 1}
    assert gold["unmapped"] == {
        "OriginalFileName": "Cmd.Exe", "TerminalSessionId": "1", "ProviderGuid": "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}",
        "Task": "1", "Opcode": "0", "Keywords": "-9223372036854775808", "ProcessID": "3520", "ThreadID": "4156", "UserID": "S-1-5-18",
    }
    assert "RuleName" not in gold["unmapped"]  # "-" is an empty placeholder
    assert gold["metadata"]["profiles"] == ["host"]


def test_security_4688_empty_target_user_is_not_mapped(specs, layout_events):
    gold, _ = generate(specs["security:4688"], layout_events[3])
    assert gold["process"]["pid"] == 0x7D8
    assert "user" not in gold["process"] or "name" not in gold["process"]["user"]
    assert gold["process"]["integrity_id"] == 5
    assert gold["time"] == 1767323048527
