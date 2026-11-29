from siem_bench.mappers import get_mapper, mapper_names
from siem_bench.ocsf import validate_event


def test_registry():
    assert mapper_names() == ["llm-direct", "llm-spec-author", "rule-ref", "unmapped-baseline"]


def test_rule_ref_valid_and_type_coverage(schema, sample_events):
    m = get_mapper("rule-ref")
    for ev in sample_events:
        out = m.map(ev)
        if ev["type_key"] in m.type_keys:
            assert out is not None and validate_event(out, schema) == [], ev["uid"]
        else:
            assert out is None


def test_unmapped_baseline_keeps_everything(schema, layout_events):
    m = get_mapper("unmapped-baseline")
    out = m.map(layout_events[0])
    assert out["class_uid"] == 0 and validate_event(out, schema) == []
    assert out["unmapped"]["Image"].endswith("cmd.exe")
    assert "RuleName" not in out["unmapped"]
