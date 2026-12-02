"""v0.3 exact prefilter in impact.compute: skipping rule/record pairs that cannot fire changes no alert set."""

from __future__ import annotations

from pathlib import Path

from sigma import conditions as C
from sigma.types import SigmaNumber, SigmaString

from siem_bench.detection import impact
from siem_bench.detection import rules as rules_mod
from siem_bench.experiment import _load_events, load_experiment
from siem_bench.gold.spec import generate, load_specs
from siem_bench.mappers import get_mapper
from siem_bench.ocsf.schema import load_schema

ROOT = Path(__file__).resolve().parents[1]


def test_prefilter_gives_the_same_sets_as_evaluating_everything():
    exp = load_experiment(ROOT / "experiments" / "sample.yaml")
    specs = load_specs(ROOT / "specs" / "gold" / "dev")
    events = [e for e in _load_events(exp)[0] if e["type_key"] in specs]
    gold = {e["uid"]: generate(specs[e["type_key"]], e)[0] for e in events}
    mapper = get_mapper("rule-ref")
    outputs = {"rule-ref": {e["uid"]: mapper.map(e) for e in events}}
    scope = rules_mod.Scope.load(ROOT / "specs" / "sigma" / "logsources.yaml")
    sel = rules_mod.select_rules(rules_mod.load_rule_dir(ROOT / "examples" / "sigma"), scope, ["stable", "test"])
    prep = impact.prepare(sel, load_schema("C1"), sorted({s.doc.class_uid for s in specs.values()}))
    types = {r.rule_id: frozenset(scope.types_for(r.category, r.service)) for r in sel.rules}
    a, da = impact.compute(prep, impact.DetectionInput(events, gold, outputs, specs))
    b, db = impact.compute(prep, impact.DetectionInput(events, gold, outputs, specs, rule_types=types))
    assert sum(len(v) for v in da["alerts"].values()) > 0
    assert da["alerts"] == db["alerts"] and da["mapper_alerts"] == db["mapper_alerts"] and a == b


def _eq(f, v):
    return C.ConditionFieldEqualsValueExpression(f, SigmaNumber(v) if isinstance(v, int) else SigmaString(v))


def test_required_type_uids_only_reads_top_level_and():
    assert impact.required_type_uids([C.ConditionAND([_eq("type_uid", 100701), _eq("x", "y")])]) == {"100701"}
    assert impact.required_type_uids([C.ConditionOR([_eq("type_uid", 100701), _eq("x", "y")])]) is None
    assert impact.required_type_uids([C.ConditionAND([_eq("type_uid", 1), _eq("type_uid", 2)])]) == set()
    nested = C.ConditionAND([C.ConditionAND([_eq("type_uid", 400101)]), C.ConditionNOT([_eq("type_uid", 5)])])
    assert impact.required_type_uids([nested]) == {"400101"}


def test_required_field_values_ignores_wildcards():
    from sigma.types import SigmaString

    wild = C.ConditionFieldEqualsValueExpression("class_name", SigmaString("Process*"))
    assert impact.required_field_values([C.ConditionAND([wild])], "class_name") is None
    plain = C.ConditionFieldEqualsValueExpression("class_name", SigmaString("DNS Activity"))
    assert impact.required_field_values([C.ConditionAND([plain])], "class_name") == {"dns activity"}
