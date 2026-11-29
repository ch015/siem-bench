"""Regression tests for IMPL-REVIEW m1, m2, m3 (pair comparison)."""

import copy
from collections import Counter

from siem_bench.gold.spec import generate
from siem_bench.scoring import mapping


def _score(specs, schema, ev, pred):
    spec = specs[ev["type_key"]]
    gold, _ = generate(spec, ev)
    return mapping.score_record(ev, gold, pred, schema=schema, unscored=spec.unscored, alternatives=spec.alternatives())


def test_m1_values_are_compared_after_schema_type_conversion(specs, schema, layout_events):
    ev = layout_events[2]  # sysmon:3
    gold, _ = generate(specs["sysmon:3"], ev)
    base = _score(specs, schema, ev, copy.deepcopy(gold))
    as_text = copy.deepcopy(gold)
    as_text["src_endpoint"]["port"] = str(gold["src_endpoint"]["port"])  # convertible to port_t
    assert _score(specs, schema, ev, as_text)["tp"] == base["tp"]
    as_bool = copy.deepcopy(gold)
    as_bool["severity_id"] = True  # bool is not an integer
    assert _score(specs, schema, ev, as_bool)["tp"] == base["tp"] - 1


def test_m2_alternatives_work_for_array_paths():
    gold = Counter({("a[].b", "v"): 1})
    pred = Counter({("c[].b", "v"): 1})
    assert mapping._match_pairs(pred, gold, {"a.b": ("c.b",)}) == (1, 0)


def test_m3_hallucination_denominator_excludes_unmapped(specs, schema, layout_events):
    ev = layout_events[0]
    gold, _ = generate(specs["sysmon:1"], ev)
    pred = copy.deepcopy(gold)
    pred["unmapped"] = {f"k{i}": "v" for i in range(50)}
    pred["process"]["bogus"] = "x"
    c = _score(specs, schema, ev, pred)
    assert c["hallucinated_paths"] == 1
    assert c["leaf_paths"] == len([1 for k in mapping.flatten(pred) if not k[0].startswith("unmapped")])
