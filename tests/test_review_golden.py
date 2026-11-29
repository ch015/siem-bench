"""IMPL-REVIEW M6: hand-written golden records per event type.

Each tests/golden/*.json holds a synthetic OTRF-style input and the OCSF
records expected from the gold generator and from rule-ref, written by hand
(not produced by running the code). A spec or mapper change that alters any
value fails here.
"""

import json
from pathlib import Path

import pytest

from siem_bench.adapters import otrf
from siem_bench.gold.spec import generate
from siem_bench.mappers import get_mapper
from siem_bench.ocsf import validate_event

GOLDEN = sorted((Path(__file__).parent / "golden").glob("*.json"))


@pytest.mark.parametrize("path", GOLDEN, ids=[p.stem for p in GOLDEN])
def test_golden(path, specs, schema):
    case = json.loads(path.read_text())
    ev = otrf.to_g0(case["input"], dataset="golden", uid=path.stem)
    spec = specs[ev["type_key"]]
    gold, _ = generate(spec, ev)
    assert gold == case["gold"]
    assert validate_event(case["gold"], schema) == []
    assert get_mapper("rule-ref").map(ev) == case["rule_ref"]


def test_every_spec_has_a_golden(specs):
    keys = {otrf.to_g0(json.loads(p.read_text())["input"], dataset="g", uid="u")["type_key"] for p in GOLDEN}
    assert keys == set(specs)
