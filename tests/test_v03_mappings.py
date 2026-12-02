"""v0.3 converter mapping set: G1 relation, schema lint, scope, lookup rules, transforms, OCSF constraints."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from siem_bench.gold.spec import generate, lint, load_specs
from siem_bench.inputs import windows as win
from siem_bench.mapping import engine, transforms
from siem_bench.ocsf.schema import load_schema

ROOT = Path(__file__).resolve().parent.parent
XML = ROOT / "examples" / "logs" / "synthetic-windows.xml"
MAPPINGS_DIR = ROOT / "src" / "siem_bench" / "data" / "mappings" / "windows"
SCOPE_FILE = ROOT / "src" / "siem_bench" / "data" / "sigma" / "logsources.yaml"


@pytest.fixture(scope="module")
def schema():
    return load_schema("C1")


def test_g1_types_in_the_mapping_set_follow_the_benchmark_specs():
    """Converter copies of the G1 specs are byte copies, except for declared converter_deviations:
    every G1 rule and judgment is kept unless its source field is listed as a deviation."""
    from siem_bench.gold.spec import load_spec

    gold = ROOT / "specs" / "gold" / "dev"
    deviating = []
    for p in sorted(gold.glob("*.yaml")):
        conv_path = MAPPINGS_DIR / p.name
        raw = yaml.safe_load(conv_path.read_text())
        devs = {d["src"] for d in raw.get("converter_deviations") or []}
        if not devs:
            assert conv_path.read_bytes() == p.read_bytes(), p.name
            continue
        deviating.append(p.name)
        if p.name.startswith("_"):
            continue
        g, c = load_spec(p), load_spec(conv_path)
        g_rules = {(r.src, r.to, r.transform) for r in g.doc.rules if not set(r.src) & devs}
        assert g_rules <= {(r.src, r.to, r.transform) for r in c.doc.rules}, p.name
        for src, js in g.judgments.items():
            if src not in devs:
                assert [j.kind for j in js] == [j.kind for j in c.judgments[src]], (p.name, src)
        assert g.doc.const == c.doc.const and g.doc.class_uid == c.doc.class_uid
    assert deviating == ["security-4624.yaml", "security-4688.yaml", "sysmon-1.yaml"]


def test_mapping_set_lints_clean(schema):
    specs = load_specs(MAPPINGS_DIR)
    assert len(specs) >= 35
    problems = [p for s in specs.values() for p in lint(s, schema)]
    assert problems == []


def test_scope_lists_every_mapped_type_and_services_cover_their_provider():
    """Precondition of the exact rule/type prefilter in impact.compute: a service rule can only fire
    on events of its channel, so the service list must hold every mapped type of that provider."""
    scope = yaml.safe_load(SCOPE_FILE.read_text())
    mapped = set(load_specs(MAPPINGS_DIR))
    listed = {t for v in list(scope["categories"].values()) + list(scope["services"].values()) for t in v}
    assert listed == mapped
    by_provider = {"security": "security:", "sysmon": "sysmon:"}
    for service, prefix in by_provider.items():
        assert set(scope["services"][service]) == {t for t in mapped if t.startswith(prefix)}


def test_values_rule_sets_activity_and_type_uid():
    spec = load_specs(MAPPINGS_DIR)["sysmon:12"]
    ev = next(e for e in win.iter_events([XML]) if e["type_key"] == "sysmon:12")
    rec = generate(spec, ev)[0]
    assert rec["activity_id"] == 1 and rec["type_uid"] == 20100101
    assert rec["unmapped"]["EventType"] == "CreateKey"
    ev["EventData"]["EventType"] = "DeleteValue"
    rec = generate(spec, ev)[0]
    assert rec["activity_id"] == 4 and rec["type_uid"] == 20100104
    ev["EventData"]["EventType"] = "SomethingNew"
    rec = generate(spec, ev)[0]
    assert rec["activity_id"] == 99 and rec["type_uid"] == 20100199  # the document's default activity


def test_lookup_table_wildcard_and_case():
    rule = engine.MapRule(src=("EventData.Status",), to="status_id", values=(("0x0", 1), ("*", 2)))
    assert rule.lookup("0X0 ") == 1 and rule.lookup("0xc000006d") == 2


def test_epoch_ms_accepts_a_utc_suffix():
    assert transforms.t_epoch_ms("2022-12-06 18:44:28.652617 UTC") == transforms.t_epoch_ms("2022-12-06T18:44:28.652617Z") == 1670352268652


def test_new_transforms():
    assert transforms.t_split_ws("SeA\n\t\t\tSeB") == ["SeA", "SeB"]
    assert transforms.t_ip_unmap_v4("::ffff:192.0.2.1") == "192.0.2.1"
    assert transforms.t_ip_unmap_v4("2001:db8::1") == "2001:db8::1"
