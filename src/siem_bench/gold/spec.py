"""G1 mapping spec: judgments for every source field of one event type.

Spec YAML extends the mapping-engine format (siem_bench.mapping.engine)::

    canary: "siem-bench canary GUID ..."
    type_key: sysmon:1
    class_uid: 1007
    activity_id: 1
    const: {...}
    unscored: [device.type_id]          # constant paths excluded from F1
    map:                                 # judgment "map"
      - {src: EventData.Image, to: process.file.path, tier: 1, alt: [...]}
    unmapped:                            # judgment "unmapped" (keep in `unmapped`)
      - {src: EventData.RuleName, tier: 3}
    drop:                                # judgment "drop_ok"
      - {src: System.Keywords, reason: "..."}

Field tiers in v0.1 are assigned by hand and are provisional: DESIGN.md
§5.4 derives tier-1 from Sigma rules, which arrives with v0.2.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from siem_bench.mapping import engine, transforms
from siem_bench.ocsf.schema import OcsfSchema

SPEC_VERSION = 1


@dataclass(frozen=True)
class Judgment:
    src: str
    kind: str  # "map" | "unmapped" | "drop"
    tier: int = 3
    reason: str | None = None


@dataclass
class GoldSpec:
    doc: engine.MappingDoc
    unscored: frozenset[str]
    judgments: dict[str, list[Judgment]] = field(default_factory=dict)
    path: Path | None = None

    @property
    def type_key(self) -> str:
        return self.doc.type_key

    def judgment_for(self, src: str) -> Judgment | None:
        js = self.judgments.get(src)
        if not js:
            return None
        # A field mapped somewhere counts as "map", with its highest tier.
        maps = [j for j in js if j.kind == "map"]
        if maps:
            return min(maps, key=lambda j: j.tier)
        return js[0]

    def alternatives(self) -> dict[str, tuple[str, ...]]:
        return {r.to: r.alt for r in self.doc.rules if r.alt}


def _entries(doc: dict[str, Any], key: str) -> list[dict[str, Any]]:
    out = []
    for e in doc.get(key) or []:
        out.append({"src": e} if isinstance(e, str) else e)
    return out


def load_spec(path: Path) -> GoldSpec:
    raw = engine.load_yaml(path)
    doc = engine.parse_doc(raw)
    judgments: dict[str, list[Judgment]] = {}
    for rule in doc.rules:
        for src in rule.src:
            if src.startswith("collector."):
                continue  # fallback to collector values is allowed but not a judgment
            judgments.setdefault(src, []).append(Judgment(src, "map", rule.tier))
    for e in _entries(raw, "unmapped"):
        judgments.setdefault(e["src"], []).append(Judgment(e["src"], "unmapped", int(e.get("tier", 3))))
    for e in _entries(raw, "drop"):
        judgments.setdefault(e["src"], []).append(Judgment(e["src"], "drop", 3, e.get("reason")))
    # ``override``: source fields whose shared (included) judgment does not hold for this
    # type; their unmapped/drop judgments are removed and the type's own map rules count.
    for src in raw.get("override") or []:
        judgments[src] = [j for j in judgments.get(src, []) if j.kind == "map"]
    return GoldSpec(doc=doc, unscored=frozenset(raw.get("unscored") or []), judgments=judgments, path=path)


def load_specs(directory: Path) -> dict[str, GoldSpec]:
    specs = {}
    for p in sorted(directory.glob("*.yaml")):
        if p.name.startswith("_"):
            continue  # include fragments
        spec = load_spec(p)
        if spec.type_key in specs:
            raise ValueError(f"duplicate spec for {spec.type_key}: {p}")
        specs[spec.type_key] = spec
    return specs


def generate(spec: GoldSpec, event: dict[str, Any]) -> tuple[dict[str, Any], list[engine.Assignment]]:
    """Produce the gold OCSF record (silver until a human reviews it)."""
    out, assignments = engine.apply_doc(spec.doc, event)
    for src, js in sorted(spec.judgments.items()):
        if any(j.kind == "unmapped" for j in js):
            raw = engine.get_field(event, src)
            if not transforms.is_empty(raw):
                key = src.split(".", 1)[1]
                engine.set_path(out, f"unmapped.{key}", str(raw))
                assignments.append(engine.Assignment(src=src, to=f"unmapped.{key}", value=str(raw)))
    return out, assignments


def lint(spec: GoldSpec, schema: OcsfSchema) -> list[str]:
    """Static checks: paths exist in the schema, transforms exist, judgments are consistent."""
    problems = []
    name = spec.path.name if spec.path else spec.type_key
    if schema.class_by_uid(spec.doc.class_uid) is None:
        problems.append(f"{name}: class_uid {spec.doc.class_uid} not in {schema.config}")
        return problems
    for rule in spec.doc.rules:
        for path in (rule.to, *rule.alt):
            if schema.resolve(spec.doc.class_uid, path) is None:
                problems.append(f"{name}: path {path!r} not in schema")
        if rule.transform and rule.transform not in transforms.TRANSFORMS:
            problems.append(f"{name}: unknown transform {rule.transform!r}")
        for src in rule.src:
            if src.split(".", 1)[0] not in ("System", "EventData", "collector"):
                problems.append(f"{name}: bad source section in {src!r}")
    for path in (*spec.doc.const, *spec.doc.const_if_parent):
        if schema.resolve(spec.doc.class_uid, path) is None:
            problems.append(f"{name}: const path {path!r} not in schema")
    for src, js in spec.judgments.items():
        kinds = {j.kind for j in js}
        if "drop" in kinds and len(kinds) > 1:
            problems.append(f"{name}: {src} is both dropped and {sorted(kinds - {'drop'})}")
        if "unmapped" in kinds and "map" in kinds:
            problems.append(f"{name}: {src} is both mapped and unmapped")
    canary = spec.doc.raw.get("canary", "")
    if "siem-bench canary GUID" not in str(canary):
        problems.append(f"{name}: canary missing")
    return problems


def uncovered_fields(spec: GoldSpec, events: list[dict[str, Any]]) -> dict[str, int]:
    """Source fields observed in events that the spec does not judge (should be empty)."""
    from siem_bench.adapters.otrf import g0_leaves

    missing: dict[str, int] = {}
    for ev in events:
        for k, v in g0_leaves(ev).items():
            if k not in spec.judgments and not transforms.is_empty(v):
                missing[k] = missing.get(k, 0) + 1
    return dict(sorted(missing.items()))
