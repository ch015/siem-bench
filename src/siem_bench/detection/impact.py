"""Detection impact: alert sets, Lost/Gained decomposition and error attribution (DESIGN.md §6.4).

An alert is a (rule id, record uid) pair. Five sets over the same records
(the records of types that have a G1 spec, i.e. P_det):

    A_native     rule + native pipelines on G0
    A_gold*repr  the same native conversion on G0 values, restricted to the
                 fields G1 gives an OCSF path (representability bound)
    A_gold*      the same native conversion on the gold OCSF record via G1
                 (values as G1 wrote them: transforms, normalization)
    A_gold       rule + pySigma-pipeline-ocsf on the gold OCSF record
    A_mapper     rule + pySigma-pipeline-ocsf on the mapper's OCSF record

    Δ_schema   = native     -> gold*repr  (the configuration cannot hold the field)
    Δ_g1_value = gold*repr  -> gold*      (G1 changed the value: transform, '-' -> empty)
    Δ_pipeline = gold*      -> gold       (official pipeline differs from G1)
    Δ_mapper   = gold       -> mapper     (mapper errors)

Review J2 split the old Δ_schema (native -> gold*) into Δ_schema and
Δ_g1_value: most of the old number was G1 value changes, not schema limits.

Lost(X->Y) = A_X \\ A_Y and Gained(X->Y) = A_Y \\ A_X are always reported
separately (no net difference).

Attribution:

* Δ_schema Lost: single-field substitution: read one field from G0 in the
  representable view; a field that brings the alert back is a cause,
  labelled by its G1 judgment (unmapped, drop, absent).
* Δ_g1_value Lost and Gained: single-field substitution between the gold*
  value and the G0 value; labelled by transform name or
  ``normalized_empty`` (G0 had a value, G1 wrote none).
* Δ_pipeline Lost: candidate causes, not a substitution test: the OCSF
  conversion failed, its log source condition (e.g. ``type_uid``) is false
  on gold, or a field is read from another path than G1's
  (``g1_alt_not_populated``, ``g1_has_no_path``, ``path_differs``).
* Δ_mapper Lost: the §6.4 algorithm. Classification error first; then the
  OCSF paths the rule reads where mapper and gold differ (D) are replaced
  by gold values, singly, then in pairs (|D| <= 10), then by ddmin, with
  at most 200 rule evaluations per alert. The cause paths are traced back
  to G1 source fields.

Predicate exceptions count as non-matches and are counted by type
(``predicate_errors``).
"""

from __future__ import annotations

import copy
import itertools
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from siem_bench.detection import evaluator as ev
from siem_bench.detection import pipelines as pl
from siem_bench.detection.rules import Selection, SelectedRule
from siem_bench.gold.spec import GoldSpec
from siem_bench.ocsf.schema import OcsfSchema

EVAL_BUDGET = 200
SETS = ("native", "gold_star_repr", "gold_star", "gold")


@dataclass
class PreparedRule:
    rule: SelectedRule
    native: dict[str, pl.Converted]
    ocsf: pl.OcsfConversion
    included: bool
    reason: str | None = None


@dataclass
class Prepared:
    rules: list[PreparedRule]
    convertibility: dict[str, Any]


def prepare(selection: Selection, schema: OcsfSchema, fallback_classes: list[int]) -> Prepared:
    out = []
    ocsf_reasons: Counter = Counter()
    excluded: Counter = Counter()
    field_kind_rules: Counter = Counter()
    invalid_tuid_rules: Counter = Counter()
    for r in selection.rules:
        native = pl.convert_native(r.text, r.category, r.service)
        ok_native = {k: c for k, c in native.items() if c.ok}
        oc = pl.convert_ocsf(r.text, schema, fallback_classes)
        included, reason = True, None
        if not ok_native:
            unsupported = any(c.reason == "unsupported" for c in native.values())
            included, reason = False, ("unsupported" if unsupported else "native_not_convertible")
        elif oc.conv.reason == "unsupported":
            included, reason = False, "unsupported"
        if not included:
            excluded[reason] += 1
        else:
            if oc.conv.ok and oc.invalid_type_uids:
                # The pipeline's class condition names a class that does not exist: the rule can
                # never fire on OCSF, so it is not "converted" (review m1). It is still evaluated.
                ocsf_reasons["invalid_logsource_condition"] += 1
                for t in sorted(set(oc.invalid_type_uids)):
                    invalid_tuid_rules[str(t)] += 1  # rules, not conditions
            elif oc.conv.ok:
                kinds = set(oc.field_kinds.values())
                if "not_ocsf" in kinds:
                    ocsf_reasons["converted_with_non_ocsf_field"] += 1
                elif "unmapped" in kinds:
                    ocsf_reasons["converted_with_unmapped_field"] += 1
                else:
                    ocsf_reasons["converted"] += 1
                for f, k in oc.field_kinds.items():
                    if k != "ocsf":
                        field_kind_rules[f"{k}:{f}"] += 1
            else:
                ocsf_reasons[oc.conv.reason or "error"] += 1
        out.append(PreparedRule(rule=r, native=ok_native, ocsf=oc, included=included, reason=reason))
    n = sum(1 for p in out if p.included)
    fully = ocsf_reasons.get("converted", 0)
    conv = {
        "evaluated_rules": n,
        "excluded_at_conversion": dict(sorted(excluded.items())),
        "ocsf_pipeline": dict(sorted(ocsf_reasons.items())),
        "rule_convertibility": round(fully / n, 6) if n else None,
        "rule_convertibility_definition": "share of evaluated rules the OCSF pipeline converts with a valid class condition and every field on an OCSF class path",
        "invalid_type_uid_conditions_unit": "rules",
        "non_ocsf_fields_by_rule_count": dict(sorted(field_kind_rules.items(), key=lambda kv: (-kv[1], kv[0]))[:40]),
        "invalid_type_uid_conditions": dict(sorted(invalid_tuid_rules.items())),
    }
    return Prepared(rules=out, convertibility=conv)


# --- record views ----------------------------------------------------------------


class HybridAccessor:
    """gold* view where some native fields are read from G0 instead (Δ_schema substitution)."""

    def __init__(self, base: ev.Accessor, native: ev.Accessor, from_native: set[str]) -> None:
        self.base, self.native, self.from_native = base, native, from_native

    def get(self, f: str) -> list[Any]:
        return self.native.get(f) if f in self.from_native else self.base.get(f)

    def all_values(self):  # type: ignore[no-untyped-def]
        return self.base.all_values()


def _safe(pred: ev.Predicate | None, acc: ev.Accessor, errors: dict[str, int] | None = None) -> bool:
    """A crashing predicate counts as a non-match; the exception type is counted (review m6)."""
    if pred is None:
        return False
    try:
        return bool(pred(acc))
    except Exception as exc:  # noqa: BLE001
        if errors is not None:
            errors[type(exc).__name__] = errors.get(type(exc).__name__, 0) + 1
        return False


def _fires_native(pr: PreparedRule, acc: ev.Accessor, errors: dict[str, int] | None = None) -> str | None:
    for name, c in pr.native.items():
        if _safe(c.predicate, acc, errors):
            return name
    return None


class ReprAccessor:
    """Native values, but only for fields that G1 gives an OCSF path (map or map_transformed).

    This is the representability bound of DESIGN.md §6.4: what survives if the OCSF
    configuration (as G1 uses it) keeps every representable field with its original value.
    """

    def __init__(self, native: ev.Accessor, table: pl.G1Table) -> None:
        self.native, self.table = native, table

    def get(self, f: str) -> list[Any]:
        return self.native.get(f) if self.table.info(f).kind in ("map", "map_transformed") else []

    def all_values(self):  # type: ignore[no-untyped-def]
        return self.native.all_values()


def path_cause(f: str, field_map: dict[str, list[str]], table: pl.G1Table) -> str | None:
    """Why the OCSF pipeline reads field ``f`` somewhere else than G1 put it (review m5); None if the same."""
    mapped = field_map.get(f)
    if mapped is None:
        return f"field_not_mapped_by_pipeline:{f}"
    fi = table.info(f)
    if fi.path is None:
        return f"g1_has_no_path:{f} ({fi.kind}) pipeline={'|'.join(mapped)}"
    if fi.path in mapped:
        return None
    if any(m in table.accepted_paths(fi.src) for m in mapped):
        return f"g1_alt_not_populated:{f} pipeline={'|'.join(mapped)}"
    return f"path_differs:{f} pipeline={'|'.join(mapped)} g1={fi.path}"


# --- Δ_mapper substitution ---------------------------------------------------------


def _norm(vals: list[Any]) -> list[str]:
    return sorted(ev.as_text(v).lower() for v in vals)


def _set_from_gold(pred: dict[str, Any], gold: dict[str, Any], path: str) -> None:
    """Copy gold's value for ``path`` into pred, at the shallowest list or leaf on the path."""
    parts = path.split(".")
    g: Any = gold
    for i, part in enumerate(parts):
        if not isinstance(g, dict) or part not in g:
            # gold has nothing there: remove it from pred
            node: Any = pred
            for p in parts[:i]:
                if not isinstance(node, dict) or p not in node:
                    return
                node = node[p]
            if isinstance(node, dict):
                node.pop(part, None)
            return
        g = g[part]
        if isinstance(g, list) or i == len(parts) - 1:
            node = pred
            for p in parts[:i]:
                if not isinstance(node.get(p), dict):
                    node[p] = {}
                node = node[p]
            node[part] = copy.deepcopy(g)
            return


def _ddmin(items: list[str], test: Callable[[list[str]], bool], budget: list[int]) -> list[str] | None:
    """Minimal subset (1-minimal) for which test() is True; None if budget runs out."""
    n = 2
    cur = list(items)
    while len(cur) >= 2:
        chunk = max(1, len(cur) // n)
        subsets = [cur[i : i + chunk] for i in range(0, len(cur), chunk)]
        reduced = False
        for s in subsets:
            if budget[0] <= 0:
                return None
            budget[0] -= 1
            if test(s):
                cur, n, reduced = s, 2, True
                break
        if not reduced:
            for s in subsets:
                comp = [x for x in cur if x not in s]
                if budget[0] <= 0:
                    return None
                budget[0] -= 1
                if comp and test(comp):
                    cur, n, reduced = comp, max(n - 1, 2), True
                    break
        if not reduced:
            if n >= len(cur):
                break
            n = min(len(cur), n * 2)
    return cur


def attribute_mapper(pr: PreparedRule, gold: dict[str, Any], pred: dict[str, Any] | None) -> dict[str, Any]:
    if pred is None:
        return {"cause": "no_output"}
    if (pred.get("class_uid"), pred.get("activity_id")) != (gold.get("class_uid"), gold.get("activity_id")):
        return {"cause": "classification", "pred": [pred.get("class_uid"), pred.get("activity_id")], "gold": [gold.get("class_uid"), gold.get("activity_id")]}
    p_acc, g_acc = ev.OcsfAccessor(pred), ev.OcsfAccessor(gold)
    paths = [f for f in pr.ocsf.conv.fields]
    diff = [p for p in paths if _norm(p_acc.get(p)) != _norm(g_acc.get(p))]
    if not diff:
        return {"cause": "unknown", "detail": "no differing path among rule fields"}
    budget = [EVAL_BUDGET]

    def test(subset: list[str]) -> bool:
        patched = copy.deepcopy(pred)
        for p in subset:
            _set_from_gold(patched, gold, p)
        return _safe(pr.ocsf.conv.predicate, ev.OcsfAccessor(patched))

    for p in diff:
        budget[0] -= 1
        if test([p]):
            return {"cause": "paths", "paths": [p], "method": "single"}
        if budget[0] <= 0:
            return {"cause": "unknown", "detail": "evaluation budget"}
    if len(diff) <= 10:
        for a, b in itertools.combinations(diff, 2):
            budget[0] -= 1
            if test([a, b]):
                return {"cause": "paths", "paths": [a, b], "method": "pair"}
            if budget[0] <= 0:
                return {"cause": "unknown", "detail": "evaluation budget"}
    budget[0] -= 1
    if not test(diff):
        return {"cause": "unknown", "detail": "replacing all differing paths does not restore the alert"}
    found = _ddmin(diff, test, budget)
    if found is None:
        return {"cause": "unknown", "detail": "evaluation budget"}
    return {"cause": "paths", "paths": found, "method": "ddmin"}


# --- main computation ----------------------------------------------------------------


@dataclass
class DetectionInput:
    events: list[dict[str, Any]]  # G0, all with a spec
    gold: dict[str, dict[str, Any]]  # uid -> gold OCSF
    outputs: dict[str, dict[str, dict[str, Any] | None]]  # mapper -> uid -> OCSF
    specs: dict[str, GoldSpec]
    # rule id -> event types its log source can match (scope). When given, the native-field
    # sets are evaluated only on records of those types, and an OCSF predicate whose
    # conversion added type_uid conditions only on records with one of those type_uids.
    # Both restrictions skip evaluations that cannot fire (DESIGN.md §6.4, v0.3).
    rule_types: dict[str, frozenset[str]] | None = None


def _delta(a: set, b: set) -> dict[str, Any]:
    lost, gained = a - b, b - a
    return {
        "lost": len(lost),
        "gained": len(gained),
        "lost_rate": round(len(lost) / len(a), 6) if a else None,
        "gained_rate": round(len(gained) / len(b), 6) if b else None,
    }


def _rule_preservation(native: set, other: set) -> float | None:
    fired = {r for r, _ in native}
    if not fired:
        return None
    kept = {r for r, u in native if (r, u) in other}
    return round(len(kept) / len(fired), 6)


def pr_native(pr: PreparedRule, variant: str | None) -> pl.Converted:
    return pr.native[variant] if variant in pr.native else next(iter(pr.native.values()))


def required_field_values(trees: list[Any], field: str) -> set[str] | None:
    """Lower-cased values a record's ``field`` must have for any condition tree to be true.

    Only ``field == value`` leaves reached from the root through AND nodes count
    (pySigma's AddConditionTransformation ANDs the log source condition with the
    whole rule). Returns None when some tree has no such leaf: no filtering then.
    """
    from sigma import conditions as C

    out: set[str] = set()
    for tree in trees:
        found: set[str] = set()
        stack = [tree]
        while stack:
            n = stack.pop()
            if isinstance(n, C.ConditionAND):
                stack.extend(n.args)
            elif isinstance(n, C.ConditionFieldEqualsValueExpression) and n.field == field:
                num = getattr(n.value, "number", None)
                if num is None and getattr(n.value, "contains_special", lambda: True)():
                    return None  # a wildcard value: not a plain equality, no filtering
                found.add(str(int(num)) if num is not None else str(n.value).lower())
        if not found:
            return None
        if len(found) == 1:
            out |= found  # two different required values in one tree: it can never be true
    return out


def required_type_uids(trees: list[Any]) -> set[str] | None:
    return required_field_values(trees, "type_uid")


def required_values(trees: list[Any], field: str) -> set[str] | None:
    """String values of ``field == value`` leaves reached through AND nodes (log source conditions), or None."""
    from sigma import conditions as C

    out: set[str] = set()
    for tree in trees:
        stack = [tree]
        while stack:
            n = stack.pop()
            if isinstance(n, C.ConditionAND):
                stack.extend(n.args)
            elif isinstance(n, C.ConditionFieldEqualsValueExpression) and n.field == field:
                out.add(str(n.value))
    return out or None


def _may_match(required: set[str] | None, value: str | None) -> bool:
    """False only when the record certainly fails a required log source value ("" = attribute absent)."""
    return required is None or value is None or value in required


def _cname(record: dict[str, Any] | None) -> str | None:
    """class_name lower-cased; "" when absent (a class_name condition cannot hold); None when not a string."""
    v = (record or {}).get("class_name", "")
    return v.lower() if isinstance(v, str) else None


def _tuid(record: dict[str, Any] | None) -> str | None:
    """type_uid of a record as text, or None when it is absent or not a plain value (no filtering then)."""
    v = (record or {}).get("type_uid")
    if isinstance(v, bool) or not isinstance(v, (int, str)):
        return None
    return str(v)


def compute(prep: Prepared, data: DetectionInput) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return (summary for report.json, detail rows for detection.json)."""
    tables = {t: pl.G1Table(s) for t, s in data.specs.items()}
    rules = [p for p in prep.rules if p.included]
    sets: dict[str, set[tuple[str, str]]] = {k: set() for k in SETS}
    mapper_sets: dict[str, set[tuple[str, str]]] = {m: set() for m in data.outputs}
    native_variant: dict[tuple[str, str], str] = {}
    by_uid = {e["uid"]: e for e in data.events}
    errors: dict[str, int] = {}
    tuid_filter: dict[str, set[str]] = {}
    cname_filter: dict[str, set[str]] = {}
    if data.rule_types is not None:
        for p in rules:
            if p.ocsf.conv.ok:
                req = required_type_uids(p.ocsf.conv.trees)
                if req is not None:
                    tuid_filter[p.rule.rule_id] = req
                req = required_field_values(p.ocsf.conv.trees, "class_name")
                if req is not None:
                    cname_filter[p.rule.rule_id] = req
    for e in data.events:
        uid = e["uid"]
        gold = data.gold[uid]
        nat = ev.NativeAccessor(e)
        table = tables[e["type_key"]]
        repr_acc = ReprAccessor(nat, table)
        gstar = ev.MappedAccessor(gold, table)
        gacc = ev.OcsfAccessor(gold)
        macc = {m: ev.OcsfAccessor(rows.get(uid)) for m, rows in data.outputs.items()}
        gold_tuid = _tuid(gold)
        mapper_tuid = {m: _tuid(rows.get(uid)) for m, rows in data.outputs.items()}
        gold_cname = _cname(gold)
        mapper_cname = {m: _cname(rows.get(uid)) for m, rows in data.outputs.items()}
        for pr in rules:
            rid = pr.rule.rule_id
            if data.rule_types is None or e["type_key"] in data.rule_types.get(rid, ()):
                v = _fires_native(pr, nat, errors)
                if v:
                    sets["native"].add((rid, uid))
                    native_variant[(rid, uid)] = v
                if _fires_native(pr, repr_acc, errors):
                    sets["gold_star_repr"].add((rid, uid))
                if _fires_native(pr, gstar, errors):
                    sets["gold_star"].add((rid, uid))
            if pr.ocsf.conv.ok:
                tuids = tuid_filter.get(rid)
                cnames = cname_filter.get(rid)
                if _may_match(tuids, gold_tuid) and _may_match(cnames, gold_cname):
                    if _safe(pr.ocsf.conv.predicate, gacc, errors):
                        sets["gold"].add((rid, uid))
                for m, acc in macc.items():
                    if data.outputs[m].get(uid) is None:
                        continue
                    if not (_may_match(tuids, mapper_tuid[m]) and _may_match(cnames, mapper_cname[m])):
                        continue
                    if _safe(pr.ocsf.conv.predicate, acc, errors):
                        mapper_sets[m].add((rid, uid))

    by_id = {p.rule.rule_id: p for p in rules}
    detail: dict[str, Any] = {"alerts": {k: sorted(v) for k, v in sets.items()}, "mapper_alerts": {m: sorted(v) for m, v in mapper_sets.items()}}

    def variant_of(rid: str, uid: str) -> pl.Converted:
        return pr_native(by_id[rid], native_variant.get((rid, uid)))

    # Δ_schema: native -> gold*_repr. Only fields G1 cannot place in OCSF (unmapped, drop, absent).
    schema_causes: Counter = Counter()
    schema_rows = []
    for rid, uid in sorted(sets["native"] - sets["gold_star_repr"]):
        e = by_uid[uid]
        table = tables[e["type_key"]]
        conv = variant_of(rid, uid)
        nat = ev.NativeAccessor(e)
        base = ReprAccessor(nat, table)
        causes = []
        for f in conv.fields:
            if _safe(conv.predicate, HybridAccessor(base, nat, {f})):
                fi = table.info(f)
                causes.append({"field": f, "src": fi.src, "judgment": fi.kind})
        if not causes:
            schema_causes["multiple_or_unknown"] += 1
        for c in causes:
            schema_causes[f"{e['type_key']} {c['src'] or c['field']} ({c['judgment']})"] += 1
        schema_rows.append({"rule": rid, "uid": uid, "type": e["type_key"], "causes": causes})

    # Δ_g1_value: gold*_repr -> gold*. Same fields, but the value G1 wrote (transform or normalization).
    def value_label(e: dict[str, Any], f: str) -> tuple[str, dict[str, Any]]:
        table = tables[e["type_key"]]
        fi = table.info(f)
        gold_vals = ev.MappedAccessor(data.gold[e["uid"]], table).get(f)
        native_vals = ev.NativeAccessor(e).get(f)
        if fi.transform and fi.transform not in pl.VALUE_PRESERVING:
            label = fi.transform
        elif native_vals and not gold_vals:
            label = "normalized_empty"
        else:
            label = "value_changed"
        return label, {"field": f, "src": fi.src, "label": label, "path": fi.path}

    g1v_lost: Counter = Counter()
    g1v_gained: Counter = Counter()
    g1v_rows: dict[str, list[dict[str, Any]]] = {"lost": [], "gained": []}
    for kind, pairs, counter in (("lost", sets["gold_star_repr"] - sets["gold_star"], g1v_lost),
                                 ("gained", sets["gold_star"] - sets["gold_star_repr"], g1v_gained)):
        for rid, uid in sorted(pairs):
            e = by_uid[uid]
            table = tables[e["type_key"]]
            conv = variant_of(rid, uid)
            gstar = ev.MappedAccessor(data.gold[uid], table)
            repr_acc = ReprAccessor(ev.NativeAccessor(e), table)
            causes = []
            for f in conv.fields:
                fires = _safe(conv.predicate, HybridAccessor(gstar, repr_acc, {f}))
                if (kind == "lost" and fires) or (kind == "gained" and not fires):
                    causes.append(value_label(e, f)[1])
            if not causes:
                counter["multiple_or_unknown"] += 1
            for c in causes:
                counter[f"{e['type_key']} {c['src'] or c['field']} ({c['label']})"] += 1
            g1v_rows[kind].append({"rule": rid, "uid": uid, "type": e["type_key"], "causes": causes})

    # Δ_pipeline attribution (candidate causes, not a substitution test)
    pipe_causes: Counter = Counter()
    pipe_rows = []
    for rid, uid in sorted(sets["gold_star"] - sets["gold"]):
        pr, e = by_id[rid], by_uid[uid]
        table = tables[e["type_key"]]
        gacc = ev.OcsfAccessor(data.gold[uid])
        causes: list[str] = []
        if not pr.ocsf.conv.ok:
            causes.append(f"not_converted:{pr.ocsf.conv.reason}")
        else:
            for t in pr.ocsf.type_uids:
                if str(t) not in [ev.as_text(x) for x in gacc.get("type_uid")]:
                    causes.append(f"logsource:type_uid={t} (gold {ev.as_text((gacc.get('type_uid') or [None])[0])})")
            # v0.3: records that carry class_name (converter output) can also miss a class_name condition
            # (pySigma-pipeline-ocsf selects image_load, dns_query, registry_event by class_name).
            gold_cn = [ev.as_text(x) for x in gacc.get("class_name")]
            if gold_cn:
                for cn in sorted(required_values(pr.ocsf.conv.trees, "class_name") or ()):
                    if cn.lower() not in [g.lower() for g in gold_cn]:
                        causes.append(f"logsource:class_name={cn} (record {gold_cn[0]})")
            conv = variant_of(rid, uid)
            for f in conv.fields:
                if f in ("EventID", "Channel"):
                    continue
                c = path_cause(f, pr.ocsf.field_map, table)
                if c:
                    causes.append(c)
        if not causes:
            causes.append("other")
        for c in causes:
            pipe_causes[f"{e['type_key']} {c}"] += 1
        pipe_rows.append({"rule": rid, "uid": uid, "type": e["type_key"], "causes": causes})

    summary: dict[str, Any] = {
        "records": len(data.events),
        "records_by_type": dict(sorted(Counter(e["type_key"] for e in data.events).items())),
        "rules_evaluated": len(rules),
        "alerts": {k: len(v) for k, v in sets.items()},
        "rules_fired": {k: len({r for r, _ in v}) for k, v in sets.items()},
        "delta_schema": _delta(sets["native"], sets["gold_star_repr"]),
        "delta_g1_value": _delta(sets["gold_star_repr"], sets["gold_star"]),
        "delta_pipeline": _delta(sets["gold_star"], sets["gold"]),
        "delta_native_to_gold": _delta(sets["native"], sets["gold"]),
        "rule_preservation": {k: _rule_preservation(sets["native"], sets[k]) for k in ("gold_star_repr", "gold_star", "gold")},
        "predicate_errors": dict(sorted(errors.items())),
        "attribution": {
            "delta_schema_lost": dict(schema_causes.most_common(30)),
            "delta_g1_value_lost": dict(g1v_lost.most_common(30)),
            "delta_g1_value_gained": dict(g1v_gained.most_common(30)),
            "delta_pipeline_lost": dict(pipe_causes.most_common(30)),
        },
        "mappers": {},
    }
    detail["delta_schema_lost"] = schema_rows
    detail["delta_g1_value"] = g1v_rows
    detail["delta_pipeline_lost"] = pipe_rows
    detail["delta_mapper_lost"] = {}
    detail["gained"] = {
        "delta_schema": sorted(sets["gold_star_repr"] - sets["native"]),
        "delta_g1_value": sorted(sets["gold_star"] - sets["gold_star_repr"]),
        "delta_pipeline": sorted(sets["gold"] - sets["gold_star"]),
    }
    for m, mset in mapper_sets.items():
        causes_c: Counter = Counter()
        rows = []
        for rid, uid in sorted(sets["gold"] - mset):
            e = by_uid[uid]
            res = attribute_mapper(by_id[rid], data.gold[uid], data.outputs[m].get(uid))
            if res["cause"] == "paths":
                table = tables[e["type_key"]]
                srcs = sorted({s for p in res["paths"] for s in table.sources_of_path(p)} or {f"(no G1 source for {p})" for p in res["paths"]})
                res["sources"] = srcs
                for s in srcs:
                    causes_c[f"{e['type_key']} {s}"] += 1
            else:
                causes_c[f"{e['type_key']} {res['cause']}"] += 1
            rows.append({"rule": rid, "uid": uid, "type": e["type_key"], **res})
        summary["mappers"][m] = {
            "alerts": len(mset),
            "rules_fired": len({r for r, _ in mset}),
            "delta_mapper": _delta(sets["gold"], mset),
            "native_to_mapper": _delta(sets["native"], mset),
            "rule_preservation": _rule_preservation(sets["native"], mset),
            "attribution_lost": dict(causes_c.most_common(30)),
        }
        detail["delta_mapper_lost"][m] = rows
        detail["gained"][f"delta_mapper:{m}"] = sorted(mset - sets["gold"])
    per_rule: dict[str, dict[str, int]] = defaultdict(lambda: Counter())
    for k, v in sets.items():
        for r, _ in v:
            per_rule[r][k] += 1
    for m, v in mapper_sets.items():
        for r, _ in v:
            per_rule[r][f"mapper:{m}"] += 1
    detail["per_rule"] = {
        r: {"title": by_id[r].rule.title, "path": by_id[r].rule.rel_path, **dict(sorted(c.items()))} for r, c in sorted(per_rule.items())
    }
    return summary, detail
