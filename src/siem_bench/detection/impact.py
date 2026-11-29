"""Detection impact: alert sets, Lost/Gained decomposition and error attribution (DESIGN.md §6.4).

An alert is a (rule id, record uid) pair. Four sets over the same records
(the records of types that have a G1 spec, i.e. P_det):

    A_native  rule + native pipelines on G0
    A_gold*   the same native conversion on the gold OCSF record via G1
    A_gold    rule + pySigma-pipeline-ocsf on the gold OCSF record
    A_mapper  rule + pySigma-pipeline-ocsf on the mapper's OCSF record

    Δ_schema   = native -> gold*     (OCSF configuration cannot hold it)
    Δ_pipeline = gold*  -> gold      (official pipeline differs from G1)
    Δ_mapper   = gold   -> mapper    (mapper errors)

Lost(X->Y) = A_X \\ A_Y and Gained(X->Y) = A_Y \\ A_X are always reported
separately (no net difference).

Attribution:

* Δ_schema Lost: single-field substitution. For each native field the
  rule reads, evaluate the native predicate on the gold* view with that
  one field read from G0 instead; a field that brings the alert back is a
  cause, labelled by its G1 judgment (unmapped, drop, absent, transformed).
* Δ_pipeline Lost: the OCSF conversion failed (reason), or its log source
  condition (e.g. ``type_uid``) is false on the gold record, or a rule
  field is mapped by the pipeline to a path other than G1's.
* Δ_mapper Lost: the §6.4 algorithm. Classification error first; then the
  OCSF paths the rule reads where mapper and gold differ (D) are replaced
  by gold values, singly, then in pairs (|D| <= 10), then by ddmin, with
  at most 200 rule evaluations per alert. The cause paths are traced back
  to G1 source fields.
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
SETS = ("native", "gold_star", "gold")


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
            if oc.conv.ok:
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
                for t in oc.invalid_type_uids:
                    invalid_tuid_rules[str(t)] += 1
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
        "rule_convertibility_definition": "share of evaluated rules the OCSF pipeline converts with every field on an OCSF class path",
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


def _safe(pred: ev.Predicate | None, acc: ev.Accessor) -> bool:
    if pred is None:
        return False
    try:
        return bool(pred(acc))
    except Exception:  # noqa: BLE001 - a crashing predicate is a non-match
        return False


def _fires_native(pr: PreparedRule, acc: ev.Accessor) -> str | None:
    for name, c in pr.native.items():
        if _safe(c.predicate, acc):
            return name
    return None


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


def compute(prep: Prepared, data: DetectionInput) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return (summary for report.json, detail rows for detection.json)."""
    tables = {t: pl.G1Table(s) for t, s in data.specs.items()}
    rules = [p for p in prep.rules if p.included]
    sets: dict[str, set[tuple[str, str]]] = {k: set() for k in SETS}
    mapper_sets: dict[str, set[tuple[str, str]]] = {m: set() for m in data.outputs}
    native_variant: dict[tuple[str, str], str] = {}
    by_uid = {e["uid"]: e for e in data.events}
    for e in data.events:
        uid = e["uid"]
        gold = data.gold[uid]
        nat = ev.NativeAccessor(e)
        gstar = ev.MappedAccessor(gold, tables[e["type_key"]])
        gacc = ev.OcsfAccessor(gold)
        macc = {m: ev.OcsfAccessor(rows.get(uid)) for m, rows in data.outputs.items()}
        for pr in rules:
            rid = pr.rule.rule_id
            v = _fires_native(pr, nat)
            if v:
                sets["native"].add((rid, uid))
                native_variant[(rid, uid)] = v
            if _fires_native(pr, gstar):
                sets["gold_star"].add((rid, uid))
            if pr.ocsf.conv.ok:
                if _safe(pr.ocsf.conv.predicate, gacc):
                    sets["gold"].add((rid, uid))
                for m, acc in macc.items():
                    if data.outputs[m].get(uid) is not None and _safe(pr.ocsf.conv.predicate, acc):
                        mapper_sets[m].add((rid, uid))

    by_id = {p.rule.rule_id: p for p in rules}
    detail: dict[str, Any] = {"alerts": {k: sorted(v) for k, v in sets.items()}, "mapper_alerts": {m: sorted(v) for m, v in mapper_sets.items()}}

    # Δ_schema attribution
    schema_causes: Counter = Counter()
    schema_rows = []
    for rid, uid in sorted(sets["native"] - sets["gold_star"]):
        pr, e = by_id[rid], by_uid[uid]
        table = tables[e["type_key"]]
        conv = pr.native[native_variant[(rid, uid)]]
        base = ev.MappedAccessor(data.gold[uid], table)
        nat = ev.NativeAccessor(e)
        causes = []
        for f in conv.fields:
            if _safe(conv.predicate, HybridAccessor(base, nat, {f})):
                fi = table.info(f)
                causes.append({"field": f, "src": fi.src, "judgment": fi.kind, "path": fi.path, "transform": fi.transform})
        if not causes:
            schema_causes["multiple_or_unknown"] += 1
        for c in causes:
            schema_causes[f"{e['type_key']} {c['src'] or c['field']} ({c['judgment']}{', ' + c['transform'] if c['transform'] else ''})"] += 1
        schema_rows.append({"rule": rid, "uid": uid, "type": e["type_key"], "causes": causes})

    # Δ_pipeline attribution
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
            conv = pr.native[native_variant.get((rid, uid)) or next(iter(pr.native))]
            for f in conv.fields:
                if f in ("EventID", "Channel"):
                    continue
                g1 = table.info(f).path
                mapped = pr.ocsf.field_map.get(f)
                if mapped is None:
                    causes.append(f"field_not_mapped_by_pipeline:{f}")
                elif g1 not in mapped:
                    causes.append(f"path_differs:{f} pipeline={'|'.join(mapped)} g1={g1}")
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
        "delta_schema": _delta(sets["native"], sets["gold_star"]),
        "delta_pipeline": _delta(sets["gold_star"], sets["gold"]),
        "delta_schema_plus_pipeline": _delta(sets["native"], sets["gold"]),
        "rule_preservation": {"gold_star": _rule_preservation(sets["native"], sets["gold_star"]), "gold": _rule_preservation(sets["native"], sets["gold"])},
        "attribution": {
            "delta_schema_lost": dict(schema_causes.most_common(30)),
            "delta_pipeline_lost": dict(pipe_causes.most_common(30)),
        },
        "mappers": {},
    }
    detail["delta_schema_lost"] = schema_rows
    detail["delta_pipeline_lost"] = pipe_rows
    detail["delta_mapper_lost"] = {}
    detail["gained"] = {
        "delta_schema": sorted(sets["gold_star"] - sets["native"]),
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
