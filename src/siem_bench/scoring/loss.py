"""Per-record information-loss counters (DESIGN.md §6.3).

For every source field f in F(s) (G0 ``System.*`` and ``EventData.*`` with a
non-empty value, minus fields judged ``drop``) the mapper output is checked
in this order:

* ``queryable``: a value the gold spec derives from f is at the gold path
  (or an accepted alternative path) of f.
* ``unmapped``: ``unmapped`` holds f's field name (exact case) with f's value.
* ``raw_only``: f's value (>= 4 characters) only appears inside ``raw_data``
  or ``message``.
* ``misplaced``: f's value or a value derived from it is at another OCSF
  path. To avoid chance matches (review M1) the comparison ignores
  classification and metadata paths, the spec's constant paths, and output
  pairs that equal a gold pair (a correct placement of some other field); it
  compares typed values (``True`` is not ``1``) and ignores short candidates
  (booleans, the integers 0 and 1, strings shorter than 4 characters).
* ``lost``: none of the above.

Fields judged ``unmapped`` in the spec can reach at most ``unmapped``; for
tier-1 fields they are counted as *unrepresentable* in the configuration
and kept out of Critical Field Loss (review m8). Fields without any
judgment are counted as ``unspecified`` and treated like ``unmapped``
fields (tier 3). v0.1 does not detect ``truncated``/``coerced`` losses.
"""

from __future__ import annotations

from collections import Counter
from typing import TYPE_CHECKING, Any

from siem_bench.adapters.otrf import g0_leaves
from siem_bench.gold.spec import GoldSpec
from siem_bench.mapping import engine, transforms
from siem_bench.scoring.pairs import Normalizer, base_path, flatten

if TYPE_CHECKING:
    from siem_bench.ocsf.schema import OcsfSchema

TIER_WEIGHTS = {1: 3, 2: 2, 3: 1}
UNMAPPED_CREDIT = 0.5
STATUSES = ("queryable", "unmapped", "raw_only", "misplaced", "lost")
MISPLACED_IGNORED_ROOTS = ("class_uid", "category_uid", "activity_id", "type_uid", "severity_id", "status_id", "metadata")
MIN_CANDIDATE_LEN = 4


class _PredView:
    def __init__(self, pred: dict[str, Any], spec: GoldSpec, schema: OcsfSchema | None, explained: set | None = None) -> None:
        norm = Normalizer(schema, pred.get("class_uid"))
        self.pairs: set[tuple[str, Any]] = set()
        self.unmapped: dict[str, set[str]] = {}
        self.strings: list[str] = []
        self.misplace_values: set = set()
        constant_paths = set(spec.doc.const) | set(spec.doc.const_if_parent) | set(spec.unscored)
        for p, v in flatten(pred):
            root = base_path(p.split(".", 1)[0])
            if root == "unmapped":
                self.unmapped.setdefault(p.rsplit(".", 1)[-1].replace("[]", ""), set()).add(str(v).strip())
            elif root in ("raw_data", "message"):
                self.strings.append(str(v).lower())
            else:
                typed = norm.norm(p, v)
                self.pairs.add((base_path(p), typed))
                # A pair that equals a gold pair is a correct placement of *some*
                # field, so it is no evidence that another field was misplaced.
                if root not in MISPLACED_IGNORED_ROOTS and base_path(p) not in constant_paths and (base_path(p), typed) not in (explained or set()):
                    self.misplace_values.add(typed)


def _meaningful(typed: tuple[str, Any]) -> bool:
    tag, v = typed
    if tag == "b":
        return False
    if tag == "i":
        return v not in (0, 1)
    if tag == "s":
        return len(v) >= MIN_CANDIDATE_LEN
    return False


def field_status(src: str, raw: Any, kind: str, assignments: list[engine.Assignment], alternatives: dict[str, tuple[str, ...]], view: _PredView, gold_norm: Normalizer) -> str:
    raw_s = str(raw).strip()
    if kind == "map":
        for a in assignments:
            if a.src != src or a.to.startswith("unmapped."):
                continue
            for t in (a.to, *alternatives.get(a.to, ())):
                expected = {(base_path(p), gold_norm.norm(p.replace(t, a.to, 1), v)) for p, v in flatten(a.value, t)}
                if expected and expected <= view.pairs:
                    return "queryable"
    key = src.split(".", 1)[1]
    if raw_s in view.unmapped.get(key, set()):
        return "unmapped"
    low = raw_s.lower()
    if len(low) >= MIN_CANDIDATE_LEN and any(low in s for s in view.strings):
        return "raw_only"
    candidates = {("s", raw_s), ("s", low)}
    iv = transforms.t_int(raw)
    if iv is not None:
        candidates.add(("i", iv))
    for a in assignments:
        if a.src == src and not isinstance(a.value, (list, dict)):
            candidates.add(gold_norm.norm(a.to, a.value))
    if any(c in view.misplace_values for c in candidates if _meaningful(c)):
        return "misplaced"
    return "lost"


def field_statuses(
    event: dict[str, Any], spec: GoldSpec, assignments: list[engine.Assignment], pred: dict[str, Any] | None, schema: OcsfSchema | None = None
) -> dict[str, str]:
    """Status of every source field subject to loss accounting."""
    gold_norm = Normalizer(schema, spec.doc.class_uid)
    alternatives = spec.alternatives()
    explained = set()
    for a in assignments:
        if a.to.startswith("unmapped."):
            continue
        for t in (a.to, *alternatives.get(a.to, ())):
            explained |= {(base_path(p), gold_norm.norm(p.replace(t, a.to, 1), v)) for p, v in flatten(a.value, t)}
    view = _PredView(pred or {}, spec, schema, explained)
    out: dict[str, str] = {}
    for src, raw in sorted(g0_leaves(event).items()):
        if transforms.is_empty(raw):
            continue
        j = spec.judgment_for(src)
        if j is not None and j.kind == "drop":
            continue
        kind = "unmapped" if j is None else j.kind
        out[src] = field_status(src, raw, kind, assignments, alternatives, view, gold_norm)
    return out


def score_record(
    event: dict[str, Any], spec: GoldSpec, assignments: list[engine.Assignment], pred: dict[str, Any] | None, schema: OcsfSchema | None = None
) -> Counter:
    c: Counter = Counter()
    for src, status in field_statuses(event, spec, assignments, pred, schema).items():
        j = spec.judgment_for(src)
        tier = 3 if j is None else j.tier
        representable = j is not None and j.kind == "map"
        if j is None:
            c["fields_unspecified"] += 1
        w = TIER_WEIGHTS[tier]
        c["fields"] += 1
        c[f"fields_{status}"] += 1
        c["weight_total"] += w
        c["weight_queryable"] += w * (status == "queryable")
        c["weight_unmapped"] += w * (status == "unmapped")
        c["weight_retained"] += w * (1.0 if status == "queryable" else UNMAPPED_CREDIT if status == "unmapped" else 0.0)
        if tier == 1:
            c["tier1_fields"] += 1
            if representable:
                c["tier1_representable"] += 1
                c["tier1_not_queryable"] += int(status != "queryable")
            else:
                c["tier1_unrepresentable"] += 1
    return c
