"""Per-record information-loss counters (DESIGN.md §6.3).

For every source field f in F(s) (G0 ``System.*`` and ``EventData.*`` with a
non-empty value, minus fields judged ``drop``) the mapper output is checked
in this order:

* ``queryable``: a value the gold spec derives from f is at the gold path
  (or an accepted alternative path) of f.
* ``unmapped``: ``unmapped`` holds f's field name with f's value.
* ``raw_only``: f's value (>= 4 characters) only appears inside ``raw_data``
  or ``message``.
* ``misplaced``: f's value or a value derived from it is at another path.
* ``lost``: none of the above.

Fields judged ``unmapped`` in the spec can reach at most ``unmapped``.
Fields without any judgment are counted as ``unspecified`` and treated
like ``unmapped`` fields (tier 3). v0.1 does not detect ``truncated`` and
``coerced`` losses.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from siem_bench.adapters.otrf import g0_leaves
from siem_bench.gold.spec import GoldSpec
from siem_bench.mapping import engine, transforms
from siem_bench.scoring.pairs import flatten, norm_value

TIER_WEIGHTS = {1: 3, 2: 2, 3: 1}
UNMAPPED_CREDIT = 0.5
STATUSES = ("queryable", "unmapped", "raw_only", "misplaced", "lost")


def field_status(
    src: str,
    raw: Any,
    kind: str,
    assignments: list[engine.Assignment],
    alternatives: dict[str, tuple[str, ...]],
    pred_pairs: set[tuple[str, Any]],
    pred_unmapped: dict[str, set[str]],
    pred_strings: list[str],
) -> str:
    raw_s = str(raw).strip()
    if kind == "map":
        for a in assignments:
            if a.src != src or a.to.startswith("unmapped."):
                continue
            targets = (a.to, *alternatives.get(a.to, ()))
            for t in targets:
                expected = {(p, norm_value(p, v)) for p, v in flatten(a.value, t)}
                if expected and expected <= pred_pairs:
                    return "queryable"
    key = src.split(".", 1)[1]
    if raw_s in pred_unmapped.get(key, set()) or raw_s.lower() in pred_unmapped.get(key.lower(), set()):
        return "unmapped"
    low = raw_s.lower()
    if len(low) >= 4 and any(low in s for s in pred_strings):
        return "raw_only"
    derived = {norm_value(a.to, a.value) for a in assignments if a.src == src and not isinstance(a.value, (list, dict))}
    candidates = {low, raw_s} | derived
    iv = transforms.t_int(raw)
    if iv is not None:
        candidates.add(iv)
    if any(v in candidates for _, v in pred_pairs):
        return "misplaced"
    return "lost"


def score_record(event: dict[str, Any], spec: GoldSpec, assignments: list[engine.Assignment], pred: dict[str, Any] | None) -> Counter:
    c: Counter = Counter()
    alternatives = spec.alternatives()
    pred = pred or {}
    pred_pairs: set[tuple[str, Any]] = set()
    pred_unmapped: dict[str, set[str]] = {}
    pred_strings: list[str] = []
    for p, v in flatten(pred):
        root = p.split(".", 1)[0]
        if root == "unmapped":
            leaf = p.rsplit(".", 1)[-1].replace("[]", "")
            pred_unmapped.setdefault(leaf, set()).add(str(v).strip())
            pred_unmapped.setdefault(leaf.lower(), set()).add(str(v).strip().lower())
        elif root in ("raw_data", "message"):
            pred_strings.append(str(v).lower())
        else:
            pred_pairs.add((p, norm_value(p, v)))
    for src, raw in sorted(g0_leaves(event).items()):
        if transforms.is_empty(raw):
            continue
        j = spec.judgment_for(src)
        if j is not None and j.kind == "drop":
            continue
        kind = "unmapped" if j is None else j.kind
        tier = 3 if j is None else j.tier
        if j is None:
            c["fields_unspecified"] += 1
        status = field_status(src, raw, kind, assignments, alternatives, pred_pairs, pred_unmapped, pred_strings)
        w = TIER_WEIGHTS[tier]
        c["fields"] += 1
        c[f"fields_{status}"] += 1
        c["weight_total"] += w
        c["weight_retained"] += w * (1.0 if status == "queryable" else UNMAPPED_CREDIT if status == "unmapped" else 0.0)
        if tier == 1:
            c["tier1_fields"] += 1
            c["tier1_not_queryable"] += int(status != "queryable")
    return c
