"""Per-record mapping accuracy counters (DESIGN.md §6.2).

Counters are summed over records (micro average) and resampled by dataset
for confidence intervals (siem_bench.scoring.stats).
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

from siem_bench.adapters.otrf import g0_leaves
from siem_bench.mapping import transforms
from siem_bench.ocsf.schema import OcsfSchema
from siem_bench.ocsf.validate import validate_event
from siem_bench.scoring.pairs import flatten, norm_value, scored_pairs

MIN_SUBSTRING_LEN = 4
_TOKEN_SPLIT = re.compile(r"[\\/\s,;:=|()\[\]{}\"']+")


def _match_pairs(pred: Counter, gold: Counter, alternatives: dict[str, tuple[str, ...]]) -> tuple[int, int]:
    """Return (true positives, redundant predictions).

    A gold pair (p, v) is matched by a predicted (p, v) or by (a, v) for an
    accepted alternative path a of p. A prediction that only repeats an
    already matched gold pair through an alternative path is "redundant": it
    is neither a true nor a false positive and leaves the precision
    denominator.
    """
    pred = Counter(pred)
    tp = 0
    redundant = 0
    for (path, value), n in sorted(gold.items(), key=lambda kv: str(kv[0])):
        base = path.replace("[]", "")
        alts = [a for a in alternatives.get(base, ()) if a]
        for _ in range(n):
            key = (path, value)
            if pred[key] > 0:
                pred[key] -= 1
                tp += 1
                matched = True
            else:
                matched = False
                for a in alts:
                    akey = (path.replace(base, a, 1), value)
                    if pred[akey] > 0:
                        pred[akey] -= 1
                        tp += 1
                        matched = True
                        break
            if matched:
                for a in alts:
                    akey = (path.replace(base, a, 1), value)
                    if pred[akey] > 0:
                        pred[akey] -= 1
                        redundant += 1
    return tp, redundant


def _source_values(event: dict[str, Any]) -> tuple[set, list[str]]:
    values: set = set()
    strings: list[str] = []
    for v in g0_leaves(event).values():
        if transforms.is_empty(v):
            continue
        s = str(v).strip()
        values.add(s)
        values.add(s.lower())
        strings.append(s.lower())
        iv = transforms.t_int(v)
        if iv is not None:
            values.add(iv)
    return values, strings


def _supported(value: Any, attr: dict[str, Any] | None, src_values: set, src_strings: list[str], gold_values: set) -> bool:
    if isinstance(value, bool):
        return True
    if value in gold_values or value in src_values:
        return True
    if isinstance(value, int):
        enum = (attr or {}).get("enum")
        return bool(enum) and value in enum
    s = str(value).strip().lower()
    if s in src_values:
        return True
    if len(s) >= MIN_SUBSTRING_LEN:
        return any(_bounded_substring(s, src) for src in src_strings)
    return False


def _bounded_substring(needle: str, hay: str) -> bool:
    """True if needle occurs in hay starting and ending at token boundaries."""
    start = hay.find(needle)
    while start != -1:
        end = start + len(needle)
        left_ok = start == 0 or _TOKEN_SPLIT.match(hay[start - 1]) is not None
        right_ok = end == len(hay) or _TOKEN_SPLIT.match(hay[end]) is not None
        if left_ok and right_ok:
            return True
        start = hay.find(needle, start + 1)
    return False


def score_record(
    event: dict[str, Any],
    gold: dict[str, Any],
    pred: dict[str, Any] | None,
    *,
    schema: OcsfSchema,
    unscored: frozenset[str],
    alternatives: dict[str, tuple[str, ...]],
    error: bool = False,
) -> Counter:
    c: Counter = Counter()
    c["records"] = 1
    gold_pairs = scored_pairs(gold, unscored)
    pred_pairs = scored_pairs(pred, unscored) if pred else Counter()
    c["gold_pairs"] = sum(gold_pairs.values())
    gold_paths = Counter(p for p, _ in gold_pairs.elements())
    if pred is None:
        c["no_output"] = 1
        c["parse_failure"] = 1 if error else 0
        return c
    tp, redundant = _match_pairs(pred_pairs, gold_pairs, alternatives)
    c["tp"] = tp
    c["pred_pairs"] = sum(pred_pairs.values()) - redundant
    # path-only (structural) F1
    pred_paths = Counter(p for p, _ in pred_pairs.elements())
    tp_paths, red_paths = _match_paths(pred_paths, gold_paths, alternatives)
    c["tp_paths"] = tp_paths
    c["pred_paths"] = sum(pred_paths.values()) - red_paths
    c["gold_paths"] = sum(gold_paths.values())
    # classification
    c["class_correct"] = int(pred.get("class_uid") == gold.get("class_uid"))
    if c["class_correct"]:
        c["activity_n"] = 1
        c["activity_correct"] = int(pred.get("activity_id") == gold.get("activity_id"))
    tu, cu, au = pred.get("type_uid"), pred.get("class_uid"), pred.get("activity_id")
    c["type_uid_consistent"] = int(isinstance(tu, int) and isinstance(cu, int) and isinstance(au, int) and tu == cu * 100 + au)
    # schema validity
    issues = validate_event(pred, schema)
    c["schema_valid"] = int(not issues)
    for i in issues:
        c[f"issue:{i.code}"] += 1
    # hallucinated attributes (all leaves, free-form containers excluded)
    leaves = [p for p, _ in flatten(pred)]
    cls = pred.get("class_uid") if isinstance(pred.get("class_uid"), int) else -1
    c["leaf_paths"] = len(leaves)
    c["hallucinated_paths"] = sum(1 for p in leaves if schema.resolve(cls, p) is None)
    # unsupported values over scored pairs
    src_values, src_strings = _source_values(event)
    gold_values = {v for _, v in gold_pairs}
    gold_values |= {norm_value(p, v) for p, v in flatten(gold)}
    unsupported = 0
    for (p, v), n in pred_pairs.items():
        attr = schema.resolve(cls, p)
        if not _supported(v, attr, src_values, src_strings, gold_values):
            unsupported += n
    c["scored_values"] = sum(pred_pairs.values())
    c["unsupported_values"] = unsupported
    return c


def _match_paths(pred_paths: Counter, gold_paths: Counter, alternatives: dict[str, tuple[str, ...]]) -> tuple[int, int]:
    pred = Counter(pred_paths)
    tp = red = 0
    for path, n in sorted(gold_paths.items()):
        base = path.replace("[]", "")
        alts = alternatives.get(base, ())
        for _ in range(n):
            hit = False
            if pred[path] > 0:
                pred[path] -= 1
                hit = True
            else:
                for a in alts:
                    ap = path.replace(base, a, 1)
                    if pred[ap] > 0:
                        pred[ap] -= 1
                        hit = True
                        break
            if hit:
                tp += 1
                for a in alts:
                    ap = path.replace(base, a, 1)
                    if pred[ap] > 0:
                        pred[ap] -= 1
                        red += 1
    return tp, red

