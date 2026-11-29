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
from siem_bench.scoring.pairs import Normalizer, base_path, flatten, scored_pairs

MIN_SUBSTRING_LEN = 4
_TOKEN_SPLIT = re.compile(r"[\\/\s,;:=|()\[\]{}\"']+")


def _match_pairs(pred: Counter, gold: Counter, alternatives: dict[str, tuple[str, ...]]) -> tuple[int, int]:
    """Return (true positives, redundant predictions).

    A gold pair (p, v) is matched by a predicted (p, v) or by (a, v) for an
    accepted alternative path a of p. Paths are compared without ``[]`` so
    alternatives also apply below arrays (arrays are multisets). A
    prediction that only repeats an already matched gold pair through an
    alternative path is "redundant": neither a true nor a false positive,
    and it leaves the precision denominator.
    """
    pred_b: Counter = Counter()
    for (p, v), n in pred.items():
        pred_b[(base_path(p), v)] += n
    gold_b: Counter = Counter()
    for (p, v), n in gold.items():
        gold_b[(base_path(p), v)] += n
    tp = 0
    redundant = 0
    for (path, value), n in sorted(gold_b.items(), key=lambda kv: str(kv[0])):
        alts = [a for a in alternatives.get(path, ()) if a]
        for _ in range(n):
            matched = False
            for candidate in (path, *alts):
                key = (candidate, value)
                if pred_b[key] > 0:
                    pred_b[key] -= 1
                    tp += 1
                    matched = True
                    break
            if matched:
                for a in alts:
                    akey = (a, value)
                    if pred_b[akey] > 0:
                        pred_b[akey] -= 1
                        redundant += 1
    return tp, redundant


def _source_values(event: dict[str, Any]) -> tuple[set, list[str]]:
    """Typed values present in the G0 event (strings, lower-cased strings, integers)."""
    values: set = set()
    strings: list[str] = []
    for v in g0_leaves(event).values():
        if transforms.is_empty(v):
            continue
        s = str(v).strip()
        values.add(("s", s))
        values.add(("s", s.lower()))
        strings.append(s.lower())
        iv = transforms.t_int(v)
        if iv is not None:
            values.add(("i", iv))
    return values, strings


def _supported(value: tuple, attr: dict[str, Any] | None, src_values: set, src_strings: list[str], gold_values: set) -> bool:
    tag, v = value
    if tag == "b":
        return True
    if value in gold_values or value in src_values:
        return True
    if tag == "i":
        enum = (attr or {}).get("enum")
        return bool(enum) and v in enum
    if tag != "s":
        return False
    s = str(v).lower()
    if ("s", s) in src_values:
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
    gold_pairs = scored_pairs(gold, unscored, schema)
    pred_pairs = scored_pairs(pred, unscored, schema) if pred else Counter()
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
    # hallucinated attributes: leaves below free-form containers (unmapped,
    # json_t) are neither counted nor allowed to dilute the rate (review m3)
    cls = pred.get("class_uid") if isinstance(pred.get("class_uid"), int) else -1
    leaves = [p for p, _ in flatten(pred) if not schema.under_free_form(cls, p)]
    c["leaf_paths"] = len(leaves)
    c["hallucinated_paths"] = sum(1 for p in leaves if schema.resolve(cls, p) is None)
    # unsupported values over scored pairs
    src_values, src_strings = _source_values(event)
    gold_norm = Normalizer(schema, gold.get("class_uid"))
    gold_values = {v for _, v in gold_pairs}
    gold_values |= {gold_norm.norm(p, v) for p, v in flatten(gold)}
    unsupported = 0
    for (p, v), n in pred_pairs.items():
        attr = schema.resolve(cls, p)
        if not _supported(v, attr, src_values, src_strings, gold_values):
            unsupported += n
    c["scored_values"] = sum(pred_pairs.values())
    c["unsupported_values"] = unsupported
    return c


def _match_paths(pred_paths: Counter, gold_paths: Counter, alternatives: dict[str, tuple[str, ...]]) -> tuple[int, int]:
    return _match_pairs(Counter({(p, None): n for p, n in pred_paths.items()}), Counter({(p, None): n for p, n in gold_paths.items()}), alternatives)
