"""Metric definitions and dataset-cluster bootstrap (DESIGN.md §6.6).

v0.1 implements the percentile cluster bootstrap. With fewer than 5
dataset clusters no interval is reported; with 5-9 clusters the interval is
reported with a ``few_clusters`` flag. The wild cluster bootstrap that
DESIGN.md prescribes for 5-9 clusters is not implemented yet.
"""

from __future__ import annotations

import random
from collections import Counter
from collections.abc import Callable

MIN_CLUSTERS_FOR_CI = 5
FEW_CLUSTERS = 10
DEFAULT_RESAMPLES = 2000


def ratio(num: str, den: str) -> Callable[[Counter], float | None]:
    def f(c: Counter) -> float | None:
        d = c.get(den, 0)
        return None if not d else c.get(num, 0) / d

    return f


def f1(tp: str, pred: str, gold: str) -> Callable[[Counter], float | None]:
    def f(c: Counter) -> float | None:
        p_den, r_den = c.get(pred, 0), c.get(gold, 0)
        if not r_den and not p_den:
            return None
        p = c.get(tp, 0) / p_den if p_den else 0.0
        r = c.get(tp, 0) / r_den if r_den else 0.0
        return 0.0 if p + r == 0 else 2 * p * r / (p + r)

    return f


def weighted_retention(c: Counter) -> float | None:
    t = c.get("weight_total", 0)
    return None if not t else c.get("weight_retained", 0) / t


def retention_with_credit(credit: float) -> Callable[[Counter], float | None]:
    def f(c: Counter) -> float | None:
        t = c.get("weight_total", 0)
        return None if not t else (c.get("weight_queryable", 0) + credit * c.get("weight_unmapped", 0)) / t

    return f


def equal_weight_retention(c: Counter) -> float | None:
    t = c.get("fields", 0)
    return None if not t else (c.get("fields_queryable", 0) + 0.5 * c.get("fields_unmapped", 0)) / t


def queryable_or_unmapped(c: Counter) -> float | None:
    t = c.get("fields", 0)
    return None if not t else (c.get("fields_queryable", 0) + c.get("fields_unmapped", 0)) / t


METRICS: dict[str, Callable[[Counter], float | None]] = {
    "field_f1": f1("tp", "pred_pairs", "gold_pairs"),
    "field_precision": ratio("tp", "pred_pairs"),
    "field_recall": ratio("tp", "gold_pairs"),
    "structural_f1": f1("tp_paths", "pred_paths", "gold_paths"),
    "class_accuracy": ratio("class_correct", "records"),
    "activity_accuracy": ratio("activity_correct", "activity_n"),
    "type_uid_consistency": ratio("type_uid_consistent", "records"),
    "schema_validity_rate": ratio("schema_valid", "records"),
    "no_output_rate": ratio("no_output", "records"),
    "parse_failure_rate": ratio("parse_failure", "records"),
    "hallucinated_attribute_rate": ratio("hallucinated_paths", "leaf_paths"),
    "unsupported_value_rate": ratio("unsupported_values", "scored_values"),
    "source_field_coverage": queryable_or_unmapped,
    "queryable_coverage": ratio("fields_queryable", "fields"),
    "weighted_retention": weighted_retention,
    "weighted_retention_unmapped_0": retention_with_credit(0.0),
    "weighted_retention_unmapped_1": retention_with_credit(1.0),
    "equal_weight_retention": equal_weight_retention,
    # Critical Field Loss counts only tier-1 fields the configuration can represent (review m8)
    "critical_field_loss_rate": ratio("tier1_not_queryable", "tier1_representable"),
    "tier1_unrepresentable_rate": ratio("tier1_unrepresentable", "tier1_fields"),
}
CI_METRICS = ("field_f1", "class_accuracy", "schema_validity_rate", "queryable_coverage", "weighted_retention", "critical_field_loss_rate")


def _round(x: float | None) -> float | None:
    return None if x is None else round(x, 6)


def cluster_bootstrap(
    per_cluster: dict[str, Counter], metric: Callable[[Counter], float | None], *, resamples: int = DEFAULT_RESAMPLES, seed: int = 0
) -> dict[str, object]:
    keys = sorted(per_cluster)
    total = sum((per_cluster[k] for k in keys), Counter())
    point = metric(total)
    out: dict[str, object] = {"value": _round(point), "clusters": len(keys)}
    if point is None or len(keys) < MIN_CLUSTERS_FOR_CI:
        out.update(ci95=None, flag="insufficient_clusters" if len(keys) < MIN_CLUSTERS_FOR_CI else None)
        return out
    rng = random.Random(seed)
    stats = []
    for _ in range(resamples):
        agg: Counter = Counter()
        for _ in keys:
            agg.update(per_cluster[keys[rng.randrange(len(keys))]])
        v = metric(agg)
        if v is not None:
            stats.append(v)
    stats.sort()
    lo = stats[int(0.025 * (len(stats) - 1))]
    hi = stats[int(0.975 * (len(stats) - 1))]
    out.update(ci95=[_round(lo), _round(hi)], flag="few_clusters" if len(keys) < FEW_CLUSTERS else None)
    return out


def compute(c: Counter) -> dict[str, float | None]:
    return {name: _round(fn(c)) for name, fn in METRICS.items()}
