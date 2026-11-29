from collections import Counter

from siem_bench.scoring import stats


def _clusters(n):
    return {f"d{i}": Counter(tp=8 + i % 3, pred_pairs=10, gold_pairs=12, records=1, class_correct=1) for i in range(n)}


def test_f1_and_ratio():
    c = Counter(tp=5, pred_pairs=10, gold_pairs=5)
    assert abs(stats.METRICS["field_f1"](c) - 2 / 3) < 1e-9
    assert stats.METRICS["field_f1"](Counter()) is None
    assert stats.METRICS["class_accuracy"](Counter(records=0)) is None


def test_bootstrap_rules_and_determinism():
    few = stats.cluster_bootstrap(_clusters(4), stats.METRICS["field_f1"], resamples=200, seed=1)
    assert few["ci95"] is None and few["flag"] == "insufficient_clusters"
    mid = stats.cluster_bootstrap(_clusters(6), stats.METRICS["field_f1"], resamples=200, seed=1)
    assert mid["flag"] == "few_clusters" and mid["ci95"][0] <= mid["value"] <= mid["ci95"][1]
    many = stats.cluster_bootstrap(_clusters(12), stats.METRICS["field_f1"], resamples=200, seed=1)
    assert many["flag"] is None
    assert many == stats.cluster_bootstrap(_clusters(12), stats.METRICS["field_f1"], resamples=200, seed=1)
