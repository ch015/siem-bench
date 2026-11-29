import copy

from siem_bench.gold.spec import generate
from siem_bench.scoring import mapping
from siem_bench.scoring.pairs import scored_pairs


def _score(specs, schema, ev, pred):
    spec = specs[ev["type_key"]]
    gold, _ = generate(spec, ev)
    return gold, mapping.score_record(ev, gold, pred, schema=schema, unscored=spec.unscored, alternatives=spec.alternatives())


def test_gold_against_itself_is_perfect(specs, schema, layout_events):
    ev = layout_events[0]
    gold, _ = generate(specs["sysmon:1"], ev)
    _, c = _score(specs, schema, ev, copy.deepcopy(gold))
    assert c["tp"] == c["gold_pairs"] == c["pred_pairs"] > 0
    assert c["class_correct"] == c["activity_correct"] == c["schema_valid"] == c["type_uid_consistent"] == 1
    assert c["hallucinated_paths"] == 0 and c["unsupported_values"] == 0


def test_excluded_paths_are_not_scored(specs):
    pairs = scored_pairs({"metadata": {"version": "x"}, "unmapped": {"a": "b"}, "class_uid": 1, "process": {"pid": 1}, "device": {"type_id": 0}},
                         frozenset({"device.type_id"}))
    assert set(pairs) == {("process.pid", ("i", 1))}


def test_alternative_path_counts_and_duplicate_is_redundant(specs, schema, layout_events):
    ev = layout_events[0]
    gold, _ = generate(specs["sysmon:1"], ev)
    pred = copy.deepcopy(gold)
    pred["process"]["parent_process"] = {"pid": pred["actor"]["process"]["pid"]}  # alternative of actor.process.pid
    _, base = _score(specs, schema, ev, copy.deepcopy(gold))
    _, c = _score(specs, schema, ev, pred)
    assert c["tp"] == base["tp"] and c["pred_pairs"] == base["pred_pairs"]  # redundant, not a false positive
    moved = copy.deepcopy(gold)
    pid = moved["actor"]["process"].pop("pid")
    moved["process"]["parent_process"] = {"pid": pid}
    _, c2 = _score(specs, schema, ev, moved)
    assert c2["tp"] == base["tp"]  # alternative path accepted


def test_wrong_value_and_hallucination(specs, schema, layout_events):
    ev = layout_events[0]
    gold, _ = generate(specs["sysmon:1"], ev)
    pred = copy.deepcopy(gold)
    pred["process"]["cmd_line"] = "powershell -enc made-up-value"
    pred["process"]["made_up"] = "x"
    _, c = _score(specs, schema, ev, pred)
    assert c["tp"] == c["gold_pairs"] - 1
    assert c["hallucinated_paths"] == 1 and c["schema_valid"] == 0
    # exactly the invented command line and the value at the invented path (IMPL-REVIEW M6)
    assert c["unsupported_values"] == 2


def test_no_output_hurts_recall_not_precision(specs, schema, layout_events):
    ev = layout_events[0]
    _, c = _score(specs, schema, ev, None)
    assert c["no_output"] == 1 and c["pred_pairs"] == 0 and c["gold_pairs"] > 0 and c["tp"] == 0


def test_bounded_substring():
    assert mapping._bounded_substring("cmd.exe", r"c:\windows\system32\cmd.exe")
    assert not mapping._bounded_substring("md.ex", r"c:\windows\system32\cmd.exe")
