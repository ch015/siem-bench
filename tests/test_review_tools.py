"""Gold review tooling: the form is blank and PENDING; the summary only counts what reviewers wrote."""

from __future__ import annotations

import csv
from pathlib import Path

from siem_bench.adapters import otrf
from siem_bench.gold import review
from siem_bench.gold.spec import load_specs

ROOT = Path(__file__).resolve().parents[1]


def _events():
    p = ROOT / "examples" / "sample" / "synthetic-a.jsonl"
    return list(otrf.iter_jsonl(p, p.stem))


def test_form_is_blank_and_pending(tmp_path):
    specs = load_specs(ROOT / "specs" / "gold" / "dev")
    chosen = review.pick([e for e in _events() if e["type_key"] in specs], 1, "t")
    assert len(chosen) == 6
    out = tmp_path / "f.csv"
    n = review.write_form(out, specs, chosen)
    lines = out.read_text().splitlines()
    assert lines[0].startswith("# siem-bench gold review form. status: PENDING")
    rows = list(csv.DictReader(lines[1:]))
    assert len(rows) == n > 0
    assert all(r["verdict"] == "" and r["reviewer"] == "" for r in rows)
    img = next(r for r in rows if r["source_field"] == "EventData.Image")
    assert img["g1_judgment"] == "map" and "process.file.path" in img["g1_paths"]
    s = review.summarize([out])
    assert s["status"] == "incomplete" and s["reviewed"] == 0 and s["pending"] == n


def test_summary_counts_filled_verdicts(tmp_path):
    out = tmp_path / "f.csv"
    with open(out, "w", newline="") as fh:
        fh.write(review.HEADER + "\n")
        w = csv.writer(fh)
        w.writerow(review.COLUMNS)
        w.writerow(["u1", "sysmon:1", "EventData.Image", "x", "map", "process.file.path", "x", "ok", "", "r1", ""])
        w.writerow(["u1", "sysmon:1", "EventData.User", "x", "map", "process.user.name", "x", "wrong_value", "", "r1", ""])
        w.writerow(["u1", "sysmon:1", "EventData.Foo", "x", "map", "", "", "bogus", "", "r1", ""])
    s = review.summarize([out])
    assert s["reviewed"] == 2 and s["invalid_verdicts"] == 1 and s["ok_rate"] == 0.5
    assert s["fields_with_problems"] == {"sysmon:1 EventData.User": {"wrong_value": 1}}
    assert s["status"] == "complete"
