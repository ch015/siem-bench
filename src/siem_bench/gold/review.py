"""Human review of silver gold (DESIGN.md §5.3): export a blank form, summarize filled forms.

Nothing here decides anything: the form ships with empty verdict columns
and a ``PENDING`` header. ``summarize`` only counts what reviewers wrote.
The procedure is in docs/review-procedure.md.

Form rows: one per (record, judged source field). Columns:
record_uid, event_type, source_field, source_value, g1_judgment,
g1_paths, gold_values, verdict, corrected_path, reviewer, notes.
Allowed verdicts: ``ok``, ``wrong_path``, ``wrong_value``,
``should_be_unmapped``, ``should_drop``, ``should_map``, ``unsure``.
"""

from __future__ import annotations

import csv
import hashlib
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from siem_bench.detection.evaluator import OcsfAccessor, as_text
from siem_bench.gold.spec import GoldSpec, generate
from siem_bench.mapping import transforms

COLUMNS = ["record_uid", "event_type", "source_field", "source_value", "g1_judgment", "g1_paths", "gold_values",
           "verdict", "corrected_path", "reviewer", "notes"]
VERDICTS = ("ok", "wrong_path", "wrong_value", "should_be_unmapped", "should_drop", "should_map", "unsure")
HEADER = "# siem-bench gold review form. status: PENDING (not reviewed). verdict: " + " | ".join(VERDICTS)


def pick(events: list[dict[str, Any]], n: int, seed: str) -> list[dict[str, Any]]:
    """Deterministic sample: n records per type, ranked by sha256(seed:uid)."""
    by_type: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for e in events:
        by_type[e["type_key"]].append(e)
    out = []
    for t in sorted(by_type):
        ranked = sorted(by_type[t], key=lambda e: hashlib.sha256(f"{seed}:{e['uid']}".encode()).hexdigest())
        out.extend(ranked[:n])
    return out


def form_rows(spec: GoldSpec, event: dict[str, Any]) -> list[list[str]]:
    gold, _ = generate(spec, event)
    acc = OcsfAccessor(gold)
    rows = []
    targets: dict[str, list[str]] = defaultdict(list)
    for r in spec.doc.rules:
        if r.src:
            targets[r.src[0]].append(r.to)
    for section in ("System", "EventData"):
        for key, value in sorted(event.get(section, {}).items()):
            if transforms.is_empty(value):
                continue
            src = f"{section}.{key}"
            j = spec.judgment_for(src)
            kind = j.kind if j else "unjudged"
            paths = targets.get(src, []) if kind == "map" else ([f"unmapped.{key}"] if kind == "unmapped" else [])
            values = [" | ".join(as_text(v) for v in acc.get(p)) for p in paths]
            rows.append([event["uid"], event["type_key"], src, as_text(value)[:500], kind, "; ".join(paths), "; ".join(values), "", "", "", ""])
    return rows


def write_form(path: Path, specs: dict[str, GoldSpec], events: list[dict[str, Any]]) -> int:
    n = 0
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(HEADER + "\n")
        w = csv.writer(fh)
        w.writerow(COLUMNS)
        for e in events:
            spec = specs.get(e["type_key"])
            if spec is None:
                continue
            for row in form_rows(spec, e):
                w.writerow(row)
                n += 1
    return n


def summarize(paths: list[Path]) -> dict[str, Any]:
    """Count verdicts in filled forms. Rows without a verdict count as pending."""
    verdicts: Counter = Counter()
    by_field: dict[str, Counter] = defaultdict(Counter)
    reviewers: set[str] = set()
    invalid = 0
    for p in paths:
        with open(p, encoding="utf-8", newline="") as fh:
            lines = [ln for ln in fh if not ln.startswith("#")]
        for row in csv.DictReader(lines):
            v = (row.get("verdict") or "").strip()
            if not v:
                verdicts["pending"] += 1
                continue
            if v not in VERDICTS:
                invalid += 1
                continue
            verdicts[v] += 1
            by_field[f"{row['event_type']} {row['source_field']}"][v] += 1
            if row.get("reviewer"):
                reviewers.add(row["reviewer"].strip())
    reviewed = sum(c for k, c in verdicts.items() if k != "pending")
    return {
        "rows": reviewed + verdicts.get("pending", 0),
        "reviewed": reviewed,
        "pending": verdicts.get("pending", 0),
        "invalid_verdicts": invalid,
        "verdicts": dict(sorted(verdicts.items())),
        "reviewers": len(reviewers),
        "ok_rate": round(verdicts.get("ok", 0) / reviewed, 6) if reviewed else None,
        "fields_with_problems": {k: dict(c) for k, c in sorted(by_field.items()) if set(c) - {"ok"}},
        "status": "complete" if reviewed and not verdicts.get("pending") else "incomplete",
    }
