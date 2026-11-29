"""Cross-check the native Sigma evaluator against pySigma-backend-sqlite (DESIGN.md §8.2).

The same rules, with the same native pipelines, are converted to SQL by
the official SQLite backend and run on an in-memory SQLite table holding
the native view of each G0 record (System + EventData, Provider_Name
alias). The alert sets are compared with the evaluator's ``A_native``.

Table setup: columns are declared ``COLLATE NOCASE`` because SQLite ``=``
is otherwise case-sensitive while Sigma matching is not. Remaining known
differences, reported rather than hidden: NOCASE and ``LIKE`` fold case
only for ASCII; column names are case-insensitive (EventData wins over a
System field of the same name). Values that look like integers are
stored as integers so that ``EventID=1`` compares as the backend expects.

The backend (LGPL-3.0) is a dev dependency; this module imports it lazily.
"""

from __future__ import annotations

import re
import sqlite3
from typing import Any

from siem_bench.detection import evaluator as ev
from siem_bench.detection import pipelines as pl
from siem_bench.detection.impact import Prepared


def _native_row(event: dict[str, Any]) -> dict[str, Any]:
    """Native view keyed by lower-case name: SQLite column names are case-insensitive
    (System.ProcessID and EventData.ProcessId would collide). EventData wins, as in NativeAccessor."""
    row: dict[str, Any] = {}
    for k, v in event.get("System", {}).items():
        row[k.lower()] = v
    if "ProviderName" in event.get("System", {}):
        row["provider_name"] = event["System"]["ProviderName"]
    for k, v in event.get("EventData", {}).items():
        row[k.lower()] = v
    return row


def _sql_value(v: Any) -> Any:
    if v is None or isinstance(v, (int, float)):
        return v
    s = str(v)
    if s.isdigit() and (s == "0" or not s.startswith("0")):
        return int(s)
    return s


def _q(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def crosscheck(prep: Prepared, events: list[dict[str, Any]]) -> dict[str, Any]:
    from sigma.backends.sqlite import sqliteBackend
    from sigma.collection import SigmaCollection

    rules = [p for p in prep.rules if p.included]
    rows = [_native_row(e) for e in events]
    columns: dict[str, None] = {}
    for r in rows:
        for k in r:
            columns.setdefault(k, None)
    for p in rules:
        for c in p.native.values():
            for f in c.fields:
                columns.setdefault(f.lower(), None)
    con = sqlite3.connect(":memory:")
    con.create_function("regexp", 2, lambda pat, val: val is not None and re.search(pat, str(val)) is not None)
    cols = list(columns)
    # COLLATE NOCASE makes the backend's `=` case-insensitive (ASCII), as Sigma matching is.
    con.execute("CREATE TABLE logs (" + ", ".join(_q(c) + " COLLATE NOCASE" for c in cols) + ")")
    con.executemany(
        "INSERT INTO logs (rowid, " + ", ".join(_q(c) for c in cols) + ") VALUES (?, " + ", ".join("?" for _ in cols) + ")",
        [(i + 1, *[_sql_value(r.get(c)) for c in cols]) for i, r in enumerate(rows)],
    )
    uid_of = {i + 1: e["uid"] for i, e in enumerate(events)}

    ours: set[tuple[str, str]] = set()
    for e in events:
        acc = ev.NativeAccessor(e)
        for p in rules:
            if any(c.predicate(acc) for c in p.native.values()):
                ours.add((p.rule.rule_id, e["uid"]))

    theirs: set[tuple[str, str]] = set()
    failures: dict[str, str] = {}
    for p in rules:
        variants = [v for v in pl.NATIVE_VARIANTS if v.name in p.native]
        for v in variants:
            try:
                queries = sqliteBackend(processing_pipeline=v.factory()).convert(SigmaCollection.from_yaml(p.rule.text))
            except Exception as exc:  # noqa: BLE001
                failures[p.rule.rule_id] = f"convert: {type(exc).__name__}: {str(exc)[:120]}"
                continue
            for q in queries:
                try:
                    for (rowid,) in con.execute(q.replace("SELECT *", "SELECT rowid", 1)):
                        theirs.add((p.rule.rule_id, uid_of[rowid]))
                except sqlite3.Error as exc:
                    failures[p.rule.rule_id] = f"sql: {str(exc)[:120]}"
    failed = set(failures)
    ours_c = {a for a in ours if a[0] not in failed}
    theirs_c = {a for a in theirs if a[0] not in failed}
    only_ours = sorted(ours_c - theirs_c)
    only_theirs = sorted(theirs_c - ours_c)
    return {
        "records": len(events),
        "rules": len(rules),
        "rules_backend_failed": len(failures),
        "alerts_evaluator": len(ours_c),
        "alerts_sqlite": len(theirs_c),
        "agree": len(ours_c & theirs_c),
        "only_evaluator": len(only_ours),
        "only_sqlite": len(only_theirs),
        "examples_only_evaluator": only_ours[:20],
        "examples_only_sqlite": only_theirs[:20],
        "backend_failures": dict(sorted(failures.items())[:20]),
    }
