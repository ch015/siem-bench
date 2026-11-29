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

With gold records, A_gold is checked the same way: the gold OCSF records
are flattened to dotted columns and the rules are converted with
pySigma-pipeline-ocsf by both the evaluator and the backend (review m3).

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


def _flatten(obj: Any, prefix: str = "", out: dict[str, Any] | None = None, multi: set[str] | None = None, in_list: bool = False):
    """Dotted leaf paths of an OCSF record. Paths below a list are multi-valued (returned in ``multi``)."""
    out = {} if out is None else out
    multi = set() if multi is None else multi
    if isinstance(obj, dict):
        for k, v in obj.items():
            _flatten(v, f"{prefix}{k}.", out, multi, in_list)
    elif isinstance(obj, list):
        for v in obj:
            _flatten(v, prefix, out, multi, True)
    elif obj is not None:
        path = prefix[:-1]
        if in_list:
            multi.add(path)
            out.setdefault(path, obj)
        else:
            out[path] = obj
    return out, multi


def _crosscheck_gold(prep: Prepared, events: list[dict[str, Any]], gold: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """A_gold: the evaluator (OcsfAccessor) vs the SQLite backend, both with pySigma-pipeline-ocsf (review m3).

    One SQLite row per gold record with a column per dotted OCSF leaf path. A list cannot be one
    SQL value, so (rule, record) pairs where the rule reads a path under a list are skipped and counted.
    """
    from sigma.backends.sqlite import sqliteBackend
    from sigma.collection import SigmaCollection
    from sigma.pipelines.ocsf import ocsf_pipeline

    rules = [p for p in prep.rules if p.included and p.ocsf.conv.ok]
    flat = [_flatten(gold[e["uid"]]) for e in events]
    columns: dict[str, None] = {}
    for row, _ in flat:
        for k in row:
            columns.setdefault(k, None)
    for p in rules:
        for f in p.ocsf.conv.fields:
            columns.setdefault(f, None)
    con = sqlite3.connect(":memory:")
    con.create_function("regexp", 2, lambda pat, val: val is not None and re.search(pat, str(val)) is not None)
    cols = list(columns)
    con.execute("CREATE TABLE logs (" + ", ".join(_q(c) + " COLLATE NOCASE" for c in cols) + ")")
    con.executemany(
        "INSERT INTO logs (rowid, " + ", ".join(_q(c) for c in cols) + ") VALUES (?, " + ", ".join("?" for _ in cols) + ")",
        [(i + 1, *[_sql_value(r.get(c)) for c in cols]) for i, (r, _) in enumerate(flat)],
    )
    uid_of = {i + 1: e["uid"] for i, e in enumerate(events)}
    multi_of = {e["uid"]: m for e, (_, m) in zip(events, flat)}
    skip = {(p.rule.rule_id, e["uid"]) for p in rules for e in events if set(p.ocsf.conv.fields) & multi_of[e["uid"]]}
    ours = set()
    for e in events:
        acc = ev.OcsfAccessor(gold[e["uid"]])
        for p in rules:
            if p.ocsf.conv.predicate(acc):
                ours.add((p.rule.rule_id, e["uid"]))
    theirs = set()
    failures: dict[str, str] = {}
    for p in rules:
        try:
            queries = sqliteBackend(processing_pipeline=ocsf_pipeline()).convert(SigmaCollection.from_yaml(p.rule.text))
        except Exception as exc:  # noqa: BLE001
            failures[p.rule.rule_id] = f"convert: {type(exc).__name__}: {str(exc)[:120]}"
            continue
        for q in queries:
            try:
                for (rowid,) in con.execute(q.replace("SELECT *", "SELECT rowid", 1)):
                    theirs.add((p.rule.rule_id, uid_of[rowid]))
            except sqlite3.Error as exc:
                failures[p.rule.rule_id] = f"sql: {str(exc)[:120]}"
    keep = lambda a: a[0] not in failures and a not in skip  # noqa: E731
    o, t = {a for a in ours if keep(a)}, {a for a in theirs if keep(a)}
    return {
        "rules": len(rules),
        "rules_backend_failed": len(failures),
        "pairs_skipped_list_paths": len(skip),
        "alerts_skipped_list_paths": len({a for a in ours | theirs if a in skip}),
        "alerts_evaluator": len(o),
        "alerts_sqlite": len(t),
        "agree": len(o & t),
        "only_evaluator": len(o - t),
        "only_sqlite": len(t - o),
        "examples_only_evaluator": sorted(o - t)[:20],
        "examples_only_sqlite": sorted(t - o)[:20],
        "backend_failures": dict(sorted(failures.items())[:20]),
    }


def crosscheck(prep: Prepared, events: list[dict[str, Any]], gold: dict[str, dict[str, Any]] | None = None) -> dict[str, Any]:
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
    out = {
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
    if gold is not None:
        out["gold"] = _crosscheck_gold(prep, events, gold)
    return out
