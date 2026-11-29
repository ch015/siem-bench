"""Regression test for IMPL-REVIEW-v0.2 m3: the SQLite cross-check also covers A_gold."""

from __future__ import annotations

import copy
import json
import re
import threading
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from siem_bench.detection import evaluator as ev
from siem_bench.detection import impact, pipelines as pl, rules as rules_mod
from siem_bench.gold.spec import generate, load_specs
from siem_bench.ocsf import load_schema

ROOT = Path(__file__).resolve().parents[1]
SCOPE = ROOT / "specs" / "sigma" / "logsources.yaml"
SPECS = load_specs(ROOT / "specs" / "gold" / "dev")
CLASSES = sorted({s.doc.class_uid for s in SPECS.values()})


IDS: dict[str, str] = {}


def _rule(name: str, body: str, logsource: str = "{category: process_creation, product: windows}") -> rules_mod.RuleFile:
    """Synthetic rule; the id is a UUID (pySigma rejects other ids), mapped back by title in RID()."""
    rid = IDS.setdefault(name, str(uuid.uuid5(uuid.NAMESPACE_URL, f"siem-bench-test/{name}")))
    text = f"title: {name}\nid: {rid}\nstatus: test\nlogsource: {logsource}\ndetection:\n{body}\n"
    return rules_mod.RuleFile(f"{name}.yml", text)


def RID(name: str) -> str:  # noqa: N802
    return IDS[name]


def _prepare(files):
    sel = rules_mod.select_rules(files, rules_mod.Scope.load(SCOPE), ["test"])
    return impact.prepare(sel, load_schema("C1"), CLASSES)


# --- m3: cross-check also covers A_gold -------------------------------------------------------------------


def test_m3_crosscheck_covers_gold_with_ocsf_pipeline():
    from siem_bench.adapters import otrf
    from siem_bench.detection import crosscheck

    events = [e for p in sorted((ROOT / "examples/sample").glob("*.jsonl")) for e in otrf.iter_jsonl(p, p.stem) if e["type_key"] in SPECS]
    gold = {e["uid"]: generate(SPECS[e["type_key"]], e)[0] for e in events}
    sel = rules_mod.select_rules(rules_mod.load_rule_dir(ROOT / "examples/sigma"), rules_mod.Scope.load(SCOPE), ["stable", "test"])
    prep = impact.prepare(sel, load_schema("C1"), CLASSES)
    res = crosscheck.crosscheck(prep, events, gold)
    g = res["gold"]
    # 36 gold alerts; the MD5 rule reads process.file.hashes.value (a list), which one SQL row cannot hold
    assert g["alerts_skipped_list_paths"] == 1
    assert g["alerts_evaluator"] == g["alerts_sqlite"] == g["agree"] == 35
    assert g["only_evaluator"] == g["only_sqlite"] == 0 and g["rules_backend_failed"] == 0


