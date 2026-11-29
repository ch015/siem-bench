"""Regression tests for IMPL-REVIEW-v0.2 J1: CI commands work in a fresh checkout."""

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


# --- J1: CI command order in a fresh checkout (no results/ directory) ---------------------------


def test_j1_ci_commands_run_in_a_fresh_checkout(tmp_path, monkeypatch):
    from siem_bench.cli import main

    work = tmp_path / "checkout"
    work.mkdir()
    for name in ("experiments", "specs", "examples"):
        (work / name).symlink_to(ROOT / name)
    monkeypatch.chdir(work)
    text = (ROOT / ".github/workflows/ci.yml").read_text()
    cmds = [line.split("siem-bench", 1)[1].split() for line in text.splitlines() if " siem-bench " in line and "uv run" in line]
    assert any(c[0] == "crosscheck-sqlite" for c in cmds)
    assert not (work / "results").exists()
    for argv in cmds:
        assert main(argv) == 0, argv


def test_j1_review_form_creates_its_directory(tmp_path):
    from siem_bench.cli import main

    out = tmp_path / "nested" / "dir" / "form.csv"
    assert main(["review-form", "--experiment", str(ROOT / "experiments/sample.yaml"), "--per-type", "1", "--out", str(out)]) == 0
    assert out.exists()


