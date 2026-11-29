"""Regression tests for IMPL-REVIEW-v0.2 m2, m7 (live-call caps). The only server is a 127.0.0.1 stub."""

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


# --- m7: input-token estimate is an upper bound -------------------------------------------------------------


def test_m7_input_estimate_is_a_byte_upper_bound():
    from siem_bench.llm.budget import Budget

    assert Budget.estimate_input("é" * 3) >= 6  # each token covers at least one UTF-8 byte
    assert Budget.estimate_input("{ab12cd34-ef56}") >= 15


# --- m2: retries, SDK errors, read-through cache, cumulative ledger ----------------------------------------


class _Stub(BaseHTTPRequestHandler):
    status = 200
    seen: list = []

    def do_POST(self):  # noqa: N802
        self.rfile.read(int(self.headers["content-length"]))
        type(self).seen.append(self.path)
        if type(self).status != 200:
            body = json.dumps({"type": "error", "error": {"type": "api_error", "message": "stub"}}).encode()
            self.send_response(type(self).status)
        else:
            body = json.dumps({"id": "m", "type": "message", "role": "assistant", "model": "claude-opus-5-5", "stop_reason": "end_turn",
                               "stop_sequence": None, "content": [{"type": "text", "text": "{}"}],
                               "usage": {"input_tokens": 10, "output_tokens": 5}}).encode()
            self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture
def stub(monkeypatch):
    server = HTTPServer(("127.0.0.1", 0), _Stub)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    _Stub.seen, _Stub.status = [], 200
    monkeypatch.setenv("ANTHROPIC_BASE_URL", f"http://127.0.0.1:{server.server_port}")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-not-a-key")
    monkeypatch.setenv("SIEM_BENCH_LLM_LIVE", "1")
    yield server
    server.shutdown()


def _cfg(tmp_path, **budget):
    caps = {"max_calls": 10, "max_input_tokens": 100_000, "max_output_tokens": 100_000, "max_usd": 1.0}
    caps.update(budget)
    return {"provider": "anthropic", "cache": str(tmp_path / "cache.jsonl"), "budget": caps,
            "prices": {"input_usd_per_mtok": 4.0, "output_usd_per_mtok": 20.0}, "retries": 2, "backoff_s": 0}


def _req(prompt="p"):
    from siem_bench.llm.providers import LLMRequest

    return LLMRequest(model="claude-opus-5-5", system="s", prompt=prompt, max_tokens=10)


def test_m2_every_http_attempt_is_budgeted_and_errors_stop_cleanly(stub, tmp_path):
    from siem_bench.llm.providers import LiveCallFailed, make_provider

    _Stub.status = 500
    prov = make_provider(_cfg(tmp_path))
    with pytest.raises(LiveCallFailed):
        prov.complete(_req())
    assert len(_Stub.seen) == 3                       # 1 try + 2 retries, no hidden SDK retries
    assert prov.budget.calls == 3                     # each attempt counted against max_calls
    assert prov.summary()["failed_attempts"] == 3


def test_m2_sdk_retries_are_disabled(stub, tmp_path):
    from siem_bench.llm.providers import LiveCallFailed, make_provider

    _Stub.status = 500
    prov = make_provider({**_cfg(tmp_path), "retries": 0})
    with pytest.raises(LiveCallFailed):
        prov.complete(_req())
    assert len(_Stub.seen) == 1


def test_m2_live_calls_read_the_cache_first(stub, tmp_path):
    from siem_bench.llm.providers import make_provider

    make_provider(_cfg(tmp_path)).complete(_req())
    assert len(_Stub.seen) == 1
    again = make_provider(_cfg(tmp_path))
    r = again.complete(_req())
    assert r.source == "cache" and len(_Stub.seen) == 1


def test_m2_caps_are_cumulative_over_the_cache_ledger(stub, tmp_path):
    from siem_bench.llm.budget import BudgetExceeded
    from siem_bench.llm.providers import make_provider

    make_provider(_cfg(tmp_path, max_calls=1)).complete(_req("a"))
    later = make_provider(_cfg(tmp_path, max_calls=1))   # a new run, same cache: 1 call already spent
    assert later.budget.calls == 1
    with pytest.raises(BudgetExceeded):
        later.complete(_req("b"))
    assert len(_Stub.seen) == 1


def test_m2_run_total_cap_across_mappers(stub, tmp_path):
    from siem_bench.llm.budget import BudgetExceeded, TotalBudget
    from siem_bench.llm.providers import make_provider

    total = TotalBudget(max_usd=0.0003)  # pre-call bound per request: 2 bytes in + 10 out = $0.000208
    a = make_provider({**_cfg(tmp_path), "cache": str(tmp_path / "a.jsonl")}, total=total)
    b = make_provider({**_cfg(tmp_path), "cache": str(tmp_path / "b.jsonl")}, total=total)
    a.complete(_req("a"))                              # actual 10*4/1e6 + 5*20/1e6 = $0.00014
    with pytest.raises(BudgetExceeded, match="run total"):
        b.complete(_req("b"))


def test_m2_aborted_live_run_records_the_spend(stub, tmp_path):
    import yaml

    from siem_bench.experiment import load_experiment, run
    from siem_bench.llm.providers import LiveCallFailed

    _Stub.status = 500
    cfg = {"name": "live-abort", "specs": str(ROOT / "specs/gold/dev"), "llm_max_usd_total": 1.0,
           "mappers": [{"name": "llm-direct", "id": "d", "model": "claude-opus-5-5", **_cfg(tmp_path)}],
           "inputs": [{"kind": "otrf-jsonl", "path": str(ROOT / "examples/sample/synthetic-a.jsonl"), "dataset": "a"}]}
    p = tmp_path / "e.yaml"
    p.write_text(yaml.safe_dump(cfg))
    with pytest.raises(LiveCallFailed):
        run(load_experiment(p), tmp_path / "out")
    doc = json.loads((tmp_path / "out" / "aborted.json").read_text())
    assert doc["llm"]["d"]["budget"]["calls"] == 3 and doc["llm"]["d"]["failed_attempts"] == 3


def test_m2_live_experiment_needs_a_run_total_cap(stub, tmp_path):
    import yaml

    from siem_bench.experiment import load_experiment, run

    cfg = {"name": "live-nototal", "specs": str(ROOT / "specs/gold/dev"),
           "mappers": [{"name": "llm-direct", "id": "d", "model": "claude-opus-5-5", **_cfg(tmp_path)}],
           "inputs": [{"kind": "otrf-jsonl", "path": str(ROOT / "examples/sample/synthetic-a.jsonl"), "dataset": "a"}]}
    p = tmp_path / "e.yaml"
    p.write_text(yaml.safe_dump(cfg))
    with pytest.raises(ValueError, match="llm_max_usd_total"):
        run(load_experiment(p), tmp_path / "out")
    assert _Stub.seen == []
