"""LLM providers and mappers, offline only. No test reaches an external host.

The Anthropic provider is exercised with the real ``anthropic`` SDK against
a stub HTTP server bound to 127.0.0.1, so the request the SDK would send is
checked without any API call.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from siem_bench.adapters import otrf
from siem_bench.llm.budget import Budget, BudgetExceeded
from siem_bench.llm.providers import AnthropicProvider, LLMRequest, ProviderError, ReplayProvider, make_provider
from siem_bench.mappers import get_mapper
from siem_bench.mappers.base import MapperError

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "examples" / "llm"
SAMPLE = sorted((ROOT / "examples" / "sample").glob("synthetic-*.jsonl"))


def _budget(**kw):
    caps = {"max_calls": 10, "max_input_tokens": 100_000, "max_output_tokens": 50_000, "max_usd": 1.0}
    caps.update(kw)
    return Budget.from_config(caps, {"input_usd_per_mtok": 2.0, "output_usd_per_mtok": 10.0})


def test_budget_refuses_before_crossing_a_cap():
    b = _budget(max_calls=1)
    b.check("x" * 30, 100)
    b.record(10, 100)
    with pytest.raises(BudgetExceeded, match="calls"):
        b.check("x", 1)
    b2 = _budget(max_usd=0.001)
    with pytest.raises(BudgetExceeded, match="cost"):
        b2.check("x" * 300, 1000)  # 1000 output tokens at $10/M = $0.01
    assert b2.refused == 1


def test_budget_requires_every_cap_and_prices():
    with pytest.raises(ValueError, match="max_usd"):
        Budget.from_config({"max_calls": 1, "max_input_tokens": 1, "max_output_tokens": 1}, {"input_usd_per_mtok": 1, "output_usd_per_mtok": 1})
    with pytest.raises(ValueError, match="prices"):
        Budget.from_config({"max_calls": 1, "max_input_tokens": 1, "max_output_tokens": 1, "max_usd": 1}, None)


def test_live_provider_is_opt_in(monkeypatch, tmp_path):
    cfg = {"provider": "anthropic", "cache": str(tmp_path / "c.jsonl")}
    monkeypatch.delenv("SIEM_BENCH_LLM_LIVE", raising=False)
    with pytest.raises(ProviderError, match="opt-in"):
        make_provider(cfg)
    monkeypatch.setenv("SIEM_BENCH_LLM_LIVE", "1")
    with pytest.raises(ValueError, match="budget caps"):
        make_provider(cfg)


def test_replay_miss_is_an_error_not_a_live_call(tmp_path):
    p = tmp_path / "r.jsonl"
    p.write_text("", encoding="utf-8")
    rp = ReplayProvider(p)
    with pytest.raises(ProviderError, match="no recorded response"):
        rp.complete(LLMRequest(model="m", system="s", prompt="p", max_tokens=1))
    assert rp.misses == 1


def test_cache_key_covers_replicate_and_params():
    a = LLMRequest(model="m", system="s", prompt="p", max_tokens=1)
    assert a.key() != LLMRequest(model="m", system="s", prompt="p", max_tokens=1, replicate_id=1).key()
    assert a.key() != LLMRequest(model="m", system="s", prompt="p", max_tokens=1, params={"effort": "low"}).key()
    assert a.key() != LLMRequest(model="m2", system="s", prompt="p", max_tokens=1).key()


def test_fixtures_are_synthetic_and_cover_the_sample():
    rows = [json.loads(line) for f in FIX.glob("*.jsonl") for line in f.read_text().splitlines()]
    assert rows and all(r.get("synthetic") is True and "not a model output" in r["note"] for r in rows)
    m = get_mapper({"name": "llm-direct", "id": "d", "provider": "replay", "fixtures": str(FIX / "llm-direct-mock.jsonl"), "model": "mock-model", "hint": True})
    for p in SAMPLE:
        for e in otrf.iter_jsonl(p, p.stem):
            try:
                m.map(e)
            except MapperError:
                pass
    assert m.provider.misses == 0
    assert m.usage()["failures"] == {"invalid JSON": 7}


def test_spec_author_drops_invalid_paths_and_calls_once_per_type():
    m = get_mapper({"name": "llm-spec-author", "id": "s", "provider": "replay", "fixtures": str(FIX / "llm-spec-author-mock.jsonl"),
                    "model": "mock-model", "hint": True, "samples": [str(ROOT / "examples/sample/synthetic-a.jsonl")]})
    evs = [e for e in otrf.iter_jsonl(SAMPLE[0], SAMPLE[0].stem) if e["type_key"] == "sysmon:1"]
    outs = [m.map(e) for e in evs]
    assert all(o and o["class_uid"] == 1007 for o in outs)
    assert m.provider.hits == 1
    assert m.usage()["specs"]["sysmon:1"]["rules_dropped_invalid"] == 1


def test_configured_mapper_needs_settings():
    with pytest.raises(ValueError, match="settings"):
        get_mapper("llm-direct")


# --- the real SDK against a loopback stub --------------------------------------------


class _Stub(BaseHTTPRequestHandler):
    reply: dict = {}
    seen: list = []

    def do_POST(self):  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        type(self).seen.append({"path": self.path, "headers": dict(self.headers), "body": body})
        data = json.dumps(type(self).reply).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):  # silence
        pass


@pytest.fixture
def stub():
    server = HTTPServer(("127.0.0.1", 0), _Stub)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    _Stub.seen = []
    yield server
    server.shutdown()


def _reply(model="claude-opus-5-5", stop="end_turn", text='{"class_uid": 1007}'):
    return {"id": "msg_test", "type": "message", "role": "assistant", "model": model, "stop_reason": stop, "stop_sequence": None,
            "content": [{"type": "text", "text": text}], "usage": {"input_tokens": 120, "output_tokens": 30}}


def _client(server):
    import anthropic

    return anthropic.Anthropic(api_key="test-not-a-key", base_url=f"http://127.0.0.1:{server.server_port}", max_retries=0)


def test_anthropic_provider_request_usage_and_cache(stub, tmp_path):
    _Stub.reply = _reply()
    prov = AnthropicProvider(_budget(), tmp_path / "cache.jsonl", client=_client(stub))
    req = LLMRequest(model="claude-opus-5-5", system="sys", prompt="hello", max_tokens=256, params={"effort": "low"})
    resp = prov.complete(req)
    assert resp.text == '{"class_uid": 1007}' and resp.input_tokens == 120
    sent = _Stub.seen[0]
    assert sent["path"] == "/v1/messages"
    assert sent["body"]["model"] == "claude-opus-5-5" and sent["body"]["max_tokens"] == 256
    assert sent["body"]["system"] == "sys" and sent["body"]["messages"] == [{"role": "user", "content": "hello"}]
    assert sent["body"]["output_config"] == {"effort": "low"}
    assert prov.budget.calls == 1 and prov.budget.usd == pytest.approx(120 * 2 / 1e6 + 30 * 10 / 1e6)
    row = json.loads((tmp_path / "cache.jsonl").read_text())
    assert row["key"] == req.key() and "synthetic" not in row
    assert ReplayProvider(tmp_path / "cache.jsonl").complete(req).text == resp.text  # re-score offline


def test_anthropic_provider_refusal_and_other_model(stub, tmp_path):
    _Stub.reply = _reply(stop="refusal", text="")
    prov = AnthropicProvider(_budget(), tmp_path / "c.jsonl", client=_client(stub))
    with pytest.raises(ProviderError, match="refusal"):
        prov.complete(LLMRequest(model="claude-opus-5-5", system="s", prompt="p", max_tokens=10))
    _Stub.reply = _reply(model="claude-opus-4-8")
    with pytest.raises(ProviderError, match="served by"):
        prov.complete(LLMRequest(model="claude-opus-5-5", system="s", prompt="p2", max_tokens=10))


def test_budget_stops_before_the_http_call(stub, tmp_path):
    _Stub.reply = _reply()
    prov = AnthropicProvider(_budget(max_calls=0), tmp_path / "c.jsonl", client=_client(stub))
    with pytest.raises(BudgetExceeded):
        prov.complete(LLMRequest(model="claude-opus-5-5", system="s", prompt="p", max_tokens=10))
    assert _Stub.seen == []


def test_live_example_refuses_without_opt_in(monkeypatch, tmp_path):
    from siem_bench.experiment import load_experiment, run

    monkeypatch.delenv("SIEM_BENCH_LLM_LIVE", raising=False)
    exp = load_experiment(ROOT / "experiments" / "llm-live.example.yaml")
    with pytest.raises(ProviderError, match="opt-in"):
        run(exp, tmp_path / "out")
    assert not (tmp_path / "out" / "report.json").exists()
