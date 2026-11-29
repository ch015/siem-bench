"""LLM provider interface, offline replay, and the opt-in Anthropic provider (DESIGN.md §9.4).

* ``ReplayProvider`` answers from a JSONL file of recorded responses keyed
  by the request key. Tests and the offline sample use it. A request with
  no recorded response is an error (counted as a mapper failure), never a
  silent fallback to a live call.
* ``AnthropicProvider`` calls the Messages API through the official
  ``anthropic`` SDK. It is built only when **all** of these hold:
  ``SIEM_BENCH_LLM_LIVE=1`` in the environment, the experiment sets every
  budget cap and both prices, and the SDK is installed (``--extra llm`` or
  the dev group). Credentials are resolved by the SDK itself
  (``ANTHROPIC_API_KEY`` or an ``ant auth login`` profile); this project
  never reads, stores or logs them. Each live response is appended to the
  cache file in the replay format, so a run can be re-scored offline.

The request key (cache key) is SHA-256 over model, parameters, system
prompt, user prompt and ``replicate_id``; a change to any of them misses
the cache.
"""

from __future__ import annotations

import os
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Protocol

from siem_bench import jsonutil
from siem_bench.llm.budget import Budget

LIVE_ENV = "SIEM_BENCH_LLM_LIVE"


class ProviderError(RuntimeError):
    pass


@dataclass(frozen=True)
class LLMRequest:
    model: str
    system: str
    prompt: str
    max_tokens: int
    params: dict[str, Any] = field(default_factory=dict)
    replicate_id: int = 0

    def key(self) -> str:
        return jsonutil.sha256_bytes(jsonutil.dumps(asdict(self)).encode())


@dataclass
class LLMResponse:
    text: str
    input_tokens: int
    output_tokens: int
    model: str
    stop_reason: str | None
    latency_ms: int | None = None
    source: str = "live"  # "live" | "replay"


class Provider(Protocol):
    kind: str

    def complete(self, req: LLMRequest) -> LLMResponse: ...

    def summary(self) -> dict[str, Any]: ...


class ReplayProvider:
    kind = "replay"

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.records: dict[str, dict[str, Any]] = {}
        self.synthetic = 0
        for row in jsonutil.read_jsonl(self.path):
            self.records[row["key"]] = row
            self.synthetic += int(bool(row.get("synthetic")))
        self.hits = 0
        self.misses = 0
        self.input_tokens = 0
        self.output_tokens = 0

    def complete(self, req: LLMRequest) -> LLMResponse:
        row = self.records.get(req.key())
        if row is None:
            self.misses += 1
            raise ProviderError(f"no recorded response for request {req.key()[:12]} in {self.path.name}")
        self.hits += 1
        r = row["response"]
        self.input_tokens += int(r.get("input_tokens", 0))
        self.output_tokens += int(r.get("output_tokens", 0))
        return LLMResponse(
            text=r["text"],
            input_tokens=int(r.get("input_tokens", 0)),
            output_tokens=int(r.get("output_tokens", 0)),
            model=r.get("model", req.model),
            stop_reason=r.get("stop_reason"),
            latency_ms=r.get("latency_ms"),
            source="replay",
        )

    def fingerprint(self) -> str:
        return jsonutil.sha256_file(self.path)

    def summary(self) -> dict[str, Any]:
        return {
            "provider": self.kind,
            "file": self.path.name,
            "records": len(self.records),
            "synthetic_records": self.synthetic,
            "hits": self.hits,
            "misses": self.misses,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
        }


def record_row(req: LLMRequest, resp: LLMResponse, *, synthetic: bool = False, note: str | None = None) -> dict[str, Any]:
    row: dict[str, Any] = {
        "key": req.key(),
        "request": {"model": req.model, "params": req.params, "replicate_id": req.replicate_id, "max_tokens": req.max_tokens,
                    "prompt_sha256": jsonutil.sha256_bytes((req.system + "\0" + req.prompt).encode())},
        "response": {"text": resp.text, "input_tokens": resp.input_tokens, "output_tokens": resp.output_tokens,
                     "model": resp.model, "stop_reason": resp.stop_reason, "latency_ms": resp.latency_ms},
    }
    if synthetic:
        row["synthetic"] = True
    if note:
        row["note"] = note
    return row


class AnthropicProvider:
    """Messages API via the official SDK. ``client`` may be injected (tests use a loopback stub server)."""

    kind = "anthropic"

    def __init__(self, budget: Budget, cache_path: str | Path, *, client: Any = None, fallbacks: str | None = None) -> None:
        self.budget = budget
        self.cache_path = Path(cache_path)
        self.fallbacks = fallbacks
        if client is None:
            try:
                import anthropic
            except ImportError as exc:  # pragma: no cover - depends on install
                raise ProviderError("the `anthropic` SDK is not installed; run `uv sync --extra llm`") from exc
            client = anthropic.Anthropic()
        self.client = client
        self.refusals = 0
        self.served_by_other_model = 0

    def complete(self, req: LLMRequest) -> LLMResponse:
        self.budget.check(req.system + req.prompt, req.max_tokens)
        kwargs: dict[str, Any] = {
            "model": req.model,
            "max_tokens": req.max_tokens,
            "system": req.system,
            "messages": [{"role": "user", "content": req.prompt}],
        }
        if req.params.get("effort"):
            kwargs["output_config"] = {"effort": req.params["effort"]}
        t0 = time.monotonic()
        if self.fallbacks:
            msg = self.client.beta.messages.create(betas=["server-side-fallback-2026-07-01"], fallbacks=self.fallbacks, **kwargs)
        else:
            msg = self.client.messages.create(**kwargs)
        latency = int((time.monotonic() - t0) * 1000)
        usage = msg.usage
        tin, tout = int(usage.input_tokens or 0), int(usage.output_tokens or 0)
        self.budget.record(tin, tout)
        text = "".join(getattr(b, "text", "") for b in msg.content if getattr(b, "type", None) == "text")
        resp = LLMResponse(text=text, input_tokens=tin, output_tokens=tout, model=msg.model, stop_reason=msg.stop_reason, latency_ms=latency)
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.cache_path, "a", encoding="utf-8") as fh:
            fh.write(jsonutil.dumps(record_row(req, resp)) + "\n")
        if msg.stop_reason == "refusal":
            self.refusals += 1
            raise ProviderError("model declined the request (stop_reason=refusal)")
        if msg.model != req.model:
            # A fallback model answered; its output would not measure the configured model.
            self.served_by_other_model += 1
            raise ProviderError(f"response served by {msg.model}, not {req.model}")
        return resp

    def summary(self) -> dict[str, Any]:
        return {"provider": self.kind, "budget": self.budget.summary(), "refusals": self.refusals, "served_by_other_model": self.served_by_other_model}


def make_provider(cfg: dict[str, Any]) -> Provider:
    """Build the provider named in a mapper config (``provider: replay | anthropic``)."""
    kind = cfg.get("provider", "replay")
    if kind == "replay":
        if not cfg.get("fixtures"):
            raise ValueError("replay provider needs `fixtures` (a JSONL of recorded responses)")
        return ReplayProvider(cfg["fixtures"])
    if kind == "anthropic":
        if os.environ.get(LIVE_ENV) != "1":
            raise ProviderError(f"live LLM calls are opt-in: set {LIVE_ENV}=1 (and budget caps) to enable provider `anthropic`")
        budget = Budget.from_config(cfg.get("budget"), cfg.get("prices"))
        if not cfg.get("cache"):
            raise ValueError("live provider needs `cache` (JSONL path where responses are recorded)")
        return AnthropicProvider(budget, cfg["cache"], fallbacks=cfg.get("fallbacks"))
    raise ValueError(f"unknown provider {kind!r}")
