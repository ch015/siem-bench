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
            if "response" not in row:
                continue  # failed live attempts are kept in caches for the spend ledger only
            self.records.setdefault(row["key"], row)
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


class LiveCallFailed(RuntimeError):
    """A live call failed after its retries (or with a non-retryable API error). Stops the run."""


class AnthropicProvider:
    """Messages API via the official SDK. ``client`` may be injected (tests use a loopback stub server).

    Review m2:
    * the SDK client is built with ``max_retries=0``; this class retries itself
      (``retries``, default 2) and every attempt is checked against and counted in
      the budget, so no HTTP request escapes the caps;
    * SDK errors become ``LiveCallFailed`` (the runner then writes the budget summary);
    * the cache file is read first (read-through): a request already answered is not paid again;
    * the budget starts from the usage already in the cache file (cumulative ledger),
      and an optional ``TotalBudget`` caps all live mappers of a run together.
    """

    kind = "anthropic"
    RETRYABLE_STATUS = {408, 409, 429, 500, 502, 503, 504, 529}

    def __init__(self, budget: Budget, cache_path: str | Path, *, client: Any = None, fallbacks: str | None = None,
                 retries: int = 2, backoff_s: float = 1.0, total: Any = None, read_cache: bool = True) -> None:
        self.budget = budget
        self.total = total
        self.cache_path = Path(cache_path)
        self.fallbacks = fallbacks
        self.retries = int(retries)
        self.backoff_s = float(backoff_s)
        self.read_cache = read_cache
        if client is None:
            try:
                import anthropic
            except ImportError as exc:  # pragma: no cover - depends on install
                raise ProviderError("the `anthropic` SDK is not installed; run `uv sync --extra llm`") from exc
            client = anthropic.Anthropic(max_retries=0)
        self.client = client
        self.refusals = 0
        self.served_by_other_model = 0
        self.failed_attempts = 0
        self.cache_hits = 0
        self.cached: dict[str, dict[str, Any]] = {}
        prior_calls = 0
        if self.cache_path.exists():
            for row in jsonutil.read_jsonl(self.cache_path):
                prior_calls += 1
                r = row.get("response")
                if r is None:
                    self.budget.record(0, 0)  # failed attempt from an earlier run
                    continue
                self.budget.record(int(r.get("input_tokens", 0)), int(r.get("output_tokens", 0)))
                self.cached.setdefault(row["key"], row)
        self.prior = {"calls": prior_calls, "usd": round(self.budget.usd, 6)}

    def _append(self, row: dict[str, Any]) -> None:
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.cache_path, "a", encoding="utf-8") as fh:
            fh.write(jsonutil.dumps(row) + "\n")

    def _retryable(self, exc: Exception) -> bool:
        import anthropic

        if isinstance(exc, (anthropic.APIConnectionError, anthropic.APITimeoutError)):
            return True
        return isinstance(exc, anthropic.APIStatusError) and exc.status_code in self.RETRYABLE_STATUS

    def complete(self, req: LLMRequest) -> LLMResponse:
        key = req.key()
        if self.read_cache and key in self.cached:
            self.cache_hits += 1
            r = self.cached[key]["response"]
            resp = LLMResponse(text=r["text"], input_tokens=int(r.get("input_tokens", 0)), output_tokens=int(r.get("output_tokens", 0)),
                               model=r.get("model", req.model), stop_reason=r.get("stop_reason"), latency_ms=r.get("latency_ms"), source="cache")
            return self._accept(req, resp)
        kwargs: dict[str, Any] = {
            "model": req.model,
            "max_tokens": req.max_tokens,
            "system": req.system,
            "messages": [{"role": "user", "content": req.prompt}],
        }
        if req.params.get("effort"):
            kwargs["output_config"] = {"effort": req.params["effort"]}
        last: Exception | None = None
        for attempt in range(self.retries + 1):
            text = req.system + req.prompt
            self.budget.check(text, req.max_tokens)
            if self.total is not None:
                self.total.check(self.budget.cost(self.budget.estimate_input(text), req.max_tokens))
            t0 = time.monotonic()
            try:
                if self.fallbacks:
                    msg = self.client.beta.messages.create(betas=["server-side-fallback-2026-07-01"], fallbacks=self.fallbacks, **kwargs)
                else:
                    msg = self.client.messages.create(**kwargs)
            except Exception as exc:  # noqa: BLE001 - classified below
                self.failed_attempts += 1
                self.budget.record(0, 0)
                self._append({"key": key, "attempt_failed": True, "error": f"{type(exc).__name__}"[:80], "attempt": attempt})
                last = exc
                if not self._retryable(exc):
                    raise LiveCallFailed(f"{type(exc).__name__} (not retryable)") from exc
                if attempt < self.retries and self.backoff_s:
                    time.sleep(self.backoff_s * (2**attempt))
                continue
            latency = int((time.monotonic() - t0) * 1000)
            tin, tout = int(msg.usage.input_tokens or 0), int(msg.usage.output_tokens or 0)
            self.budget.record(tin, tout)
            if self.total is not None:
                self.total.record(self.budget.cost(tin, tout))
            text_out = "".join(getattr(b, "text", "") for b in msg.content if getattr(b, "type", None) == "text")
            resp = LLMResponse(text=text_out, input_tokens=tin, output_tokens=tout, model=msg.model, stop_reason=msg.stop_reason, latency_ms=latency)
            row = record_row(req, resp)
            self._append(row)
            self.cached.setdefault(key, row)
            return self._accept(req, resp)
        raise LiveCallFailed(f"{type(last).__name__} after {self.retries + 1} attempt(s)") from last

    def _accept(self, req: LLMRequest, resp: LLMResponse) -> LLMResponse:
        if resp.stop_reason == "refusal":
            self.refusals += 1
            raise ProviderError("model declined the request (stop_reason=refusal)")
        if resp.model != req.model:
            # A fallback model answered; its output would not measure the configured model.
            self.served_by_other_model += 1
            raise ProviderError(f"response served by {resp.model}, not {req.model}")
        return resp

    def summary(self) -> dict[str, Any]:
        return {"provider": self.kind, "budget": self.budget.summary(), "prior_from_cache": self.prior, "cache_hits": self.cache_hits,
                "failed_attempts": self.failed_attempts, "refusals": self.refusals, "served_by_other_model": self.served_by_other_model}


def make_provider(cfg: dict[str, Any], total: Any = None) -> Provider:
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
        return AnthropicProvider(budget, cfg["cache"], fallbacks=cfg.get("fallbacks"), retries=int(cfg.get("retries", 2)),
                                 backoff_s=float(cfg.get("backoff_s", 1.0)), total=total if total is not None else cfg.get("_total"),
                                 read_cache=bool(cfg.get("read_cache", True)))
    raise ValueError(f"unknown provider {kind!r}")
