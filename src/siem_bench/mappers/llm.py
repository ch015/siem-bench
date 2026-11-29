"""LLM mappers (DESIGN.md §7.2; v0.3 plan, interface and offline path built in v0.2).

* ``llm-direct``: one call per event; the model returns the OCSF JSON.
* ``llm-spec-author``: one call per event type; the model writes a mapping
  spec in the rule-ref DSL from a few *dev* sample records, and the
  deterministic engine applies it to every event of that type.

Both take ``hint: true|false`` (class hint, §7.3). The class for the hint
comes from the rule-ref mapping of the type key (the same knowledge
rule-ref has), not from G1.

What runs where: tests and the sample use ``provider: replay`` with
synthetic recorded responses (``examples/llm/``, written by
``scripts/make_mock_llm_fixtures.py``; they are NOT model outputs). A real
model is used only with ``provider: anthropic`` under the opt-in rules in
``siem_bench.llm.providers``. No real model result exists in v0.2.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import yaml

from siem_bench import __version__, jsonutil
from siem_bench.adapters import otrf
from siem_bench.llm import prompts
from siem_bench.llm.budget import BudgetExceeded
from siem_bench.llm.providers import LiveCallFailed, LLMRequest, ProviderError, make_provider
from siem_bench.mapping import engine, transforms
from siem_bench.mappers.base import MapperError
from siem_bench.ocsf import load_schema

DEFAULT_MAX_TOKENS = {"llm-direct": 4096, "llm-spec-author": 8192}


def _hint_classes() -> dict[str, int]:
    from siem_bench.mappers.rule_ref import RuleRefMapper

    rr = RuleRefMapper()
    return {k: d.class_uid for k, d in rr._docs.items()}  # noqa: SLF001 - same package family


class _LLMBase:
    kind = ""

    def __init__(self, cfg: dict[str, Any]) -> None:
        self.cfg = dict(cfg)
        self.name = cfg.get("id") or cfg["name"]
        self.model = cfg.get("model", "mock-model")
        self.hint = bool(cfg.get("hint", True))
        self.params = dict(cfg.get("params") or {})
        self.replicate_id = int(cfg.get("replicate_id", 0))
        self.max_tokens = int(cfg.get("max_tokens", DEFAULT_MAX_TOKENS[self.kind]))
        self.schema = load_schema(cfg.get("ocsf_config", "C1"))
        self.provider = make_provider(cfg)
        self.hints = _hint_classes()
        self.description = f"{self.kind} ({'hint' if self.hint else 'no-hint'}) model={self.model} provider={self.provider.kind}"
        self.failures: dict[str, int] = {}

    def _fail(self, reason: str) -> MapperError:
        self.failures[reason] = self.failures.get(reason, 0) + 1
        return MapperError(reason)

    def _call(self, system: str, prompt: str) -> str:
        req = LLMRequest(
            model=self.model, system=system, prompt=prompt, max_tokens=self.max_tokens,
            params={"prompt_version": prompts.PROMPT_VERSION, "mapper": self.kind, **self.params},
            replicate_id=self.replicate_id,
        )
        try:
            resp = self.provider.complete(req)
        except (BudgetExceeded, LiveCallFailed):
            raise  # stops the run (the runner records the spend)
        except ProviderError as exc:
            raise self._fail(f"provider: {str(exc).split(' for request')[0][:80]}") from exc
        if resp.stop_reason == "max_tokens":
            raise self._fail("truncated (max_tokens)")
        return resp.text

    def fingerprint(self) -> str:
        h = hashlib.sha256()
        for part in (f"siem-bench {__version__}", Path(__file__).read_text(encoding="utf-8"), prompts.PROMPT_VERSION,
                     Path(prompts.__file__).read_text(encoding="utf-8"), jsonutil.dumps(self.cfg_for_fingerprint())):
            h.update(part.encode() + b"\0")
        fp = getattr(self.provider, "fingerprint", None)
        if fp:
            h.update(fp().encode())
        return h.hexdigest()

    def cfg_for_fingerprint(self) -> dict[str, Any]:
        keep = ("name", "id", "provider", "model", "hint", "params", "replicate_id", "max_tokens", "samples_per_type")
        return {k: self.cfg[k] for k in keep if k in self.cfg}

    def usage(self) -> dict[str, Any]:
        return {**self.provider.summary(), "failures": dict(sorted(self.failures.items()))}


class LLMDirectMapper(_LLMBase):
    kind = "llm-direct"

    def map(self, event: dict[str, Any]) -> dict[str, Any] | None:
        hint = self.hints.get(event.get("type_key", ""))
        if self.hint and hint is None:
            return None
        text = self._call(prompts.DIRECT_SYSTEM, prompts.direct_prompt(event, self.schema, hint if self.hint else None))
        try:
            obj = json.loads(prompts.extract_block(text, "json"))
        except json.JSONDecodeError as exc:
            raise self._fail("invalid JSON") from exc
        if not isinstance(obj, dict):
            raise self._fail("JSON is not an object")
        return obj


class LLMSpecAuthorMapper(_LLMBase):
    kind = "llm-spec-author"

    def __init__(self, cfg: dict[str, Any]) -> None:
        super().__init__(cfg)
        self.k = int(cfg.get("samples_per_type", 3))
        self.samples: dict[str, list[dict[str, Any]]] = {}
        for p in cfg.get("samples") or []:
            for ev in otrf.iter_jsonl(p, Path(p).stem):
                self.samples.setdefault(ev["type_key"], []).append(ev)
        self.docs: dict[str, engine.MappingDoc | None] = {}
        self.spec_stats: dict[str, dict[str, Any]] = {}

    def _author(self, type_key: str) -> engine.MappingDoc | None:
        pool = sorted(self.samples.get(type_key, []), key=lambda e: hashlib.sha256(e["uid"].encode()).hexdigest())[: self.k]
        if not pool:
            self.spec_stats[type_key] = {"status": "no_samples"}
            return None
        hint = self.hints.get(type_key) if self.hint else None
        text = self._call(prompts.SPEC_SYSTEM, prompts.spec_prompt(type_key, pool, self.schema, hint, list(transforms.TRANSFORMS)))
        try:
            raw = yaml.safe_load(prompts.extract_block(text, "yaml"))
            if not isinstance(raw, dict):
                raise ValueError("not a mapping")
            raw["type_key"] = type_key
            raw.pop("include", None)  # the model cannot include repository files
            doc = engine.parse_doc(raw)
        except (yaml.YAMLError, ValueError, KeyError, TypeError) as exc:
            self.spec_stats[type_key] = {"status": "unparseable", "error": str(exc)[:120]}
            return None
        if self.schema.class_by_uid(doc.class_uid) is None:
            self.spec_stats[type_key] = {"status": "unknown_class", "class_uid": doc.class_uid}
            return None
        kept, dropped = [], []
        for r in doc.rules:
            bad = self.schema.resolve(doc.class_uid, r.to) is None or (r.transform and r.transform not in transforms.TRANSFORMS)
            (dropped if bad else kept).append(r)
        doc.rules = kept
        doc.const = {k: v for k, v in doc.const.items() if self.schema.resolve(doc.class_uid, k) is not None}
        self.spec_stats[type_key] = {"status": "ok", "rules": len(kept), "rules_dropped_invalid": len(dropped), "samples": len(pool)}
        return doc

    def map(self, event: dict[str, Any]) -> dict[str, Any] | None:
        t = event.get("type_key", "")
        if self.hint and t not in self.hints:
            return None
        if t not in self.docs:
            try:
                self.docs[t] = self._author(t)
            except MapperError:
                self.docs[t] = None  # one authoring call per type, even when it fails
                self.spec_stats.setdefault(t, {"status": "call_failed"})
                raise
        doc = self.docs[t]
        if doc is None:
            raise self._fail(f"no usable spec for {t}")
        out, _ = engine.apply_doc(doc, event)
        return out

    def usage(self) -> dict[str, Any]:
        return {**super().usage(), "specs": dict(sorted(self.spec_stats.items()))}
