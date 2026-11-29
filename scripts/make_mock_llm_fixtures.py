"""Write the synthetic recorded LLM responses in examples/llm/ (offline sample and tests).

THESE ARE NOT MODEL OUTPUTS. Each "response" is produced by this script
from the rule-ref mapping with deterministic, labelled perturbations that
imitate common failure kinds (a dropped field, an invented attribute, a
wrong activity, prose around the JSON, broken JSON, an invalid path in a
spec). They exist so the LLM mapper code paths, the cache/replay format
and the scoring of LLM output can run without any API call. Every row
carries ``"synthetic": true``.

Run from the repository root:  uv run python scripts/make_mock_llm_fixtures.py
The request keys depend on the prompt templates, so re-run after changing
siem_bench/llm/prompts.py (tests fail with "no recorded response" otherwise).
"""

from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from siem_bench import jsonutil  # noqa: E402
from siem_bench.adapters import otrf  # noqa: E402
from siem_bench.llm.providers import LLMRequest, LLMResponse, record_row  # noqa: E402
from siem_bench.mappers.llm import LLMDirectMapper, LLMSpecAuthorMapper  # noqa: E402
from siem_bench.mappers.rule_ref import RuleRefMapper  # noqa: E402
from siem_bench.mapping import engine  # noqa: E402

OUT = ROOT / "examples" / "llm"
SAMPLES = sorted((ROOT / "examples" / "sample").glob("synthetic-*.jsonl"))
SPEC_SAMPLES = [ROOT / "examples" / "sample" / "synthetic-a.jsonl"]
NOTE = "synthetic fixture written by scripts/make_mock_llm_fixtures.py; not a model output"


def _h(s: str) -> int:
    return int(hashlib.sha256(s.encode()).hexdigest(), 16)


def _leaves(obj: Any, prefix: str = "") -> list[str]:
    out = []
    if isinstance(obj, dict):
        for k, v in sorted(obj.items()):
            out.extend(_leaves(v, f"{prefix}{k}."))
    else:
        out.append(prefix[:-1])
    return out


def _pop(obj: dict[str, Any], path: str) -> Any:
    parts = path.split(".")
    cur = obj
    for p in parts[:-1]:
        cur = cur[p]
    return cur.pop(parts[-1])


SKIP = {"class_uid", "activity_id", "category_uid", "type_uid", "metadata.version"}


def perturb_direct(uid: str, ocsf: dict[str, Any]) -> tuple[str, str]:
    case = _h(uid) % 6
    o = copy.deepcopy(ocsf)
    leaves = [p for p in _leaves(o) if p not in SKIP and "." in p]
    if case == 2 and leaves:
        _pop(o, leaves[_h(uid + "d") % len(leaves)])
        return json.dumps(o), "dropped one attribute"
    if case == 3 and leaves:
        p = leaves[_h(uid + "r") % len(leaves)]
        engine.set_path(o, p + "_text", _pop(o, p))
        return json.dumps(o), "renamed one attribute to a name not in OCSF"
    if case == 4:
        return "Here is the OCSF event:\n```json\n" + json.dumps(o, indent=1) + "\n```", "JSON wrapped in prose and a code fence"
    if case == 5:
        if _h(uid + "x") % 2:
            return json.dumps(o)[:-7], "truncated, invalid JSON"
        o["activity_id"] = int(o.get("activity_id", 0)) + 1
        return json.dumps(o), "wrong activity_id"
    return json.dumps(o), "same as rule-ref"


class Scripted:
    """Stands in for a provider while the mapper builds its exact requests."""

    kind = "scripted"

    def __init__(self) -> None:
        self.rows: list[dict[str, Any]] = []
        self.answer: tuple[str, str] = ("", "")

    def complete(self, req: LLMRequest) -> LLMResponse:
        text, case = self.answer
        resp = LLMResponse(text=text, input_tokens=len(req.system + req.prompt) // 4, output_tokens=len(text) // 4,
                           model=req.model, stop_reason="end_turn", latency_ms=None, source="replay")
        self.rows.append(record_row(req, resp, synthetic=True, note=f"{NOTE}; case: {case}"))
        return resp

    def summary(self) -> dict[str, Any]:
        return {}


def build(cfg: dict[str, Any], cls: type) -> Any:
    empty = OUT / ".empty.jsonl"
    empty.write_text("", encoding="utf-8")
    try:
        m = cls({**cfg, "fixtures": str(empty)})
    finally:
        empty.unlink()
    m.provider = Scripted()
    return m


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    rr = RuleRefMapper()
    events = [e for p in SAMPLES for e in otrf.iter_jsonl(p, p.stem)]

    direct = build({"name": "llm-direct", "id": "llm-direct-mock", "provider": "replay", "model": "mock-model", "hint": True}, LLMDirectMapper)
    for ev in events:
        ref = rr.map(ev)
        if ref is None:
            continue
        direct.provider.answer = perturb_direct(ev["uid"], ref)
        try:
            direct.map(ev)
        except Exception:  # noqa: BLE001 - broken JSON cases raise MapperError after recording
            pass
    jsonutil.write_jsonl(OUT / "llm-direct-mock.jsonl", direct.provider.rows)

    spec = build({"name": "llm-spec-author", "id": "llm-spec-author-mock", "provider": "replay", "model": "mock-model",
                  "hint": True, "samples": [str(p) for p in SPEC_SAMPLES]}, LLMSpecAuthorMapper)
    base = Path(str(__import__("siem_bench.mappers.rule_ref", fromlist=["x"]).__file__)).parent / "mappings"
    for p in sorted(base.glob("[!_]*.yaml")):
        doc = engine.load_yaml(p)
        doc.pop("include", None)
        rules = list(doc.get("map") or [])
        if len(rules) > 3:
            rules.pop(-1)  # omission of the last type-specific rule
        rules.append({"src": "EventData.Image", "to": "process.command"})  # invalid path, must be dropped
        doc["map"] = rules
        spec.provider.answer = ("```yaml\n" + yaml.safe_dump(doc, sort_keys=False) + "```", "rule-ref spec minus one rule plus one invalid path")
        ev = next((e for e in events if e["type_key"] == doc["type_key"]), None)
        if ev is not None:
            spec.map(ev)
    jsonutil.write_jsonl(OUT / "llm-spec-author-mock.jsonl", spec.provider.rows)
    print(f"wrote {len(direct.provider.rows)} direct and {len(spec.provider.rows)} spec rows to {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
