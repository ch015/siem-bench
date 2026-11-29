"""Rule-based reference mapper (``rule-ref``).

Design stance, chosen before scoring and kept deliberately plain: map the
fields a detection engineer reaches for first, keep values as reported
(user strings are not split into name/domain, hashes are not parsed),
put parent-process data under ``process.parent_process`` and do not keep
unmapped fields. It is a baseline, not a production mapper.

Limitation (DESIGN.md §11): the same author wrote these mappings and the
G1 specs in the same session. They share the mapping engine and transform
library, so shared bugs would not show up as differences.
"""

from __future__ import annotations

from importlib import resources
from pathlib import Path
from typing import Any

from siem_bench import __version__, jsonutil
from siem_bench.mapping import engine


class RuleRefMapper:
    name = "rule-ref"
    description = "Declarative rule-based reference mapper (v0.1)"

    def __init__(self) -> None:
        base = Path(str(resources.files("siem_bench.mappers.rule_ref").joinpath("mappings")))
        self._docs: dict[str, engine.MappingDoc] = {}
        h = [f"siem-bench {__version__}", Path(__file__).read_text(encoding="utf-8")]
        for p in sorted(base.glob("*.yaml")):
            h.append(f"{p.name}\n{p.read_text(encoding='utf-8')}")
        self._fingerprint = jsonutil.sha256_bytes("\n\0".join(h).encode())
        for p in sorted(base.glob("*.yaml")):
            if p.name.startswith("_"):
                continue
            doc = engine.parse_doc(engine.load_yaml(p))
            self._docs[doc.type_key] = doc

    def fingerprint(self) -> str:
        return self._fingerprint

    @property
    def type_keys(self) -> list[str]:
        return sorted(self._docs)

    def map(self, event: dict[str, Any]) -> dict[str, Any] | None:
        doc = self._docs.get(event.get("type_key", ""))
        if doc is None:
            return None
        out, _ = engine.apply_doc(doc, event)
        return out
