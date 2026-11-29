"""Mapper interface and registry.

A mapper returns an OCSF dict, ``None`` when it does not handle the event
type, or raises ``MapperError`` for a failed conversion (counted as a
parse/conversion failure). LLM mappers (v0.3) will implement the same
interface (``siem_bench.mappers.llm``).
"""

from __future__ import annotations

from typing import Any, Protocol


class MapperError(Exception):
    pass


class Mapper(Protocol):
    name: str
    description: str

    def map(self, event: dict[str, Any]) -> dict[str, Any] | None: ...

    def fingerprint(self) -> str:
        """SHA-256 identifying the mapper's code/mapping content (recorded in reports)."""
        ...


def _registry() -> dict[str, type]:
    from siem_bench.mappers.llm import LLMDirectMapper, LLMSpecAuthorMapper
    from siem_bench.mappers.rule_ref import RuleRefMapper
    from siem_bench.mappers.unmapped_baseline import UnmappedBaselineMapper

    return {
        RuleRefMapper.name: RuleRefMapper,
        UnmappedBaselineMapper.name: UnmappedBaselineMapper,
        LLMDirectMapper.kind: LLMDirectMapper,
        LLMSpecAuthorMapper.kind: LLMSpecAuthorMapper,
    }


CONFIGURED = {"llm-direct", "llm-spec-author"}


def mapper_names() -> list[str]:
    return sorted(_registry())


def get_mapper(spec: str | dict[str, Any]) -> Mapper:
    """``spec`` is a mapper name, or a dict with ``name`` plus that mapper's settings (LLM mappers)."""
    name = spec if isinstance(spec, str) else spec["name"]
    try:
        cls = _registry()[name]
    except KeyError as exc:
        raise ValueError(f"unknown mapper {name!r}; available: {mapper_names()}") from exc
    if name in CONFIGURED:
        if isinstance(spec, str):
            raise ValueError(f"mapper {name!r} needs a settings block (provider, model, ...)")
        return cls(spec)
    return cls()
