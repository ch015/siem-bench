"""Mapper interface and registry.

A mapper returns an OCSF dict, ``None`` when it does not handle the event
type, or raises ``MapperError`` for a failed conversion (counted as a
parse/conversion failure). LLM mappers (v0.3) will implement the same
interface; they are not part of v0.1.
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
    from siem_bench.mappers.rule_ref import RuleRefMapper
    from siem_bench.mappers.unmapped_baseline import UnmappedBaselineMapper

    return {RuleRefMapper.name: RuleRefMapper, UnmappedBaselineMapper.name: UnmappedBaselineMapper}


def mapper_names() -> list[str]:
    return sorted(_registry())


def get_mapper(name: str) -> Mapper:
    try:
        return _registry()[name]()
    except KeyError as exc:
        raise ValueError(f"unknown mapper {name!r}; available: {mapper_names()}") from exc
