"""Shared declarative mapping engine.

A mapping document (YAML) looks like::

    type_key: sysmon:1
    class_uid: 1007
    activity_id: 1
    include: [_windows_system.yaml]      # optional, merged first
    const: {category_uid: 1, metadata.profiles: [host]}
    const_if_parent: {actor.process.file.type_id: 1}   # set only if actor.process.file exists
    map:
      - {src: EventData.Image, to: process.file.path}
      - {src: [EventData.UtcTime, System.TimeCreated], to: time, transform: epoch_ms}
      - {src: System.Level, to: severity_id, transform: win_level_severity_id, default: 1}
      - {src: EventData.EventType, to: activity_id, values: {CreateKey: 1, DeleteKey: 4}}

``src`` may be a list: the first non-empty source wins (fallback).
``values`` is a lookup table applied to the (trimmed, case-insensitive)
source value instead of a transform; ``"*"`` is the entry for any other
value, and without it an unknown value leaves the target unset. A rule may
set ``activity_id``; ``type_uid`` always follows the final ``activity_id``.
The gold
spec format (siem_bench.gold.spec) extends this with judgments, tiers and
alternatives; rule-based mappers use the plain form.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from siem_bench.mapping import transforms


@dataclass(frozen=True)
class MapRule:
    src: tuple[str, ...]
    to: str
    transform: str | None = None
    alt: tuple[str, ...] = ()
    tier: int = 3
    default: Any = None
    values: tuple[tuple[str, Any], ...] = ()

    def lookup(self, raw: Any) -> Any:
        table = {k.lower(): v for k, v in self.values}
        key = str(raw).strip().lower()
        return copy.deepcopy(table.get(key, table.get("*")))


@dataclass
class MappingDoc:
    type_key: str
    class_uid: int
    activity_id: int
    const: dict[str, Any] = field(default_factory=dict)
    const_if_parent: dict[str, Any] = field(default_factory=dict)
    rules: list[MapRule] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Assignment:
    """One value written by the engine; used for loss accounting."""

    src: str
    to: str
    value: Any


def _as_tuple(v: Any) -> tuple[str, ...]:
    if v is None:
        return ()
    return tuple(v) if isinstance(v, list) else (v,)


def load_yaml(path: Path) -> dict[str, Any]:
    with open(path, encoding="utf-8") as fh:
        doc = yaml.safe_load(fh) or {}
    for inc in doc.get("include", []) or []:
        base = load_yaml(path.parent / inc)
        merged = copy.deepcopy(base)
        for key, value in doc.items():
            if key == "include":
                continue
            if isinstance(value, list) and isinstance(merged.get(key), list):
                merged[key] = merged[key] + value
            elif isinstance(value, dict) and isinstance(merged.get(key), dict):
                merged[key] = {**merged[key], **value}
            else:
                merged[key] = value
        doc = merged
    return doc


def parse_rules(entries: list[dict[str, Any]] | None) -> list[MapRule]:
    rules = []
    for e in entries or []:
        rules.append(
            MapRule(
                src=_as_tuple(e["src"]),
                to=e["to"],
                transform=e.get("transform"),
                alt=_as_tuple(e.get("alt")),
                tier=int(e.get("tier", 3)),
                default=e.get("default"),
                values=tuple((str(k), v) for k, v in (e.get("values") or {}).items()),
            )
        )
    return rules


def parse_doc(doc: dict[str, Any]) -> MappingDoc:
    return MappingDoc(
        type_key=doc["type_key"],
        class_uid=int(doc["class_uid"]),
        activity_id=int(doc["activity_id"]),
        const=dict(doc.get("const") or {}),
        const_if_parent=dict(doc.get("const_if_parent") or {}),
        rules=parse_rules(doc.get("map")),
        raw=doc,
    )


def get_field(event: dict[str, Any], dotted: str) -> Any:
    section, _, key = dotted.partition(".")
    return event.get(section, {}).get(key)


def set_path(obj: dict[str, Any], dotted: str, value: Any) -> None:
    parts = dotted.split(".")
    cur = obj
    for p in parts[:-1]:
        nxt = cur.get(p)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[p] = nxt
        cur = nxt
    cur[parts[-1]] = value


def apply_doc(doc: MappingDoc, event: dict[str, Any]) -> tuple[dict[str, Any], list[Assignment]]:
    """Apply a mapping document to a G0 event. Returns (OCSF event, assignments)."""
    out: dict[str, Any] = {}
    set_path(out, "class_uid", doc.class_uid)
    set_path(out, "activity_id", doc.activity_id)
    set_path(out, "type_uid", doc.class_uid * 100 + doc.activity_id)
    for path, value in sorted(doc.const.items()):
        set_path(out, path, copy.deepcopy(value))
    assignments: list[Assignment] = []
    for rule in doc.rules:
        for src in rule.src:
            raw = get_field(event, src)
            if transforms.is_empty(raw):
                continue
            value = rule.lookup(raw) if rule.values else transforms.apply(rule.transform, raw)
            if value is None:
                continue
            set_path(out, rule.to, value)
            assignments.append(Assignment(src=src, to=rule.to, value=value))
            break
        else:
            # No source gave a value: apply the rule's default. It is not an
            # assignment from a source field, so loss accounting ignores it.
            if rule.default is not None:
                set_path(out, rule.to, copy.deepcopy(rule.default))
    for path, value in sorted(doc.const_if_parent.items()):
        if has_object(out, path.rsplit(".", 1)[0]):
            set_path(out, path, copy.deepcopy(value))
    if isinstance(out.get("activity_id"), int) and out["activity_id"] != doc.activity_id:
        out["type_uid"] = doc.class_uid * 100 + out["activity_id"]
    return out, assignments


def has_object(obj: dict[str, Any], dotted: str) -> bool:
    cur: Any = obj
    for p in dotted.split("."):
        if not isinstance(cur, dict) or p not in cur:
            return False
        cur = cur[p]
    return isinstance(cur, dict)
