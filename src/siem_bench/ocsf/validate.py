"""OCSF event instance validator (DESIGN.md §8.4, method 3: own validator).

Checks: known class, required attributes (top level and inside present
objects), unknown attribute paths, data types, arrays, integer enums, and
whether attributes contributed by a profile are covered by
``metadata.profiles`` (mirrors ocsf-server ``/api/v2/validate``).

Class and object ``constraints`` (``at_least_one``, ``just_one``) are
checked only when a constraints table is passed (v0.3; ``load_constraints``).
The v0.1/v0.2 benchmark metric Schema Validity does not pass it, so its
numbers stay comparable; ``siem-bench convert`` does. The official OCSF
JSON Schemas (``ocsf.official``) are the independent cross-check.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from siem_bench.ocsf.schema import OcsfSchema


@dataclass(frozen=True, order=True)
class Issue:
    code: str
    path: str
    message: str


def _type_ok(base: str | None, value: Any) -> bool:
    if base in (None, "json_t"):
        return True
    if base in ("string_t", "bytestring_t"):
        return isinstance(value, str)
    if base in ("integer_t", "long_t"):
        return isinstance(value, int) and not isinstance(value, bool)
    if base == "float_t":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if base == "boolean_t":
        return isinstance(value, bool)
    if base == "object_t":
        return isinstance(value, dict)
    return True


CONSTRAINTS_FILE = Path(__file__).resolve().parent / "data" / "ocsf-1.10.0-constraints.json"


@lru_cache(maxsize=1)
def load_constraints() -> dict[str, dict[str, dict[str, list[str]]]]:
    """{"classes": {name: {kind: [attrs]}}, "objects": {...}} from the pinned export (scripts/vendor_ocsf_constraints.py)."""
    doc = json.loads(CONSTRAINTS_FILE.read_text(encoding="utf-8"))
    return {"classes": doc["classes"], "objects": doc["objects"]}


def _check_constraints(obj: dict, cons: dict[str, list[str]] | None, path: str, issues: list[Issue]) -> None:
    for kind, names in (cons or {}).items():
        present = [n for n in names if obj.get(n) is not None]
        where = path.rstrip(".") or "(event)"
        if kind == "at_least_one" and not present:
            issues.append(Issue("constraint_at_least_one", where, f"needs at least one of {sorted(names)}"))
        elif kind == "just_one" and len(present) != 1:
            issues.append(Issue("constraint_just_one", where, f"needs exactly one of {sorted(names)}"))


def validate_event(event: Any, schema: OcsfSchema, constraints: dict[str, Any] | None = None) -> list[Issue]:
    issues: list[Issue] = []
    if not isinstance(event, dict):
        return [Issue("not_an_object", "", "event is not a JSON object")]
    uid = event.get("class_uid")
    if not isinstance(uid, int) or isinstance(uid, bool):
        return [Issue("class_uid_missing", "class_uid", "class_uid missing or not an integer")]
    cdef = schema.class_by_uid(uid)
    if cdef is None:
        return [Issue("class_unknown", "class_uid", f"class_uid {uid} not in configuration {schema.config}")]
    declared = event.get("metadata", {}).get("profiles", []) if isinstance(event.get("metadata"), dict) else []
    declared = set(declared) if isinstance(declared, list) else set()
    for p in declared - set(schema.profiles):
        issues.append(Issue("profile_unknown", "metadata.profiles", f"profile {p!r} not available in {schema.config}"))
    if constraints is not None:
        _check_constraints(event, constraints["classes"].get(cdef.name), "", issues)
    _walk(event, cdef.attributes, "", schema, declared, issues, constraints)
    return sorted(set(issues))


def _walk(obj: dict, attrs: dict[str, dict[str, Any]], prefix: str, schema: OcsfSchema, declared: set, issues: list[Issue],
          constraints: dict[str, Any] | None = None) -> None:
    for name, attr in attrs.items():
        if attr.get("requirement") == "required" and obj.get(name) is None:
            issues.append(Issue("required_missing", prefix + name, "required attribute missing"))
    for name, value in obj.items():
        path = prefix + name
        attr = attrs.get(name)
        if attr is None:
            issues.append(Issue("unknown_attribute", path, "attribute not defined in schema"))
            continue
        prof = attr.get("profile")
        if prof and prof not in declared:
            issues.append(Issue("profile_not_declared", path, f"attribute from profile {prof!r} but metadata.profiles lacks it"))
        if value is None:
            continue
        values = value
        if attr.get("is_array"):
            if not isinstance(value, list):
                issues.append(Issue("type_mismatch", path, "expected array"))
                continue
        else:
            if isinstance(value, list):
                issues.append(Issue("type_mismatch", path, "unexpected array"))
                continue
            values = [value]
        if schema.is_free_form(attr):
            continue
        ot = attr.get("object_type")
        for v in values:
            if ot:
                if not isinstance(v, dict):
                    issues.append(Issue("type_mismatch", path, f"expected object {ot}"))
                    continue
                sub = schema.object_attributes(ot)
                if sub is None:
                    issues.append(Issue("unknown_object", path, f"object {ot} not in configuration"))
                    continue
                if constraints is not None:
                    _check_constraints(v, constraints["objects"].get(ot), path, issues)
                _walk(v, sub, path + ".", schema, declared, issues, constraints)
            else:
                base = schema.base_type(attr.get("type"))
                if not _type_ok(base, v):
                    issues.append(Issue("type_mismatch", path, f"expected {attr.get('type')}"))
                    continue
                enum = attr.get("enum")
                if enum and isinstance(v, int) and all(isinstance(e, int) for e in enum) and v not in enum:
                    issues.append(Issue("enum_invalid", path, f"value {v} not in enum"))
