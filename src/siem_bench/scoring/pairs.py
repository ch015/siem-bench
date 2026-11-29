"""Flatten OCSF objects into (path, value) pairs and normalize values (DESIGN.md §6.1).

Values are compared after conversion to the schema type of their path
(DESIGN.md §6.1: "convert to the schema type, otherwise wrong"). Each
normalized value is a tagged tuple, so ``True`` never equals ``1`` and
``"443"`` equals ``443`` only where the schema says the attribute is an
integer. Unconvertible values get the tag ``"x"`` and match nothing but an
identical unconvertible value.
"""

from __future__ import annotations

import re
from collections import Counter
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from siem_bench.ocsf.schema import OcsfSchema

# Paths excluded from Field F1: classification has its own metrics, metadata
# and free-form containers are scored elsewhere (DESIGN.md §6.1, §6.2).
EXCLUDED_ROOTS = ("metadata", "unmapped", "raw_data", "message", "class_uid", "category_uid", "activity_id", "type_uid")
# Windows paths compare case-insensitively.
CASE_INSENSITIVE_SUFFIXES = ("file.path", "file.name", "parent_folder", "reg_value.path", "reg_key.path", "working_directory")
_INT_RE = re.compile(r"^[+-]?\d+$")
_FLOAT_RE = re.compile(r"^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$")

Typed = tuple[str, Any]


def base_path(path: str) -> str:
    return path.replace("[]", "")


def flatten(obj: Any, prefix: str = "") -> list[tuple[str, Any]]:
    out: list[tuple[str, Any]] = []
    if isinstance(obj, dict):
        for k in sorted(obj):
            out.extend(flatten(obj[k], f"{prefix}.{k}" if prefix else k))
    elif isinstance(obj, list):
        for item in obj:
            out.extend(flatten(item, prefix + "[]"))
    elif obj is not None:
        out.append((prefix, obj))
    return out


def _string(path: str, s: str) -> Typed:
    s = s.strip()
    if base_path(path).endswith(CASE_INSENSITIVE_SUFFIXES):
        s = s.lower()
    return ("s", s)


def _untyped(path: str, value: Any) -> Typed:
    if isinstance(value, bool):
        return ("b", value)
    if isinstance(value, int):
        return ("i", value)
    if isinstance(value, float):
        return ("i", int(value)) if value.is_integer() else ("f", value)
    return _string(path, str(value))


def norm_value(path: str, value: Any, base_type: str | None = None) -> Typed:
    """Normalize a value to a tagged tuple, converting to ``base_type`` when known."""
    if base_type in ("integer_t", "long_t"):
        if isinstance(value, bool):
            return ("x", f"bool:{value}")
        if isinstance(value, int):
            return ("i", value)
        if isinstance(value, float) and value.is_integer():
            return ("i", int(value))
        if isinstance(value, str) and _INT_RE.match(value.strip()):
            return ("i", int(value.strip()))
        return ("x", repr(value))
    if base_type == "float_t":
        if isinstance(value, bool):
            return ("x", f"bool:{value}")
        if isinstance(value, (int, float)):
            return ("f", float(value))
        if isinstance(value, str) and _FLOAT_RE.match(value.strip()):
            return ("f", float(value.strip()))
        return ("x", repr(value))
    if base_type == "boolean_t":
        if isinstance(value, bool):
            return ("b", value)
        if isinstance(value, str) and value.strip().lower() in ("true", "false"):
            return ("b", value.strip().lower() == "true")
        return ("x", repr(value))
    if base_type in ("string_t", "bytestring_t"):
        if isinstance(value, bool):
            return ("x", f"bool:{value}")
        if isinstance(value, (int, float)):
            return _string(path, str(value))
        return _string(path, str(value))
    return _untyped(path, value)


class Normalizer:
    """Normalizes pairs of one OCSF event using the schema types of its class."""

    def __init__(self, schema: OcsfSchema | None, class_uid: Any) -> None:
        self.schema = schema
        self.class_uid = class_uid if isinstance(class_uid, int) and not isinstance(class_uid, bool) else -1
        self._cache: dict[str, str | None] = {}

    def base_type(self, path: str) -> str | None:
        if self.schema is None:
            return None
        bp = base_path(path)
        if bp not in self._cache:
            attr = self.schema.resolve(self.class_uid, bp)
            self._cache[bp] = None if attr is None or self.schema.is_free_form(attr) else self.schema.base_type(attr.get("type"))
        return self._cache[bp]

    def norm(self, path: str, value: Any) -> Typed:
        return norm_value(path, value, self.base_type(path))


def is_scored_path(path: str, unscored: frozenset[str] | set[str] = frozenset()) -> bool:
    root = base_path(path.split(".", 1)[0])
    if root in EXCLUDED_ROOTS:
        return False
    return base_path(path) not in unscored


def scored_pairs(
    obj: dict[str, Any] | None,
    unscored: frozenset[str] | set[str] = frozenset(),
    schema: OcsfSchema | None = None,
) -> Counter:
    if not obj:
        return Counter()
    n = Normalizer(schema, obj.get("class_uid"))
    return Counter((p, n.norm(p, v)) for p, v in flatten(obj) if is_scored_path(p, unscored))
