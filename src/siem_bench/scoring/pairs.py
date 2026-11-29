"""Flatten OCSF objects into (path, value) pairs and normalize values (DESIGN.md §6.1)."""

from __future__ import annotations

from collections import Counter
from typing import Any

# Paths excluded from Field F1: classification has its own metrics, metadata
# and free-form containers are scored elsewhere (DESIGN.md §6.1, §6.2).
EXCLUDED_ROOTS = ("metadata", "unmapped", "raw_data", "message", "class_uid", "category_uid", "activity_id", "type_uid")
# Windows paths compare case-insensitively.
CASE_INSENSITIVE_SUFFIXES = ("file.path", "file.name", "parent_folder", "reg_value.path", "reg_key.path", "working_directory")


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


def norm_value(path: str, value: Any) -> Any:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value
    s = str(value).strip()
    if path.replace("[]", "").endswith(CASE_INSENSITIVE_SUFFIXES):
        s = s.lower()
    return s


def is_scored_path(path: str, unscored: frozenset[str] | set[str] = frozenset()) -> bool:
    root = path.split(".", 1)[0].replace("[]", "")
    if root in EXCLUDED_ROOTS:
        return False
    return path.replace("[]", "") not in unscored


def scored_pairs(obj: dict[str, Any] | None, unscored: frozenset[str] | set[str] = frozenset()) -> Counter:
    if not obj:
        return Counter()
    return Counter((p, norm_value(p, v)) for p, v in flatten(obj) if is_scored_path(p, unscored))
