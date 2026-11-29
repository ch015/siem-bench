"""Access to the vendored OCSF 1.10.0 schema subset.

Configurations (DESIGN.md §3.3):

* ``C1``: core + host profile + windows extension (main configuration).
* ``C0``: core only. Attributes contributed by the host profile and classes
  from the windows extension are hidden.

The vendored file is produced by ``scripts/vendor_ocsf_schema.py``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import Any

OCSF_VERSION = "1.10.0"
SCHEMA_FILE = f"ocsf-{OCSF_VERSION}-win-host.json"
CONFIGS = ("C0", "C1")
C1_PROFILES = ("host",)

# Base data types that every derived type resolves to.
BASE_TYPES = {"string_t", "integer_t", "long_t", "float_t", "boolean_t", "json_t", "object_t", "bytestring_t"}


@dataclass(frozen=True)
class ClassDef:
    name: str
    uid: int
    caption: str | None
    attributes: dict[str, dict[str, Any]]


def _read_vendored() -> dict[str, Any]:
    text = resources.files("siem_bench.ocsf").joinpath("data", SCHEMA_FILE).read_text(encoding="utf-8")
    return json.loads(text)


class OcsfSchema:
    """Schema view for one configuration."""

    def __init__(self, data: dict[str, Any], config: str = "C1") -> None:
        if config not in CONFIGS:
            raise ValueError(f"unknown OCSF configuration {config!r}; expected one of {CONFIGS}")
        if data.get("version") != OCSF_VERSION:
            raise ValueError(f"vendored schema version {data.get('version')!r} != {OCSF_VERSION}")
        self.config = config
        self.version = data["version"]
        self.profiles: tuple[str, ...] = C1_PROFILES if config == "C1" else ()
        self._types: dict[str, dict[str, Any]] = data["types"]
        self._objects: dict[str, dict[str, Any]] = {
            name: {"caption": obj.get("caption"), "attributes": self._filter(obj["attributes"])}
            for name, obj in data["objects"].items()
            if config == "C1" or not name.startswith("win/")
        }
        self._classes: dict[str, ClassDef] = {}
        self._by_uid: dict[int, ClassDef] = {}
        for name, cls in data["classes"].items():
            if config == "C0" and name.startswith("win/"):
                continue
            cdef = ClassDef(name=name, uid=int(cls["uid"]), caption=cls.get("caption"), attributes=self._filter(cls["attributes"]))
            self._classes[name] = cdef
            self._by_uid[cdef.uid] = cdef

    def _filter(self, attrs: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
        if self.config == "C1":
            return attrs
        return {k: v for k, v in attrs.items() if not v.get("profile")}

    # ------------------------------------------------------------------ lookup
    def class_by_uid(self, uid: int) -> ClassDef | None:
        return self._by_uid.get(uid)

    def class_by_name(self, name: str) -> ClassDef | None:
        return self._classes.get(name)

    @property
    def class_uids(self) -> list[int]:
        return sorted(self._by_uid)

    def object_attributes(self, object_type: str) -> dict[str, dict[str, Any]] | None:
        obj = self._objects.get(object_type)
        return None if obj is None else obj["attributes"]

    def base_type(self, type_name: str | None) -> str | None:
        """Resolve a (possibly derived) OCSF data type to its base type."""
        seen = set()
        while type_name and type_name not in BASE_TYPES and type_name not in seen:
            seen.add(type_name)
            type_name = self._types.get(type_name, {}).get("type")
        return type_name

    def resolve(self, class_uid: int, path: str) -> dict[str, Any] | None:
        """Return the attribute definition for a dotted path (``[]`` allowed), or None.

        Paths below a free-form attribute (``unmapped``, ``json_t`` values,
        ``object`` typed attributes) resolve to that free-form attribute.
        """
        cdef = self.class_by_uid(class_uid)
        if cdef is None:
            return None
        attrs: dict[str, dict[str, Any]] | None = cdef.attributes
        attr: dict[str, Any] | None = None
        for part in path.replace("[]", "").split("."):
            if attrs is None:
                return None
            attr = attrs.get(part)
            if attr is None:
                return None
            if self.is_free_form(attr):
                return attr
            ot = attr.get("object_type")
            attrs = self.object_attributes(ot) if ot else None
        return attr

    def is_free_form(self, attr: dict[str, Any]) -> bool:
        return attr.get("object_type") == "object" or self.base_type(attr.get("type")) == "json_t"


@lru_cache(maxsize=4)
def _cached(config: str) -> OcsfSchema:
    return OcsfSchema(_read_vendored(), config)


def load_schema(config: str = "C1") -> OcsfSchema:
    """Load the vendored schema for a configuration (cached)."""
    return _cached(config)
