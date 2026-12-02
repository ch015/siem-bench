"""Prompt templates for the LLM mappers (DESIGN.md §7.2). Versioned: the version is part of every request.

The schema excerpt is generated from the vendored OCSF 1.10.0 schema
(configuration of the run): the target class's attributes with types and,
for object attributes, one level of their attributes. No gold record,
G1 spec or test-split data enters a prompt.
"""

from __future__ import annotations

from typing import Any

from siem_bench import jsonutil
from siem_bench.ocsf.schema import OcsfSchema

PROMPT_VERSION = "v0.3-1"  # v0.3: transform list gained split_ws, ip_unmap_v4

DIRECT_SYSTEM = (
    "You convert one Windows event log record into one OCSF 1.10.0 event. "
    "Use only attributes defined by the OCSF schema; put source fields that have no OCSF attribute under `unmapped`. "
    "Keep values as they appear in the record unless the schema type requires a conversion "
    "(integers for *_id and port fields, epoch milliseconds for time). "
    "Answer with the JSON object only."
)

SPEC_SYSTEM = (
    "You write a declarative mapping specification that converts one Windows event type into OCSF 1.10.0. "
    "The specification is YAML in the format shown in the instructions and is executed by a deterministic interpreter. "
    "Answer with the YAML document only."
)

SPEC_FORMAT = """Format:
type_key: <given>
class_uid: <int>
activity_id: <int>
const: {<ocsf.path>: <value>, ...}
map:
  - {src: <Section.Field> or [<fallback>, ...], to: <ocsf.path>, transform: <optional name>}
Sections: System.<field> (EVTX System), EventData.<field>, collector.<field>.
Transforms available: {transforms}.
"""


def schema_excerpt(schema: OcsfSchema, class_uid: int) -> dict[str, Any]:
    cdef = schema.class_by_uid(class_uid)
    if cdef is None:
        return {}
    out: dict[str, Any] = {"class_uid": class_uid, "class": cdef.name, "attributes": {}}
    for name, attr in sorted(cdef.attributes.items()):
        entry: dict[str, Any] = {"type": attr.get("type")}
        if attr.get("requirement") in ("required", "recommended"):
            entry["requirement"] = attr["requirement"]
        ot = attr.get("object_type")
        if ot:
            sub = schema.object_attributes(ot) or {}
            entry["object"] = {k: v.get("type") for k, v in sorted(sub.items())}
        out["attributes"][name] = entry
    return out


def _record_view(event: dict[str, Any]) -> dict[str, Any]:
    return {"System": event.get("System", {}), "EventData": event.get("EventData", {}), "collector": event.get("collector", {})}


def direct_prompt(event: dict[str, Any], schema: OcsfSchema, hint_class: int | None) -> str:
    parts = []
    if hint_class is not None:
        parts.append(f"Target OCSF class_uid: {hint_class}. Schema excerpt for that class:")
        parts.append(jsonutil.dumps(schema_excerpt(schema, hint_class)))
    else:
        parts.append("Choose the OCSF class yourself (set class_uid, activity_id, category_uid and type_uid).")
    parts.append("Record (System, EventData and collector-added fields):")
    parts.append(jsonutil.dumps(_record_view(event)))
    return "\n".join(parts)


def spec_prompt(type_key: str, samples: list[dict[str, Any]], schema: OcsfSchema, hint_class: int | None, transforms: list[str]) -> str:
    parts = [SPEC_FORMAT.replace("{transforms}", ", ".join(sorted(transforms))), f"type_key: {type_key}"]
    if hint_class is not None:
        parts.append(f"Target OCSF class_uid: {hint_class}. Schema excerpt:")
        parts.append(jsonutil.dumps(schema_excerpt(schema, hint_class)))
    parts.append(f"{len(samples)} sample record(s) of this type:")
    for s in samples:
        parts.append(jsonutil.dumps(_record_view(s)))
    return "\n".join(parts)


def extract_block(text: str, lang: str) -> str:
    """Strip a fenced code block if the model wrapped its answer in one."""
    t = text.strip()
    for fence in (f"```{lang}", "```"):
        if fence in t:
            start = t.index(fence) + len(fence)
            end = t.find("```", start)
            return t[start:end if end != -1 else None].strip()
    return t
