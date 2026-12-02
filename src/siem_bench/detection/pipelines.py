"""Rule conversion for the four alert sets (DESIGN.md §6.4).

* ``native``: the rule with pySigma's Windows pipelines, evaluated on G0
  field names. Variants: Sysmon (``pySigma-pipeline-sysmon`` +
  ``windows_logsource_pipeline``) and Windows Security audit
  (``windows_audit_pipeline`` + ``windows_logsource_pipeline``), and (v0.3)
  ``windows_logsource_pipeline`` alone for PowerShell script blocks and the
  System log. A rule
  fires on a record when any variant whose log sources it covers fires.
* ``gold*``: the *same native conversion*, evaluated on the gold OCSF
  record through a field table built from the G1 spec of the record's
  type (Sigma field -> the OCSF path G1 assigned to that source field).
  Fields G1 judged ``unmapped`` or ``drop`` have no path: a rule can only
  use what OCSF represents (the "upper bound" of §6.4).
* ``gold`` / ``mapper``: the rule with ``pySigma-pipeline-ocsf`` (pinned
  commit), evaluated on OCSF paths of the gold or mapper record.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from sigma.pipelines.ocsf import ocsf_pipeline
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.pipelines.windows import windows_audit_pipeline, windows_logsource_pipeline
from sigma.processing.pipeline import ProcessingPipeline
from sigma.processing.transformations import FieldMappingTransformation
from sigma.rule import SigmaRule

from siem_bench.detection import evaluator as ev
from siem_bench.gold.spec import GoldSpec
from siem_bench.ocsf.schema import OcsfSchema

SYSMON_CATEGORIES = frozenset(
    {
        "process_creation", "file_change", "network_connection", "process_termination", "driver_load",
        "image_load", "create_remote_thread", "raw_access_thread", "process_access", "file_event",
        "registry_add", "registry_delete", "registry_set", "registry_rename", "registry_event",
        "create_stream_hash", "pipe_created", "wmi_event", "dns_query", "file_delete",
        "clipboard_capture", "process_tampering", "file_delete_detected", "file_block_executable",
        "file_block_shredding", "file_executable_detected", "sysmon_error", "sysmon_status",
    }
)
AUDIT_CATEGORIES = frozenset({"process_creation", "registry_event", "registry_set", "registry_add"})


@dataclass(frozen=True)
class Variant:
    name: str
    factory: Callable[[], ProcessingPipeline]
    categories: frozenset[str]
    services: frozenset[str]

    def covers(self, category: str | None, service: str | None) -> bool:
        return (category in self.categories) if category else (service in self.services)


NATIVE_VARIANTS = (
    Variant("sysmon", lambda: sysmon_pipeline() + windows_logsource_pipeline(), SYSMON_CATEGORIES, frozenset({"sysmon"})),
    Variant("security", lambda: windows_audit_pipeline() + windows_logsource_pipeline(), AUDIT_CATEGORIES, frozenset({"security"})),
    # v0.3: PowerShell script block logging and the System log (no field renaming, only the channel condition).
    Variant("windows", windows_logsource_pipeline, frozenset({"ps_script", "ps_module"}), frozenset({"system"})),
)

# Fields that carry the log source / class restriction in OCSF output.
OCSF_LOGSOURCE_FIELDS = frozenset({"type_uid", "class_uid", "class_name", "category_uid", "activity_id", "metadata.event_code"})


@dataclass
class Converted:
    ok: bool
    reason: str | None = None
    detail: str | None = None
    predicate: ev.Predicate | None = None
    trees: list[Any] = field(default_factory=list)
    fields: list[str] = field(default_factory=list)


def convert(text: str, pipeline: ProcessingPipeline | None) -> Converted:
    try:
        rule = SigmaRule.from_yaml(text)
        if pipeline is not None:
            pipeline.apply(rule)
        trees = [c.parsed for c in rule.detection.parsed_condition]
    except Exception as exc:  # noqa: BLE001 - pySigma raises many error types; all mean "not convertible"
        return Converted(ok=False, reason="pipeline_error", detail=f"{type(exc).__name__}: {exc}"[:300])
    try:
        preds = [ev.compile_tree(t) for t in trees]
    except ev.Unsupported as exc:
        return Converted(ok=False, reason="unsupported", detail=str(exc)[:300])
    fields: dict[str, None] = {}
    for t in trees:
        for f in ev.tree_fields(t):
            fields.setdefault(f, None)
    pred = preds[0] if len(preds) == 1 else (lambda acc: any(p(acc) for p in preds))
    return Converted(ok=True, predicate=pred, trees=trees, fields=list(fields))


def convert_native(text: str, category: str | None, service: str | None) -> dict[str, Converted]:
    return {v.name: convert(text, v.factory()) for v in NATIVE_VARIANTS if v.covers(category, service)}


def classify_ocsf_fields(fields: list[str], class_uids: list[int], schema: OcsfSchema) -> dict[str, str]:
    """``ocsf`` (path in a class), ``unmapped`` (free-form ``unmapped.*``) or ``not_ocsf``."""
    out = {}
    for f in fields:
        if f.startswith("unmapped."):
            out[f] = "unmapped"
        elif any(schema.resolve(c, f) is not None for c in class_uids):
            out[f] = "ocsf"
        else:
            out[f] = "not_ocsf"
    return out


def _type_uids(trees: list[Any]) -> list[int]:
    from sigma import conditions as C

    found: list[int] = []

    def walk(n: Any) -> None:
        if isinstance(n, C.ConditionFieldEqualsValueExpression) and n.field == "type_uid":
            num = getattr(n.value, "number", None)
            if num is not None:
                found.append(int(num))
        for a in getattr(n, "args", None) or []:
            walk(a)

    for t in trees:
        walk(t)
    return found


@dataclass
class OcsfConversion:
    conv: Converted
    field_kinds: dict[str, str]
    type_uids: list[int]
    invalid_type_uids: list[int]
    field_map: dict[str, list[str]]  # native Sigma field -> OCSF path(s) chosen by the pipeline


def convert_ocsf(text: str, schema: OcsfSchema, fallback_classes: list[int]) -> OcsfConversion:
    conv = convert(text, ocsf_pipeline())
    if not conv.ok:
        return OcsfConversion(conv, {}, [], [], {})
    tuids = _type_uids(conv.trees)
    invalid = [t for t in tuids if schema.class_by_uid(t // 100) is None]
    classes = [t // 100 for t in tuids if t not in invalid] or fallback_classes
    kinds = classify_ocsf_fields([f for f in conv.fields if f not in OCSF_LOGSOURCE_FIELDS], classes, schema)
    if not any(f in OCSF_LOGSOURCE_FIELDS for f in conv.fields):
        conv = Converted(ok=False, reason="no_logsource_condition", detail="pipeline adds no class/event condition", fields=conv.fields)
    return OcsfConversion(conv, kinds, tuids, invalid, pipeline_field_map(text, ocsf_pipeline()))


def pipeline_field_map(text: str, pipeline: ProcessingPipeline) -> dict[str, list[str]]:
    """Field mappings of ``pipeline`` whose rule conditions match this rule (for attribution)."""
    try:
        rule = SigmaRule.from_yaml(text)
    except Exception:  # noqa: BLE001
        return {}
    out: dict[str, list[str]] = {}
    for item in pipeline.items:
        t = item.transformation
        if not isinstance(t, FieldMappingTransformation):
            continue
        try:
            if not item.match_rule_conditions(rule):
                continue
        except Exception:  # noqa: BLE001
            continue
        for src, dst in t.mapping.items():
            if src is None:
                continue
            out.setdefault(src, []).extend([dst] if isinstance(dst, str) else list(dst))
    return out


# --- G1-aligned field table ----------------------------------------------------

VALUE_PRESERVING = {None, "str", "int", "bool", "lower"}


@dataclass(frozen=True)
class FieldInfo:
    kind: str  # "map" | "map_transformed" | "unmapped" | "drop" | "absent"
    src: str | None
    path: str | None
    transform: str | None = None


class G1Table:
    """Sigma (native) field name -> OCSF path, from one G1 spec."""

    ALIASES = {"Provider_Name": "System.ProviderName"}

    def __init__(self, spec: GoldSpec) -> None:
        self.spec = spec
        primary: dict[str, list[tuple[str, str | None]]] = {}
        fallback: dict[str, list[tuple[str, str | None]]] = {}
        for r in spec.doc.rules:
            for i, src in enumerate(r.src):
                (primary if i == 0 else fallback).setdefault(src, []).append((r.to, r.transform or ("values" if r.values else None)))
        self._targets = {k: primary.get(k) or fallback.get(k, []) for k in set(primary) | set(fallback)}
        # every path G1 accepts for a source (main target and alternatives), for attribution
        self._accepted: dict[str, set[str]] = {}
        for r in spec.doc.rules:
            for src in r.src:
                self._accepted.setdefault(src, set()).update((r.to, *r.alt))
        self._cache: dict[str, FieldInfo] = {}

    def source_of(self, field: str) -> str | None:
        if field in self.ALIASES:
            return self.ALIASES[field]
        for section in ("EventData", "System"):
            src = f"{section}.{field}"
            if src in self.spec.judgments or src in self._targets:
                return src
        return None

    def info(self, field: str) -> FieldInfo:
        if field in self._cache:
            return self._cache[field]
        src = self.source_of(field)
        if src is None:
            fi = FieldInfo("absent", None, None)
        elif src in self._targets:
            targets = sorted(self._targets[src], key=lambda t: (t[1] not in VALUE_PRESERVING,))
            to, transform = targets[0]
            fi = FieldInfo("map" if transform in VALUE_PRESERVING else "map_transformed", src, to, transform)
        else:
            j = self.spec.judgment_for(src)
            fi = FieldInfo(j.kind if j else "absent", src, None)
        self._cache[field] = fi
        return fi

    def get(self, field: str) -> str | None:
        return self.info(field).path

    def accepted_paths(self, src: str | None) -> set[str]:
        """Main target and alternatives G1 accepts for a source field."""
        return set(self._accepted.get(src or "", set()))

    def sources_of_path(self, path: str) -> list[str]:
        def covers(p: str) -> bool:
            return path == p or path.startswith(p + ".")

        return sorted({src for src, paths in self._accepted.items() if any(covers(p) for p in paths) and not src.startswith("collector.")})
