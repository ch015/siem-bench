"""Convert G0 Windows events to OCSF 1.10 records and keep per-field statistics.

The mapping set (``siem_bench/data/mappings/windows``) has one document per
event type in the G1 spec format (``siem_bench.gold.spec``). For the six
types of the v0.2 benchmark the documents are byte copies of
``specs/gold/dev`` (a test keeps them equal); the others were added in v0.3
for the converter and carry no benchmark tiers.

Per record:

* a type with a mapping document: the document is applied (``map`` rules),
  fields judged ``unmapped`` go to ``unmapped.<name>`` as text, ``drop``
  fields are left out, and fields the document does not mention at all
  (``not_judged``: a newer Sysmon schema, a collector-specific System field)
  also go to ``unmapped.<name>`` so nothing is lost silently;
* a type without a document: with ``unsupported="base"`` (default) a Base
  Event (class_uid 0) carrying the System fields of ``_windows_system.yaml``
  and every other field in ``unmapped``; with ``"skip"`` no output.

Every record also gets the caption siblings OCSF defines next to its ids
(``class_name``, ``category_name``, ``activity_name``, ``type_name``,
``severity`` and, when ``status_id`` is set, ``status``), from the pinned
schema export. They are optional in OCSF, but pySigma-pipeline-ocsf
matches some Sigma log sources by ``class_name`` (``image_load``,
``dns_query``, ``registry_event``).

Field status for the report, per non-empty source field occurrence:
``mapped`` (written to at least one OCSF attribute outside ``unmapped``),
``unmapped`` (kept as text under ``unmapped``), ``dropped``, ``not_judged``
(kept under ``unmapped`` too) and ``map_failed`` (a map rule exists but the
value could not be converted, e.g. a non-numeric port).
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

from siem_bench.adapters.otrf import g0_leaves
from siem_bench.gold import spec as gspec
from siem_bench.mapping import engine, transforms
from siem_bench.ocsf.schema import OcsfSchema
from siem_bench.ocsf.validate import load_constraints, validate_event

CAPTIONS_FILE = Path(__file__).resolve().parent.parent / "ocsf" / "data" / "ocsf-1.10.0-captions.json"


@lru_cache(maxsize=1)
def _captions() -> dict[str, dict[str, Any]]:
    import json

    return json.loads(CAPTIONS_FILE.read_text(encoding="utf-8"))["classes"]


def add_captions(record: dict[str, Any]) -> None:
    """Set class_name, category_name, activity_name, type_name, severity, status from the ids (never overwrites)."""
    c = _captions().get(str(record.get("class_uid")))
    if c is None:
        return
    pairs = (("class_name", c["class_name"]), ("category_name", c["category_name"]),
             ("activity_name", c["activity_name"].get(str(record.get("activity_id")))),
             ("type_name", c["type_name"].get(str(record.get("type_uid")))),
             ("severity", c["severity"].get(str(record.get("severity_id")))))
    if "status_id" in record:
        pairs += (("status", c["status"].get(str(record.get("status_id")))),)
    for key, value in pairs:
        if value is not None and key not in record:
            record[key] = value

MAPPINGS_DIR = Path(__file__).resolve().parent.parent / "data" / "mappings" / "windows"
BASE_TYPE = "(unsupported)"
STATUSES = ("mapped", "unmapped", "not_judged", "dropped", "map_failed")


def load_mapping_set(directory: str | Path | None = None) -> dict[str, gspec.GoldSpec]:
    return gspec.load_specs(Path(directory) if directory else MAPPINGS_DIR)


def _base_doc(directory: Path) -> engine.MappingDoc:
    raw = engine.load_yaml(directory / "_windows_system.yaml")
    raw = {**raw, "type_key": BASE_TYPE, "class_uid": 0, "activity_id": 0}
    raw["const"] = {**raw.get("const", {}), "category_uid": 0}
    raw["map"] = list(raw.get("map") or []) + [
        {"src": "System.TimeCreated", "to": "time", "transform": "epoch_ms"},
        # metadata.product is required; a record without a provider names its channel, else "unknown".
        {"src": ["System.ProviderName", "System.Channel"], "to": "metadata.product.name", "default": "unknown"},
    ]
    return engine.parse_doc(raw)


@dataclass
class TypeStats:
    records: int = 0
    supported: bool = True
    class_uid: int | None = None
    fields: dict[str, Counter] = field(default_factory=lambda: defaultdict(Counter))

    def add(self, src: str, status: str) -> None:
        self.fields[src][status] += 1


@dataclass
class Result:
    record: dict[str, Any] | None
    type_key: str
    supported: bool
    issues: list[Any] = field(default_factory=list)
    skip: str | None = None  # reason when a record is left out on purpose (e.g. "no_event_data")


class Converter:
    def __init__(self, schema: OcsfSchema, specs: dict[str, gspec.GoldSpec] | None = None, *, unsupported: str = "base",
                 validate: bool = True, mappings_dir: Path | None = None) -> None:
        if unsupported not in ("base", "skip"):
            raise ValueError("unsupported must be 'base' or 'skip'")
        directory = mappings_dir or MAPPINGS_DIR
        self.schema = schema
        self.specs = specs if specs is not None else load_mapping_set(directory)
        self.unsupported = unsupported
        self.validate = validate
        self.base = _base_doc(directory)
        self.types: dict[str, TypeStats] = defaultdict(TypeStats)
        self.issues: Counter = Counter()
        self.invalid_records = 0
        self.valid_records = 0
        self.issue_examples: dict[str, str] = {}

    # -- conversion --------------------------------------------------------------------
    def convert(self, ev: dict[str, Any]) -> Result:
        tk = ev["type_key"]
        spec = self.specs.get(tk)
        if spec is not None and ev.get("collector", {}).get("winlog.event_data") == "absent":
            # Review K1: an Elastic document whose ingest pipeline moved event_data to ECS fields would become
            # a near-empty record that validates; it is skipped and counted instead.
            return Result(None, tk, True, skip="no_event_data")
        st = self.types[tk]
        st.records += 1
        if spec is None:
            st.supported = False
            for src, v in g0_leaves(ev).items():
                if not transforms.is_empty(v):
                    st.add(src, "not_judged")
            if self.unsupported == "skip":
                return Result(None, tk, False)
            out, assignments = engine.apply_doc(self.base, ev)
            written = {a.src for a in assignments}
            for src, v in sorted(g0_leaves(ev).items()):
                if src not in written and not transforms.is_empty(v):
                    engine.set_path(out, f"unmapped.{src.split('.', 1)[1]}", str(v))
            st.class_uid = 0
            return self._finish(Result(out, tk, False))
        st.class_uid = spec.doc.class_uid
        out, assignments = gspec.generate(spec, ev)
        real: set[str] = set()
        kept: set[str] = set()
        for a in assignments:
            (kept if a.to.startswith("unmapped.") else real).add(a.src)
        for src, v in sorted(g0_leaves(ev).items()):
            if transforms.is_empty(v):
                continue
            j = spec.judgment_for(src)
            if src in real:
                status = "mapped"
            elif j is None:
                status = "not_judged"
                engine.set_path(out, f"unmapped.{src.split('.', 1)[1]}", str(v))
            elif j.kind == "drop":
                status = "dropped"
            elif j.kind == "unmapped" or src in kept:
                status = "unmapped"
            else:
                status = "map_failed"
            st.add(src, status)
        return self._finish(Result(out, tk, True))

    def _finish(self, res: Result) -> Result:
        if res.record is not None:
            add_captions(res.record)
        if self.validate and res.record is not None:
            issues = validate_event(res.record, self.schema, load_constraints())
            res.issues = issues
            if issues:
                self.invalid_records += 1
                for i in issues:
                    key = f"{res.type_key} {i.code} {i.path}"
                    self.issues[key] += 1
                    self.issue_examples.setdefault(key, i.message)
            else:
                self.valid_records += 1
        return res

    # -- statistics --------------------------------------------------------------------
    def type_rows(self, tiers: dict[str, set[str]] | None = None) -> list[dict[str, Any]]:
        rows = []
        for tk, st in sorted(self.types.items(), key=lambda kv: (-kv[1].records, kv[0])):
            total = Counter()
            t1 = Counter()
            tier1 = (tiers or {}).get(tk, set())
            fields = []
            for src, c in sorted(st.fields.items()):
                total.update(c)
                if src in tier1:
                    t1.update(c)
                n = sum(c.values())
                fields.append({"field": src, "occurrences": n, "status": max(c, key=lambda s: (c[s], s)), "counts": dict(sorted(c.items())),
                               "tier1": src in tier1})
            n_all = sum(total.values())
            n_t1 = sum(t1.values())
            absent = sorted(tier1 - set(st.fields))
            rows.append({
                "type_key": tk,
                "supported": st.supported,
                "class_uid": st.class_uid,
                "records": st.records,
                "field_occurrences": n_all,
                "mapping_rate": round(total["mapped"] / n_all, 4) if n_all else None,
                "tier1_fields": sorted(tier1 & set(st.fields)),
                # 0.0 when the type has tier-1 fields but none occurred (review K1), None when it has none
                "tier1_mapping_rate": round(t1["mapped"] / n_t1, 4) if n_t1 else (0.0 if tier1 else None),
                "tier1_fields_absent": absent,
                "status_counts": dict(sorted(total.items())),
                "fields": fields,
            })
        return rows

    def not_mapped_fields(self, limit: int = 50) -> list[dict[str, Any]]:
        """Fields that did not reach an OCSF attribute, most frequent first."""
        out = []
        for tk, st in self.types.items():
            for src, c in st.fields.items():
                miss = sum(n for s, n in c.items() if s != "mapped")
                if miss:
                    out.append({"type_key": tk, "field": src, "occurrences": miss,
                                "status": ",".join(sorted(s for s in c if s != "mapped"))})
        out.sort(key=lambda r: (-r["occurrences"], r["type_key"], r["field"]))
        return out[:limit]

    def validation_summary(self) -> dict[str, Any]:
        top = self.issues.most_common(40)
        return {
            "validator": "siem-bench own validator (vendored OCSF 1.10.0 schema, configuration C1, with class/object constraints)",
            "valid_records": self.valid_records,
            "invalid_records": self.invalid_records,
            "issues": [{"key": k, "count": n, "message": self.issue_examples.get(k, "")} for k, n in top],
            "distinct_issue_kinds": len(self.issues),
        }


def state(conv: Converter) -> dict[str, Any]:
    """Serializable statistics (for --per-file --resume: one state per finished input file)."""
    return {
        "types": {tk: {"records": st.records, "supported": st.supported, "class_uid": st.class_uid,
                       "fields": {src: dict(c) for src, c in st.fields.items()}} for tk, st in conv.types.items()},
        "issues": dict(conv.issues),
        "issue_examples": conv.issue_examples,
        "valid_records": conv.valid_records,
        "invalid_records": conv.invalid_records,
    }


def merge_state(conv: Converter, s: dict[str, Any]) -> None:
    for tk, t in s["types"].items():
        st = conv.types[tk]
        st.records += t["records"]
        st.supported = st.supported and t["supported"]
        st.class_uid = t["class_uid"] if t["class_uid"] is not None else st.class_uid
        for src, c in t["fields"].items():
            st.fields[src].update(c)
    conv.issues.update(s["issues"])
    for k, v in s["issue_examples"].items():
        conv.issue_examples.setdefault(k, v)
    conv.valid_records += s["valid_records"]
    conv.invalid_records += s["invalid_records"]
