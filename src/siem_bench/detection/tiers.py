"""Tier-1 fields computed from Sigma rules (DESIGN.md §5.4, implemented in v0.3).

A source field is tier-1 for an event type when at least one single-event
Sigma rule in scope for that type reads it. For each selected rule:

1. the rule is converted with the native pipeline variant that matches the
   type's provider (Sysmon, Security audit, or plain Windows log sources),
   so field names are the ones on the event (``Image`` on Sysmon,
   ``NewProcessName`` on Security 4688);
2. the types come from the scope (``siem_bench/data/sigma/logsources.yaml``);
   a service rule (no category) only counts for the types whose event ID
   its ``EventID`` conditions name;
3. every field the converted rule reads counts, except ``EventID`` and
   ``Channel`` (they select the log source, they are not event content).

Sigma field ``Provider_Name`` is ``System.ProviderName``; other System
field names are recognised by name; everything else is ``EventData.<name>``.
The result counts rules per field, so "tier-1" can also be read with a
threshold.
"""

from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from siem_bench.detection import pipelines as pl
from siem_bench.detection import rules as rules_mod

SCOPE_FILE = Path(__file__).resolve().parent.parent / "data" / "sigma" / "logsources.yaml"
ALL_STATUSES = ["stable", "test", "experimental", "deprecated", "unsupported", "none"]
LOGSOURCE_FIELDS = {"EventID", "Channel"}
SYSTEM_FIELDS = {"Computer", "Level", "Task", "Opcode", "Keywords", "EventRecordID", "ProcessID", "ThreadID", "UserID",
                 "TimeCreated", "Version", "ProviderName", "ProviderGuid", "ActivityID"}
ALIASES = {"Provider_Name": "System.ProviderName"}


def variant_for(type_key: str) -> str:
    provider = type_key.split(":", 1)[0]
    return {"sysmon": "sysmon", "security": "security"}.get(provider, "windows")


def source_field(name: str) -> str:
    if name in ALIASES:
        return ALIASES[name]
    return f"System.{name}" if name in SYSTEM_FIELDS else f"EventData.{name}"


def compute(files: list[rules_mod.RuleFile], scope_path: str | Path | None = None, statuses: list[str] | None = None) -> dict[str, Any]:
    scope = rules_mod.Scope.load(scope_path or SCOPE_FILE)
    sel = rules_mod.select_rules(files, scope, [s.lower() for s in (statuses or ALL_STATUSES)])
    per_type: dict[str, Counter] = defaultdict(Counter)
    rules_per_type: Counter = Counter()
    not_converted = 0
    for r in sel.rules:
        native = pl.convert_native(r.text, r.category, r.service)
        if not any(c.ok for c in native.values()):
            not_converted += 1
            continue
        types = scope.types_for(r.category, r.service)
        if r.service and not r.category:
            from sigma.rule import SigmaRule

            ids = rules_mod._event_ids(SigmaRule.from_yaml(r.text))
            types = [t for t in types if rules_mod._type_event_id(t) in ids]
        for t in types:
            conv = native.get(variant_for(t))
            if conv is None or not conv.ok:
                continue
            rules_per_type[t] += 1
            for f in conv.fields:
                if f not in LOGSOURCE_FIELDS:
                    per_type[t][source_field(f)] += 1
    h = hashlib.sha256()
    for f in files:
        h.update(f.rel_path.encode() + b"\0" + f.sha256.encode() + b"\n")
    return {
        "definition": "tier-1 = source fields read by >= 1 selected single-event Sigma rule in scope for the type",
        "rules": {"files": len(files), "rules_sha256": h.hexdigest(), "selected": len(sel.rules), "not_convertible": not_converted,
                  "excluded": sel.excluded, "statuses": statuses or ALL_STATUSES},
        "rules_per_type": dict(sorted(rules_per_type.items())),
        "types": {t: dict(sorted(c.items(), key=lambda kv: (-kv[1], kv[0]))) for t, c in sorted(per_type.items())},
    }


def tier1_sets(doc: dict[str, Any], min_rules: int = 1) -> dict[str, set[str]]:
    return {t: {f for f, n in fields.items() if n >= min_rules} for t, fields in doc.get("types", {}).items()}


def compare_with_specs(doc: dict[str, Any], specs: dict[str, Any]) -> list[dict[str, Any]]:
    """Hand tiers in G1 specs vs Sigma-derived tier-1 (for DESIGN.md §5.4)."""
    t1 = tier1_sets(doc)
    rows = []
    for tk, spec in sorted(specs.items()):
        auto = t1.get(tk, set())
        hand = {src for src, js in spec.judgments.items() if any(j.tier == 1 for j in js)}
        rows.append({
            "type_key": tk,
            "hand_tier1": len(hand),
            "sigma_tier1": len(auto),
            "both": sorted(hand & auto),
            "only_hand": sorted(hand - auto),
            "only_sigma": sorted(auto - hand),
        })
    return rows
