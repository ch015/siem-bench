"""OTRF Security-Datasets adapter.

OTRF records are not EVTX XML: they are flattened JSON written by a log
collector. Two collector layouts occur in ``atomic/windows`` (DESIGN.md
§4.1.1): an NXLog-like layout (``EventTime``, ``SourceModuleName``,
``host``, ``port``, ``tags`` ...) and a layout with ``Level`` and
``TimeCreated``. The adapter splits every key into:

* ``System``: fields of the EVTX ``<System>`` element,
* ``EventData``: provider-specific event fields,
* ``collector``: fields added or rendered by the collector. These are given
  to mappers but excluded from loss accounting (F(s)).

Unknown keys default to ``EventData``.

Observed data-quality issue: in the third layout (``"type": "nxlog-mordor"``)
Sysmon records carry ``ProcessID`` (the event-log writer, i.e. System
Execution ProcessID) but no EventData ``ProcessId``. A case-insensitive key
collision in the collector is a plausible cause (not verified). The adapter
keeps ``ProcessID`` as ``System.ProcessID`` and does not guess.
"""

from __future__ import annotations

import io
import json
import zipfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

# OTRF key -> G0 System key
SYSTEM_KEYS = {
    "SourceName": "ProviderName",
    "ProviderGuid": "ProviderGuid",
    "EventID": "EventID",
    "Version": "Version",
    "Level": "Level",
    "Task": "Task",
    "OpcodeValue": "Opcode",
    "Keywords": "Keywords",
    "TimeCreated": "TimeCreated",
    "RecordNumber": "EventRecordID",
    "ExecutionProcessID": "ProcessID",
    "ThreadID": "ThreadID",
    "Channel": "Channel",
    "Hostname": "Computer",
    "UserID": "UserID",
    "ActivityID": "ActivityID",
    # Third layout ("type": "nxlog-mordor") uses the native System names.
    "ProviderName": "ProviderName",
    "Computer": "Computer",
    "EventRecordID": "EventRecordID",
    "ProcessID": "ProcessID",
}

# When two source keys map to the same System field, these win.
_PRIMARY_SYSTEM_KEYS = {"SourceName", "Hostname", "RecordNumber", "ExecutionProcessID"}

# Keys added or rendered by the collector (not part of the Windows event).
COLLECTOR_KEYS = {
    "@timestamp",
    "@version",
    "EventReceivedTime",
    "EventTime",
    "SourceModuleName",
    "SourceModuleType",
    "host",
    "port",
    "tags",
    "Severity",
    "SeverityValue",
    "Opcode",  # rendered opcode name, e.g. "Info"
    "Category",  # rendered task name, e.g. "Process Creation"
    "AccountName",  # collector resolution of UserID
    "AccountType",
    "Domain",
    "Message",  # rendered message text
    "EventTypeOrignal",  # collector's own EventType when it renamed it (sic)
    "type",  # collector tag, e.g. "nxlog-mordor"
    "ERROR_EVT_UNRESOLVED",  # collector flag: message could not be rendered
}

PROVIDER_ALIASES = {
    "Microsoft-Windows-Sysmon": "sysmon",
    "Microsoft-Windows-Security-Auditing": "security",
}

# Used only to derive type_key when a record has no provider name (a fourth
# layout seen in OTRF has only Channel). No field is added to G0.
CHANNEL_PROVIDERS = {
    "Microsoft-Windows-Sysmon/Operational": "Microsoft-Windows-Sysmon",
}

# Sysmon registry events carry an EventData field named EventType.
SYSMON_REGISTRY_IDS = {12, 13, 14}


def _event_id(raw: dict[str, Any]) -> int | None:
    try:
        return int(str(raw.get("EventID")))
    except (TypeError, ValueError):
        return None


def type_key(provider: str | None, event_id: int | None) -> str:
    alias = PROVIDER_ALIASES.get(provider or "", (provider or "unknown").lower())
    return f"{alias}:{event_id}"


def to_g0(raw: dict[str, Any], *, dataset: str, uid: str) -> dict[str, Any]:
    """Convert one OTRF record into the G0 canonical form."""
    system: dict[str, Any] = {}
    event_data: dict[str, Any] = {}
    collector: dict[str, Any] = {}
    eid = _event_id(raw)
    provider = raw.get("SourceName") or raw.get("ProviderName")
    provider_from = "record"
    if not provider:
        channel = raw.get("Channel")
        provider = CHANNEL_PROVIDERS.get(channel or "")
        if provider is None and channel == "Security" and eid is not None and eid >= 4000:
            provider = "Microsoft-Windows-Security-Auditing"
        provider_from = "channel" if provider else "none"
    sysmon_registry = provider == "Microsoft-Windows-Sysmon" and eid in SYSMON_REGISTRY_IDS
    for key, value in sorted(raw.items(), key=lambda kv: (kv[0] not in _PRIMARY_SYSTEM_KEYS, kv[0])):
        if key == "EventType":
            # NXLog layout: EventType is the collector's severity/audit label,
            # except when the collector moved it to EventTypeOrignal or the
            # event is a Sysmon registry event (EventData.EventType).
            if "EventTypeOrignal" in raw or sysmon_registry:
                event_data[key] = value
            else:
                collector[key] = value
        elif key in SYSTEM_KEYS:
            target = SYSTEM_KEYS[key]
            if target in system:
                # Two layouts' names for the same System field in one record
                # (e.g. SourceName and ProviderName): keep the first, keep the
                # other in collector.dup.<key> instead of overwriting (review m12).
                collector[f"dup.{key}"] = value
            else:
                system[target] = value
        elif key in COLLECTOR_KEYS:
            collector[key] = value
        else:
            event_data[key] = value
    if "SourceModuleName" in raw or "EventReceivedTime" in raw:
        layout = "nxlog"
    elif provider_from == "channel":
        layout = "channel-only"
    else:
        layout = "other"
    return {
        "uid": uid,
        "dataset": dataset,
        "source_format": f"otrf-{layout}",
        "type_key": type_key(provider, eid),
        "provider_from": provider_from,
        "System": system,
        "EventData": event_data,
        "collector": collector,
    }


def iter_json_lines(fh: io.BufferedIOBase) -> Iterator[tuple[int, dict[str, Any]]]:
    for n, line in enumerate(fh, start=1):
        line = line.strip()
        if not line:
            continue
        yield n, json.loads(line)


def iter_zip(path: str | Path, dataset: str) -> Iterator[dict[str, Any]]:
    """Yield G0 events from an OTRF zip. Non-JSON members and __MACOSX are skipped."""
    with zipfile.ZipFile(path) as zf:
        for member in sorted(zf.namelist()):
            if member.startswith("__MACOSX/") or not member.lower().endswith(".json"):
                continue
            with zf.open(member) as fh:
                for n, raw in iter_json_lines(fh):
                    yield to_g0(raw, dataset=dataset, uid=f"{dataset}:{Path(member).name}:{n}")


def iter_jsonl(path: str | Path, dataset: str) -> Iterator[dict[str, Any]]:
    """Yield G0 events from a plain OTRF-style JSON Lines file."""
    with open(path, "rb") as fh:
        for n, raw in iter_json_lines(fh):
            yield to_g0(raw, dataset=dataset, uid=f"{dataset}:{Path(path).name}:{n}")


def g0_leaves(event: dict[str, Any]) -> dict[str, Any]:
    """Fields subject to loss accounting: System.* and EventData.* (not collector)."""
    out = {}
    for section in ("System", "EventData"):
        for k, v in event.get(section, {}).items():
            out[f"{section}.{k}"] = v
    return out
