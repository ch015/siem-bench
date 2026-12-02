"""Windows event log readers: EVTX, event XML, and common JSON shapes -> G0.

Every reader yields G0 events, the canonical form the mappers and the Sigma
evaluator use (DESIGN.md §4.2)::

    {"uid", "dataset", "source_format", "type_key", "provider_from",
     "System": {...}, "EventData": {...}, "collector": {...}}

``System`` holds the EVTX ``<System>`` fields under their native names
(``ProviderName``, ``EventID``, ``TimeCreated``, ``ProcessID`` ...),
``EventData`` the provider fields (``<EventData>`` or the children of
``<UserData>``), and ``collector`` whatever a collector added or rendered
(Winlogbeat's rendered level, Splunk's ``host`` ...). Collector fields are
not part of the Windows event and are never scored.

Values from the readers in this module are strings (the EVTX parser's
integers are turned into decimal strings), so the same event read from an
.evtx file and from its XML rendering gives the same G0 event.

Formats (``--format``; ``auto`` sniffs the file):

==============  ==============================================================
``evtx``        Windows .evtx files, parsed by the pinned ``evtx`` package
                (Rust ``evtx`` crate bindings, MIT/Apache-2.0).
``xml``         Event XML: one ``<Event>`` per line (Splunk ``XmlWinEventLog``
                raw events), ``wevtutil qe /f:xml`` output, or a document of
                ``<Event>`` elements. DTDs and entities are refused.
``json``        JSON Lines, a JSON array, or an Elasticsearch ``hits`` response.
                Each record is recognised by its shape:

                * ``{"Event": {"System": ...}}``: ``evtx_dump -o jsonl`` output;
                * ``{"winlog": {...}}``: Winlogbeat / Elastic Agent documents,
                  also inside ``_source`` (Elasticsearch export);
                * ``{"_raw": "<Event ..."}`` or ``{"result": {"_raw": ...}}``:
                  Splunk exports of ``XmlWinEventLog`` events;
                * flat records with ``EventID`` (NXLog ``im_msvistalog`` JSON,
                  OTRF Security-Datasets): handled by the OTRF/NXLog adapter.
==============  ==============================================================

``.gz`` files are decompressed on the fly. Directories are read recursively
in sorted order. A record that cannot be read is counted in ``ReadStats``
and skipped; a file that cannot be opened or recognised raises
``InputError``.
"""

from __future__ import annotations

import gzip
import io
import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from siem_bench.adapters import otrf

FORMATS = ("auto", "evtx", "xml", "json")
EVTX_MAGIC = b"ElfFile\x00"
GZIP_MAGIC = b"\x1f\x8b"
_INPUT_SUFFIXES = (".evtx", ".xml", ".json", ".jsonl", ".ndjson", ".log", ".txt")
MAX_EXAMPLES = 20


class InputError(Exception):
    """A file could not be opened, recognised or parsed at all (exit code 2)."""


@dataclass
class ReadStats:
    files: int = 0
    records: int = 0
    errors: int = 0
    by_format: Counter = field(default_factory=Counter)
    error_kinds: Counter = field(default_factory=Counter)
    examples: list[dict[str, Any]] = field(default_factory=list)

    def error(self, kind: str, where: str, message: str) -> None:
        self.errors += 1
        self.error_kinds[kind] += 1
        if len(self.examples) < MAX_EXAMPLES:
            self.examples.append({"kind": kind, "where": where, "message": message[:300]})

    def summary(self) -> dict[str, Any]:
        return {
            "files": self.files,
            "records_read": self.records,
            "records_skipped": self.errors,
            "by_format": dict(sorted(self.by_format.items())),
            "skip_reasons": dict(sorted(self.error_kinds.items())),
            "skip_examples": self.examples,
        }


# --- G0 assembly ---------------------------------------------------------------------


def _text(v: Any) -> Any:
    """Scalar -> string, as in the event XML. Lists and objects become JSON text."""
    if v is None:
        return None
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    if isinstance(v, str):
        return v
    return json.dumps(v, sort_keys=True, ensure_ascii=False)


def make_g0(system: dict[str, Any], event_data: dict[str, Any], collector: dict[str, Any], *, uid: str, dataset: str, source_format: str) -> dict[str, Any]:
    system = {k: _text(v) for k, v in system.items() if v is not None}
    event_data = {k: _text(v) for k, v in event_data.items() if v is not None}
    collector = {k: _text(v) for k, v in collector.items() if v is not None}
    provider = system.get("ProviderName")
    provider_from = "record"
    try:
        eid = int(str(system.get("EventID")))
    except (TypeError, ValueError):
        eid = None
    if not provider:
        channel = system.get("Channel")
        provider = otrf.CHANNEL_PROVIDERS.get(channel or "")
        if provider is None and channel == "Security" and eid is not None and eid >= 4000:
            provider = "Microsoft-Windows-Security-Auditing"
        provider_from = "channel" if provider else "none"
    return {
        "uid": uid,
        "dataset": dataset,
        "source_format": source_format,
        "type_key": otrf.type_key(provider, eid),
        "provider_from": provider_from,
        "System": system,
        "EventData": event_data,
        "collector": collector,
    }


# --- evtx-rs JSON shape ({"Event": {"System": ..., "EventData": ...}}) ----------------------


def _attrs(node: Any) -> dict[str, Any]:
    return (node or {}).get("#attributes", {}) if isinstance(node, dict) else {}


def _plain(node: Any) -> Any:
    """Value of an element that may carry attributes: {"#attributes":..., "#text": v} -> v."""
    if isinstance(node, dict):
        if "#text" in node:
            t = node["#text"]
            return "\n".join(_text(x) or "" for x in t) if isinstance(t, list) else t
        rest = {k: v for k, v in node.items() if k != "#attributes"}
        return rest or None
    return node


def _flatten_data(node: Any) -> dict[str, Any]:
    """EventData / UserData children -> {name: value}."""
    out: dict[str, Any] = {}
    if not isinstance(node, dict):
        return out
    for k, v in node.items():
        if k == "#attributes":
            continue
        if k == "Data":  # unnamed <Data> elements
            vals = v if isinstance(v, list) else [v]
            vals = [_plain(x) for x in vals]
            out["Data"] = "\n".join(_text(x) or "" for x in vals if x is not None)
        else:
            out[k] = _plain(v)
    return out


def from_event_json(doc: dict[str, Any], *, uid: str, dataset: str, source_format: str = "evtx") -> dict[str, Any]:
    ev = doc.get("Event", doc)
    sysn = ev.get("System") or {}
    if not isinstance(sysn, dict):
        raise ValueError("Event.System is not an object")
    system: dict[str, Any] = {}
    prov = _attrs(sysn.get("Provider"))
    system["ProviderName"] = prov.get("Name")
    system["ProviderGuid"] = prov.get("Guid")
    if prov.get("EventSourceName"):
        system["EventSourceName"] = prov.get("EventSourceName")
    system["EventID"] = _plain(sysn.get("EventID"))
    qual = _attrs(sysn.get("EventID")).get("Qualifiers")
    if qual not in (None, ""):
        system["Qualifiers"] = qual
    for k in ("Version", "Level", "Task", "Opcode", "Keywords", "EventRecordID", "Channel", "Computer"):
        if k in sysn:
            system[k] = _plain(sysn.get(k))
    system["TimeCreated"] = _attrs(sysn.get("TimeCreated")).get("SystemTime")
    ex = _attrs(sysn.get("Execution"))
    system["ProcessID"], system["ThreadID"] = ex.get("ProcessID"), ex.get("ThreadID")
    system["UserID"] = _attrs(sysn.get("Security")).get("UserID")
    corr = _attrs(sysn.get("Correlation"))
    system["ActivityID"], system["RelatedActivityID"] = corr.get("ActivityID"), corr.get("RelatedActivityID")
    data = _flatten_data(ev.get("EventData"))
    ud = ev.get("UserData")
    if isinstance(ud, dict):
        for name, child in ud.items():
            if name != "#attributes":
                data.update(_flatten_data(child))
    collector: dict[str, Any] = {}
    ri = ev.get("RenderingInfo")
    if isinstance(ri, dict):
        for k in ("Message", "Level", "Task", "Opcode", "Channel", "Provider"):
            if k in ri:
                collector[f"rendered.{k}"] = _plain(ri[k])
    return make_g0(system, data, collector, uid=uid, dataset=dataset, source_format=source_format)


# --- event XML --------------------------------------------------------------------------

_FORBIDDEN_XML = re.compile(r"<!(DOCTYPE|ENTITY)", re.I)


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _elem_text(e: ET.Element) -> str | None:
    if len(e):
        return None
    return e.text if e.text is not None else ""


def from_xml(text: str, *, uid: str, dataset: str, source_format: str = "xml") -> dict[str, Any]:
    if _FORBIDDEN_XML.search(text):
        raise ValueError("XML with a DTD or entity declaration is refused")
    root = ET.fromstring(text)
    if _local(root.tag) != "Event":
        raise ValueError(f"root element is <{_local(root.tag)}>, not <Event>")
    system: dict[str, Any] = {}
    data: dict[str, Any] = {}
    collector: dict[str, Any] = {}
    unnamed: list[str] = []
    for part in root:
        name = _local(part.tag)
        if name == "System":
            for e in part:
                n = _local(e.tag)
                if n == "Provider":
                    system["ProviderName"] = e.get("Name")
                    system["ProviderGuid"] = e.get("Guid")
                    if e.get("EventSourceName"):
                        system["EventSourceName"] = e.get("EventSourceName")
                elif n == "EventID":
                    system["EventID"] = (e.text or "").strip()
                    if e.get("Qualifiers") not in (None, ""):
                        system["Qualifiers"] = e.get("Qualifiers")
                elif n == "TimeCreated":
                    system["TimeCreated"] = e.get("SystemTime")
                elif n == "Execution":
                    system["ProcessID"], system["ThreadID"] = e.get("ProcessID"), e.get("ThreadID")
                elif n == "Security":
                    system["UserID"] = e.get("UserID")
                elif n == "Correlation":
                    system["ActivityID"], system["RelatedActivityID"] = e.get("ActivityID"), e.get("RelatedActivityID")
                else:
                    system[n] = (e.text or "").strip() if e.text is not None else ""
        elif name == "EventData":
            for e in part:
                n = _local(e.tag)
                if n == "Data" and e.get("Name") is not None:
                    data[e.get("Name")] = e.text if e.text is not None else ""
                elif n == "Data":
                    unnamed.append(e.text or "")
                else:
                    data[n] = _elem_text(e)
        elif name == "UserData":
            for child in part:
                for e in child:
                    data[_local(e.tag)] = _elem_text(e) if len(e) == 0 else ET.tostring(e, encoding="unicode")
        elif name == "RenderingInfo":
            for e in part:
                if len(e) == 0:
                    collector[f"rendered.{_local(e.tag)}"] = e.text
    if unnamed:
        data["Data"] = "\n".join(unnamed)
    return make_g0(system, data, collector, uid=uid, dataset=dataset, source_format=source_format)


def iter_xml_events(chunks: Iterable[str]) -> Iterator[str]:
    """Split a text stream into ``<Event ...>...</Event>`` strings (events do not nest)."""
    buf = ""
    start_re = re.compile(r"<Event[\s>]")
    for chunk in chunks:
        buf += chunk
        while True:
            m = start_re.search(buf)
            if not m:
                # keep a tail that could hold the start of "<Event"
                buf = buf[-6:]
                break
            end = buf.find("</Event>", m.start())
            if end < 0:
                buf = buf[m.start():]
                break
            yield buf[m.start(): end + len("</Event>")]
            buf = buf[end + len("</Event>"):]


# --- JSON shapes -------------------------------------------------------------------------

_WINLOG_SYSTEM = {
    "event_id": "EventID",
    "provider_name": "ProviderName",
    "provider_guid": "ProviderGuid",
    "channel": "Channel",
    "computer_name": "Computer",
    "record_id": "EventRecordID",
    "version": "Version",
    "activity_id": "ActivityID",
    "related_activity_id": "RelatedActivityID",
}
# Winlogbeat renders these (names, not the numeric System values): collector fields.
_WINLOG_RENDERED = ("opcode", "task", "keywords", "level")


def from_winlogbeat(doc: dict[str, Any], *, uid: str, dataset: str) -> dict[str, Any]:
    wl = doc.get("winlog") or {}
    system: dict[str, Any] = {}
    for k, target in _WINLOG_SYSTEM.items():
        if wl.get(k) not in (None, ""):
            system[target] = wl[k]
    if "EventID" not in system:
        code = (doc.get("event") or {}).get("code")
        if code not in (None, ""):
            system["EventID"] = code
    proc = wl.get("process") or {}
    system["ProcessID"] = proc.get("pid")
    system["ThreadID"] = (proc.get("thread") or {}).get("id")
    system["UserID"] = (wl.get("user") or {}).get("identifier")
    # Winlogbeat sets @timestamp from the event's TimeCreated.
    system["TimeCreated"] = doc.get("@timestamp")
    data = {k: v for k, v in (wl.get("event_data") or {}).items()}
    for k, v in (wl.get("user_data") or {}).items():
        if k not in ("xml_name",):
            data.setdefault(k, v)
    collector: dict[str, Any] = {}
    for k in _WINLOG_RENDERED:
        if k in wl:
            collector[f"winlog.{k}"] = wl[k]
    if (doc.get("log") or {}).get("level"):
        collector["log.level"] = doc["log"]["level"]
    if doc.get("message"):
        collector["message"] = doc["message"]
    host = doc.get("host") or {}
    if isinstance(host, dict) and host.get("name"):
        collector["host.name"] = host["name"]
    return make_g0(system, data, collector, uid=uid, dataset=dataset, source_format="winlogbeat")


def _splunk_raw(doc: dict[str, Any]) -> tuple[str | None, dict[str, Any]]:
    res = doc.get("result") if isinstance(doc.get("result"), dict) else doc
    raw = res.get("_raw")
    meta = {f"splunk.{k}": res[k] for k in ("host", "source", "sourcetype", "_time", "index") if k in res}
    return raw, meta


def classify_record(doc: Any) -> str:
    if not isinstance(doc, dict):
        return "unknown"
    if isinstance(doc.get("_source"), dict):
        return classify_record(doc["_source"])
    if isinstance(doc.get("Event"), dict) and "System" in doc["Event"]:
        return "evtx-json"
    if isinstance(doc.get("winlog"), dict):
        return "winlogbeat"
    raw, _ = _splunk_raw(doc)
    if isinstance(raw, str):
        return "splunk"
    if "EventID" in doc and any(k in doc for k in ("SourceName", "ProviderName", "Channel", "EventTime")):
        return "nxlog"
    return "unknown"


def from_json_record(doc: dict[str, Any], *, uid: str, dataset: str) -> dict[str, Any]:
    if isinstance(doc.get("_source"), dict):
        doc = doc["_source"]
    kind = classify_record(doc)
    if kind == "evtx-json":
        return from_event_json(doc, uid=uid, dataset=dataset, source_format="evtx-json")
    if kind == "winlogbeat":
        return from_winlogbeat(doc, uid=uid, dataset=dataset)
    if kind == "splunk":
        raw, meta = _splunk_raw(doc)
        if not raw.lstrip().startswith("<Event"):
            raise ValueError("Splunk _raw is not event XML (only XmlWinEventLog is supported)")
        ev = from_xml(raw, uid=uid, dataset=dataset, source_format="splunk-xml")
        ev["collector"].update({k: _text(v) for k, v in meta.items()})
        return ev
    if kind == "nxlog":
        ev = otrf.to_g0(doc, dataset=dataset, uid=uid)
        ev["source_format"] = "nxlog-json"
        for section in ("System", "EventData", "collector"):
            ev[section] = {k: _text(v) for k, v in ev[section].items() if v is not None}
        return ev
    raise ValueError("unrecognised JSON record (expected evtx_dump, Winlogbeat/Elastic, Splunk or NXLog shape)")


# --- files ----------------------------------------------------------------------------------


def _open_bytes(path: Path) -> io.BufferedIOBase:
    fh = open(path, "rb")
    head = fh.read(2)
    fh.seek(0)
    if head == GZIP_MAGIC:
        return gzip.open(fh)  # type: ignore[return-value]
    return fh


def sniff(path: str | Path) -> str:
    """Return ``evtx``, ``xml`` or ``json`` for a file, or raise InputError."""
    p = Path(path)
    try:
        with _open_bytes(p) as fh:
            head = fh.read(4096)
    except OSError as exc:
        raise InputError(f"{p}: cannot read ({exc.strerror or exc})") from exc
    if head.startswith(EVTX_MAGIC):
        return "evtx"
    text = head.decode("utf-8", errors="replace").lstrip("﻿ \t\r\n")
    if text.startswith("<"):
        return "xml"
    if text.startswith("{") or text.startswith("["):
        return "json"
    if not text:
        raise InputError(f"{p}: empty file")
    raise InputError(f"{p}: unknown format (not EVTX, event XML or JSON); pass --format to override")


def expand_paths(paths: Iterable[str | Path]) -> list[Path]:
    out: list[Path] = []
    for raw in paths:
        p = Path(raw)
        if p.is_dir():
            found = sorted(q for q in p.rglob("*") if q.is_file() and _looks_like_input(q))
            out.extend(found)
        elif p.is_file():
            out.append(p)
        else:
            raise InputError(f"{p}: no such file or directory")
    if not out:
        raise InputError("no input files found")
    return out


def _looks_like_input(p: Path) -> bool:
    name = p.name.lower()
    if name.startswith("."):
        return False
    if name.endswith(".gz"):
        name = name[:-3]
    return name.endswith(_INPUT_SUFFIXES)


def _label(path: Path, roots: list[Path]) -> str:
    for r in roots:
        if r.is_dir():
            try:
                return path.relative_to(r).as_posix()
            except ValueError:
                continue
    return path.name


def iter_file(path: Path, fmt: str, stats: ReadStats, label: str) -> Iterator[dict[str, Any]]:
    kind = sniff(path) if fmt == "auto" else fmt
    stats.files += 1
    if kind == "evtx":
        yield from _iter_evtx(path, stats, label)
    elif kind == "xml":
        yield from _iter_xml(path, stats, label)
    elif kind == "json":
        yield from _iter_json(path, stats, label)
    else:
        raise InputError(f"unknown format {fmt!r}; expected one of {FORMATS}")


def _iter_evtx(path: Path, stats: ReadStats, label: str) -> Iterator[dict[str, Any]]:
    try:
        import evtx
    except ImportError as exc:  # pragma: no cover - evtx is a pinned dependency
        raise InputError("the `evtx` package is required to read .evtx files") from exc
    try:
        parser = evtx.PyEvtxParser(str(path))
        records = parser.records_json()
    except Exception as exc:  # noqa: BLE001 - evtx raises its own error types
        raise InputError(f"{path}: not a readable EVTX file ({exc})") from exc
    n = 0
    while True:
        try:
            rec = next(records)
        except StopIteration:
            break
        except Exception as exc:  # noqa: BLE001 - a damaged chunk; the parser continues with the next one
            stats.error("evtx_record", f"{label}", f"{type(exc).__name__}: {exc}")
            continue
        n += 1
        uid = f"{label}:{rec.get('event_record_id', n)}"
        try:
            ev = from_event_json(json.loads(rec["data"]), uid=uid, dataset=label)
        except Exception as exc:  # noqa: BLE001
            stats.error("evtx_record", uid, f"{type(exc).__name__}: {exc}")
            continue
        stats.records += 1
        stats.by_format["evtx"] += 1
        yield ev


def _iter_xml(path: Path, stats: ReadStats, label: str) -> Iterator[dict[str, Any]]:
    def chunks() -> Iterator[str]:
        with _open_bytes(path) as fh:
            reader = io.TextIOWrapper(fh, encoding="utf-8", errors="replace")
            while block := reader.read(1 << 20):
                yield block

    n = 0
    for text in iter_xml_events(chunks()):
        n += 1
        uid = f"{label}:{n}"
        try:
            ev = from_xml(text, uid=uid, dataset=label)
        except Exception as exc:  # noqa: BLE001 - xml.etree.ElementTree.ParseError and ValueError
            stats.error("xml_record", uid, f"{type(exc).__name__}: {exc}")
            continue
        stats.records += 1
        stats.by_format["xml"] += 1
        yield ev
    if n == 0:
        raise InputError(f"{path}: no <Event> elements found")


def _json_docs(path: Path, stats: ReadStats, label: str) -> Iterator[tuple[int, Any]]:
    with _open_bytes(path) as fh:
        reader = io.TextIOWrapper(fh, encoding="utf-8", errors="replace")
        first = reader.read(1 << 16)
        stripped = first.lstrip("﻿ \t\r\n")
        if stripped.startswith("["):
            doc = json.loads(first + reader.read())  # a JSON array is loaded whole
            yield from enumerate(doc, start=1)
            return
        if stripped.startswith("{") and "\n{" not in stripped.rstrip():
            # possibly one document: an Elasticsearch response or a single record
            rest = reader.read()
            try:
                doc = json.loads(first + rest)
            except json.JSONDecodeError:
                lines: Iterable[str] = (first + rest).splitlines()
            else:
                hits = (doc.get("hits") or {}).get("hits") if isinstance(doc, dict) and isinstance(doc.get("hits"), dict) else None
                yield from enumerate(hits if isinstance(hits, list) else [doc], start=1)
                return
        else:
            lines = _chain_lines(first, reader)
        for n, line in enumerate(lines, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                yield n, json.loads(line)
            except json.JSONDecodeError as exc:
                stats.error("json_line", f"{label}:{n}", f"invalid JSON: {exc.msg}")


def _chain_lines(first: str, reader: io.TextIOBase) -> Iterator[str]:
    buf = first
    while True:
        *complete, buf = buf.split("\n")
        yield from complete
        block = reader.read(1 << 20)
        if not block:
            break
        buf += block
    if buf:
        yield buf


def _iter_json(path: Path, stats: ReadStats, label: str) -> Iterator[dict[str, Any]]:
    for n, doc in _json_docs(path, stats, label):
        uid = f"{label}:{n}"
        try:
            ev = from_json_record(doc, uid=uid, dataset=label)
        except Exception as exc:  # noqa: BLE001
            stats.error("json_record", uid, f"{type(exc).__name__}: {exc}")
            continue
        stats.records += 1
        stats.by_format[ev["source_format"]] += 1
        yield ev


def iter_events(paths: Iterable[str | Path], fmt: str = "auto", stats: ReadStats | None = None) -> Iterator[dict[str, Any]]:
    """Yield G0 events from files and directories (recursively, sorted)."""
    if fmt not in FORMATS:
        raise InputError(f"unknown format {fmt!r}; expected one of {FORMATS}")
    roots = [Path(p) for p in paths]
    stats = stats if stats is not None else ReadStats()
    for path in expand_paths(roots):
        yield from iter_file(path, fmt, stats, _label(path, roots))
