"""v0.3 readers: EVTX-JSON / XML / Winlogbeat / Elastic / Splunk / NXLog shapes -> the same G0 event."""

from __future__ import annotations

import gzip
import json
from pathlib import Path

import pytest

from siem_bench.inputs import windows as win

ROOT = Path(__file__).resolve().parent.parent
LOGS = ROOT / "examples" / "logs"


def _read(path: Path, fmt: str = "auto") -> list[dict]:
    return list(win.iter_events([path], fmt))


def test_three_shapes_of_the_same_events_give_the_same_g0():
    xml = _read(LOGS / "synthetic-windows.xml")
    dump = _read(LOGS / "synthetic-evtx-dump.ndjson")
    wlb = _read(LOGS / "synthetic-winlogbeat.ndjson")
    assert len(xml) == len(dump) == len(wlb) == 18
    for a, b, c in zip(xml, dump, wlb, strict=True):
        assert a["type_key"] == b["type_key"] == c["type_key"]
        assert a["System"] == b["System"]  # evtx_dump integers become the XML text
        assert a["EventData"] == b["EventData"] == c["EventData"]
        # Winlogbeat renders Task/Opcode/Keywords as names: kept as collector fields, not System.
        # Level comes back from log.level (review m8).
        assert {k: v for k, v in a["System"].items() if k not in ("Task", "Opcode", "Keywords")} == c["System"]
        assert "winlog.keywords" in c["collector"]


def test_type_keys_cover_providers():
    keys = {e["type_key"] for e in _read(LOGS / "synthetic-windows.xml")}
    assert {"sysmon:1", "security:4624", "service control manager:7045", "microsoft-windows-powershell:4104"} <= keys


def test_xml_refuses_dtd_and_entities():
    bad = "<!DOCTYPE x [<!ENTITY a 'b'>]><Event><System><EventID>1</EventID></System></Event>"
    with pytest.raises(ValueError, match="DTD or entity"):
        win.from_xml(bad, uid="u", dataset="d")


def test_xml_userdata_unnamed_data_and_rendering_info():
    text = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='P'/>"
            "<EventID Qualifiers='16384'>7</EventID><Channel>System</Channel></System>"
            "<EventData><Data>first</Data><Data>second</Data></EventData>"
            "<UserData><LogFileCleared xmlns='x'><SubjectUserName>bob</SubjectUserName></LogFileCleared></UserData>"
            "<RenderingInfo Culture='en-US'><Message>hello</Message></RenderingInfo></Event>")
    ev = win.from_xml(text, uid="u", dataset="d")
    assert ev["System"]["Qualifiers"] == "16384" and ev["System"]["EventID"] == "7"
    assert ev["EventData"] == {"Data": "first\nsecond", "SubjectUserName": "bob"}
    assert ev["collector"] == {"rendered.Message": "hello"}
    assert ev["type_key"] == "p:7"


def test_xml_event_split_across_chunks():
    one = "<Event><System><Provider Name='X'/><EventID>1</EventID></System><EventData><Data Name='a'>b</Data></EventData></Event>"
    stream = (one + "\n" + one).replace("<EventData>", "<Event" + "Data>")
    chunks = [stream[i:i + 7] for i in range(0, len(stream), 7)]
    assert len(list(win.iter_xml_events(chunks))) == 2


def test_evtx_json_eventid_with_qualifiers_and_typed_values():
    doc = {"Event": {"System": {"Provider": {"#attributes": {"Name": "Service Control Manager"}},
                                "EventID": {"#attributes": {"Qualifiers": 16384}, "#text": 7045}, "Channel": "System",
                                "Execution": {"#attributes": {"ProcessID": 640, "ThreadID": 7}}},
                     "EventData": {"ServiceName": "x", "Port": 445, "Flag": True}}}
    ev = win.from_event_json(doc, uid="u", dataset="d")
    assert ev["type_key"] == "service control manager:7045"
    assert ev["System"]["EventID"] == "7045" and ev["System"]["Qualifiers"] == "16384" and ev["System"]["ProcessID"] == "640"
    assert ev["EventData"] == {"ServiceName": "x", "Port": "445", "Flag": "true"}


def test_elastic_source_hits_response_and_splunk_export(tmp_path):
    wlb = [json.loads(line) for line in (LOGS / "synthetic-winlogbeat.ndjson").read_text().splitlines()]
    es = {"took": 1, "hits": {"hits": [{"_index": "winlogbeat", "_source": d} for d in wlb[:3]]}}
    p = tmp_path / "es.json"
    p.write_text(json.dumps(es))
    got = _read(p)
    assert [e["type_key"] for e in got] == ["sysmon:1", "sysmon:3", "sysmon:4"]
    xml_lines = [line for line in (LOGS / "synthetic-windows.xml").read_text().splitlines() if line.startswith("<Event")]
    sp = tmp_path / "splunk.json"
    sp.write_text("\n".join(json.dumps({"preview": False, "result": {"_raw": x, "host": "WS01", "sourcetype": "XmlWinEventLog"}}) for x in xml_lines[:2]))
    got = _read(sp)
    assert [e["source_format"] for e in got] == ["splunk-xml", "splunk-xml"]
    assert got[0]["collector"]["splunk.sourcetype"] == "XmlWinEventLog"


def test_nxlog_flat_json(tmp_path):
    rec = {"EventTime": "2026-01-05 10:00:01", "Hostname": "WS01", "SourceName": "Microsoft-Windows-Sysmon", "EventID": 1,
           "Channel": "Microsoft-Windows-Sysmon/Operational", "Image": "C:\\x.exe", "ProcessId": 4, "SourceModuleName": "in"}
    p = tmp_path / "nx.json"
    p.write_text(json.dumps(rec) + "\n")
    (ev,) = _read(p)
    assert ev["source_format"] == "nxlog-json" and ev["type_key"] == "sysmon:1"
    assert ev["EventData"]["ProcessId"] == "4" and ev["System"]["Computer"] == "WS01"


def test_bad_json_line_is_counted_not_fatal(tmp_path):
    p = tmp_path / "mixed.ndjson"
    good = (LOGS / "synthetic-winlogbeat.ndjson").read_text().splitlines()[0]
    p.write_text(good + "\n{not json\n" + json.dumps({"some": "thing"}) + "\n")
    st = win.ReadStats()
    out = list(win.iter_events([p], "auto", st))
    assert len(out) == 1 and st.errors == 2
    assert st.error_kinds == {"json_line": 1, "json_record": 1}


def test_sniff_and_gzip(tmp_path):
    assert win.sniff(LOGS / "synthetic-windows.xml") == "xml"
    gz = tmp_path / "w.ndjson.gz"
    with gzip.open(gz, "wt") as fh:
        fh.write((LOGS / "synthetic-winlogbeat.ndjson").read_text())
    assert win.sniff(gz) == "json" and len(_read(gz)) == 18
    ev = tmp_path / "fake.evtx"
    ev.write_bytes(win.EVTX_MAGIC + b"\0" * 100)
    assert win.sniff(ev) == "evtx"
    with pytest.raises(win.InputError, match="not a readable EVTX"):
        _read(ev)
    junk = tmp_path / "junk.log"
    junk.write_text("hello world\n")
    with pytest.raises(win.InputError, match="unknown format"):
        win.sniff(junk)
    empty = tmp_path / "empty.json"
    empty.write_text("")
    with pytest.raises(win.InputError, match="empty"):
        win.sniff(empty)


def test_directories_are_recursive_and_skip_hidden(tmp_path):
    (tmp_path / "a" / "b").mkdir(parents=True)
    (tmp_path / "a" / "b" / "x.xml").write_text((LOGS / "synthetic-windows.xml").read_text())
    (tmp_path / ".hidden.json").write_text("{}")
    (tmp_path / "notes.md").write_text("x")
    files = win.expand_paths([tmp_path])
    assert [f.name for f in files] == ["x.xml"]
    labels = {e["dataset"] for e in win.iter_events([tmp_path])}
    assert labels == {"a/b/x.xml"}
    with pytest.raises(win.InputError, match="no such file"):
        win.expand_paths([tmp_path / "missing"])
