"""Regression tests for IMPL-REVIEW-v0.3: input readers (K1 reader side, m1, m2, m3, m4, m5, m8)."""

from __future__ import annotations

import gzip
import json
import struct
import zlib
from pathlib import Path

import pytest

from siem_bench.cli import main
from siem_bench.inputs import windows as win

ROOT = Path(__file__).resolve().parents[1]
LOGS = ROOT / "examples" / "logs"
XML = LOGS / "synthetic-windows.xml"


def evtx_header_only(chunk_count: int = 1) -> bytes:
    """A synthetic EVTX file header (no chunks) with a valid CRC: a file cut after the header."""
    h = bytearray(4096)
    h[0:8] = b"ElfFile\x00"
    struct.pack_into("<QQQ", h, 8, 0, max(chunk_count - 1, 0), 1)  # first chunk, last chunk, next record id
    struct.pack_into("<IHHHH", h, 0x20, 128, 1, 3, 4096, chunk_count)  # header size, minor, major, block size, chunks
    struct.pack_into("<I", h, 0x78, 0)  # flags
    struct.pack_into("<I", h, 0x7C, zlib.crc32(bytes(h[:120])))
    return bytes(h)


# --- m1: an unrecognisable file found in a folder is skipped and counted, not fatal ---------------------


def test_m1_unrecognised_file_in_a_folder_is_skipped(tmp_path):
    (tmp_path / "logs").mkdir()
    (tmp_path / "logs" / "a.xml").write_text(XML.read_text())
    (tmp_path / "logs" / "agent.log").write_text("2026-01-01 agent started\n")
    out = tmp_path / "o"
    assert main(["convert", str(tmp_path / "logs"), "--out-dir", str(out), "--quiet"]) == 0
    rep = json.loads((out / "convert-report.json").read_text())
    assert rep["output"]["records_written"] == 18
    assert rep["input"]["files_skipped"] == 1 and rep["input"]["skip_reasons"]["unrecognised_file"] == 1
    assert main(["convert", str(tmp_path / "logs"), "--out-dir", str(out), "--quiet", "--fail-on", "skipped"]) == 1
    # a file named on the command line is still an input error
    assert main(["convert", str(tmp_path / "logs" / "agent.log"), "--out-dir", str(out), "--quiet"]) == 2


# --- m2: .evtx.gz ------------------------------------------------------------------------------------


def test_m2_gzipped_evtx_is_decompressed_before_parsing(tmp_path):
    p = tmp_path / "cut.evtx.gz"
    p.write_bytes(gzip.compress(evtx_header_only()))
    st = win.ReadStats()
    assert list(win.iter_events([p], "auto", st)) == []
    # parsed as EVTX (and found truncated), not refused as "not a readable EVTX file"
    assert st.error_kinds.get("evtx_truncated") == 1


# --- m3: UTF-16 and UTF-8-with-BOM XML / JSON ------------------------------------------------------------


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-le-bom", "utf-8-sig"])
def test_m3_bom_encoded_xml_is_read(tmp_path, encoding):
    text = XML.read_text()
    p = tmp_path / "x.xml"
    if encoding == "utf-16-le-bom":
        p.write_bytes(b"\xff\xfe" + text.encode("utf-16-le"))
    else:
        p.write_bytes(text.encode(encoding))
    assert win.sniff(p) == "xml"
    assert len(list(win.iter_events([p]))) == 18


def test_m3_utf16_json_lines_are_read(tmp_path):
    p = tmp_path / "w.ndjson"
    p.write_bytes((LOGS / "synthetic-winlogbeat.ndjson").read_text().encode("utf-16"))
    assert len(list(win.iter_events([p]))) == 18


# --- m4: a truncated EVTX file is reported -------------------------------------------------------------


def test_m4_truncated_evtx_is_counted(tmp_path):
    p = tmp_path / "cut.evtx"
    p.write_bytes(evtx_header_only(chunk_count=3))
    out = tmp_path / "o"
    assert main(["convert", str(p), "--out-dir", str(out), "--quiet"]) == 0
    rep = json.loads((out / "convert-report.json").read_text())
    assert rep["input"]["skip_reasons"] == {"evtx_truncated": 1}
    assert main(["convert", str(p), "--out-dir", str(out), "--quiet", "--fail-on", "skipped"]) == 1


# --- m5: an unclosed <Event> does not grow the buffer without bound ----------------------------------------


def test_m5_oversized_or_unclosed_event_is_bounded(monkeypatch, tmp_path):
    monkeypatch.setattr(win, "MAX_EVENT_BYTES", 4096)
    one = XML.read_text().splitlines()[1]
    big = "<Event><System><EventID>1</EventID></System><EventData><Data Name='x'>" + "A" * 50_000
    p = tmp_path / "x.xml"
    p.write_text(one + "\n" + big + "\n" + one + "\n")
    st = win.ReadStats()
    evs = list(win.iter_events([p], "auto", st))
    assert len(evs) == 2  # the two good events around the broken one
    assert st.error_kinds.get("xml_unclosed_event") == 1  # it never closes before the next <Event>
    r = tmp_path / "big.xml"
    r.write_text(one + "\n" + big + "</Data></EventData></Event>\n" + one + "\n")
    st = win.ReadStats()
    assert len(list(win.iter_events([r], "auto", st))) == 2
    assert st.error_kinds.get("xml_record_too_large") == 1
    q = tmp_path / "y.xml"
    q.write_text(one + "\n" + "<Event><System><EventID>1</EventID>")
    st = win.ReadStats()
    assert len(list(win.iter_events([q], "auto", st))) == 1
    assert st.error_kinds.get("xml_unclosed_event") == 1


# --- K1 (reader side) and m8: Winlogbeat documents -----------------------------------------------------------


def _wlb_docs() -> list[dict]:
    return [json.loads(x) for x in (LOGS / "synthetic-winlogbeat.ndjson").read_text().splitlines()]


def test_k1_ecs_only_document_is_marked():
    doc = _wlb_docs()[0]
    del doc["winlog"]["event_data"]
    ev = win.from_json_record(doc, uid="u", dataset="d")
    assert ev["collector"].get("winlog.event_data") == "absent"
    assert "winlog.event_data" not in win.from_json_record(_wlb_docs()[0], uid="u", dataset="d")["collector"]


def test_m8_winlogbeat_level_and_guid_case_match_evtx():
    xml = list(win.iter_events([XML]))
    wlb = list(win.iter_events([LOGS / "synthetic-winlogbeat.ndjson"]))
    for a, b in zip(xml, wlb, strict=True):
        assert a["System"]["Level"] == b["System"]["Level"] == "4"  # log.level "information" -> 4
    doc = _wlb_docs()[0]
    doc["winlog"]["event_data"]["ProcessGuid"] = "{ABCDEF01-2345-6789-ABCD-EF0123456789}"
    doc["winlog"]["activity_id"] = "{ABCDEF01-2345-6789-ABCD-EF0123456789}"
    ev = win.from_json_record(doc, uid="u", dataset="d")
    assert ev["EventData"]["ProcessGuid"] == "{abcdef01-2345-6789-abcd-ef0123456789}"
    assert ev["System"]["ActivityID"] == "{abcdef01-2345-6789-abcd-ef0123456789}"
