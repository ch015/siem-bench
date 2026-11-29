import json
import zipfile

from siem_bench.adapters import otrf


def test_nxlog_layout_splits_sections(layout_events):
    ev = layout_events[0]
    assert ev["type_key"] == "sysmon:1"
    assert ev["source_format"] == "otrf-nxlog"
    assert ev["System"]["Computer"] == "ws01.lab.example.test"
    assert ev["System"]["EventRecordID"] == "1001"
    assert ev["System"]["ProcessID"] == "3520"
    assert ev["EventData"]["Image"].endswith("cmd.exe")
    # collector fields are separated and excluded from loss accounting
    for key in ("@timestamp", "Message", "EventReceivedTime", "AccountName", "Severity", "EventType"):
        assert key in ev["collector"]
        assert f"EventData.{key}" not in otrf.g0_leaves(ev)


def test_sysmon_registry_event_type_is_event_data(layout_events):
    other = layout_events[1]
    assert other["type_key"] == "sysmon:13"
    assert other["EventData"]["EventType"] == "SetValue"
    renamed = layout_events[4]
    assert renamed["EventData"]["EventType"] == "SetValue"
    assert renamed["collector"]["EventTypeOrignal"] == "INFO"


def test_native_name_layout(layout_events):
    ev = layout_events[2]
    assert ev["type_key"] == "sysmon:3"
    assert ev["System"]["ProviderName"] == "Microsoft-Windows-Sysmon"
    assert ev["System"]["Computer"] == "dc01.lab.example.test"
    assert "ProcessId" not in ev["EventData"]
    assert ev["collector"]["type"] == "nxlog-synthetic"


def test_channel_only_layout_infers_type_without_inventing_fields(layout_events):
    ev = layout_events[3]
    assert ev["type_key"] == "security:4688"
    assert ev["provider_from"] == "channel"
    assert ev["source_format"] == "otrf-channel-only"
    assert "ProviderName" not in ev["System"]


def test_iter_zip_skips_macosx_and_non_json(tmp_path):
    p = tmp_path / "d.zip"
    rec = {"SourceName": "Microsoft-Windows-Sysmon", "EventID": "11", "Channel": "x"}
    with zipfile.ZipFile(p, "w") as zf:
        zf.writestr("d.json", json.dumps(rec) + "\n\n" + json.dumps(rec) + "\n")
        zf.writestr("__MACOSX/._d.json", b"\x00\x05\x16\x07binary")
        zf.writestr("capture.pcapng", b"\x0a\x0d\x0d\x0a")
    events = list(otrf.iter_zip(p, "d"))
    assert [e["type_key"] for e in events] == ["sysmon:11", "sysmon:11"]
    assert events[0]["uid"] == "d:d.json:1" and events[1]["uid"] == "d:d.json:3"
