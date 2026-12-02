# Synthetic Windows logs (SYNTHETIC)

Written by `scripts/make_synthetic_windows_logs.py`. Every value (host `WS01`,
user `alice`, paths, hashes, addresses from documentation ranges) is invented;
these are not real logs and say nothing about real detection rates. They exist
so the tests and the offline demo run without downloads.

The same 18 events in three shapes:

| File | Shape |
|---|---|
| `synthetic-windows.xml` | one `<Event>` per line (like Splunk `XmlWinEventLog`) |
| `synthetic-winlogbeat.ndjson` | Winlogbeat documents (`winlog.event_data`) |
| `synthetic-evtx-dump.ndjson` | `evtx_dump -o jsonl` shape (`{"Event": {"System": ...}}`) |
