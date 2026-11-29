"""Sigma evaluator semantics on synthetic rules and records (offline)."""

from __future__ import annotations

import pytest

from siem_bench.detection import evaluator as ev
from siem_bench.detection import pipelines as pl


def rule(detection: str, logsource: str = "{category: process_creation, product: windows}") -> str:
    return f"""
title: t
id: 00000000-0000-4000-8000-000000000001
status: test
logsource: {logsource}
detection:
{detection}
"""


def fires(text: str, record: dict, pipeline=None) -> bool:
    c = pl.convert(text, pipeline)
    assert c.ok, c.detail
    return c.predicate(ev.OcsfAccessor(record))


def test_wildcards_are_case_insensitive_and_whole_value():
    r = rule("  s:\n    Image|endswith: '\\cmd.exe'\n  condition: s")
    assert fires(r, {"Image": "C:\\WINDOWS\\System32\\CMD.EXE"})
    assert not fires(r, {"Image": "C:\\cmd.exe.bak"})
    # Sigma escaping: a backslash before * escapes the wildcard, so a path separator before * is written \\\\
    r2 = rule("  s:\n    Image: 'c:\\windows\\\\*.exe'\n  condition: s")
    assert fires(r2, {"Image": "C:\\Windows\\x.exe"})
    assert not fires(r2, {"Image": "D:\\Windows\\x.exe"})
    literal = rule("  s:\n    Image: 'a\\*b'\n  condition: s")
    assert fires(literal, {"Image": "a*b"}) and not fires(literal, {"Image": "axb"})


def test_cased_modifier_is_case_sensitive():
    r = rule("  s:\n    CommandLine|contains|cased: 'Invoke'\n  condition: s")
    assert fires(r, {"CommandLine": "x Invoke y"})
    assert not fires(r, {"CommandLine": "x invoke y"})


def test_numbers_compare_with_strings_and_ints():
    r = rule("  s:\n    DestinationPort: 445\n  condition: s", "{category: network_connection, product: windows}")
    assert fires(r, {"DestinationPort": "445"})
    assert fires(r, {"DestinationPort": 445})
    assert not fires(r, {"DestinationPort": "4450"})


def test_regex_cidr_and_compare():
    assert fires(rule("  s:\n    CommandLine|re: '-e(nc)?\\s'\n  condition: s"), {"CommandLine": "powershell -enc AAA"})
    assert fires(rule("  s:\n    DestinationIp|cidr: '10.0.0.0/8'\n  condition: s"), {"DestinationIp": "10.1.2.3"})
    assert not fires(rule("  s:\n    DestinationIp|cidr: '10.0.0.0/8'\n  condition: s"), {"DestinationIp": "-"})
    assert fires(rule("  s:\n    Port|gte: 1024\n  condition: s"), {"Port": "5000"})
    assert not fires(rule("  s:\n    Port|gte: 1024\n  condition: s"), {"Port": "80"})


def test_null_exists_and_fieldref():
    assert fires(rule("  s:\n    ParentImage: null\n  condition: s"), {"Image": "a"})
    assert fires(rule("  s:\n    ParentImage: null\n  condition: s"), {"ParentImage": ""})
    assert not fires(rule("  s:\n    ParentImage: null\n  condition: s"), {"ParentImage": "x"})
    assert fires(rule("  s:\n    ParentImage|exists: true\n  condition: s"), {"ParentImage": "x"})
    assert fires(rule("  s:\n    Image|fieldref: ParentImage\n  condition: s"), {"Image": "A", "ParentImage": "a"})


def test_lists_match_any_element_and_not_negates_any():
    rec = {"file": {"hashes": [{"value": "AAA"}, {"value": "BBB"}]}}
    r = rule("  s:\n    file.hashes.value: bbb\n  condition: s")
    assert fires(r, rec)
    assert not fires(rule("  s:\n    file.hashes.value: bbb\n  condition: not s"), rec)


def test_all_modifier_and_keywords():
    r = rule("  s:\n    CommandLine|contains|all: ['a1', 'b2']\n  condition: s")
    assert fires(r, {"CommandLine": "a1 b2"})
    assert not fires(r, {"CommandLine": "a1"})
    k = rule("  keywords:\n    - 'mimikatz'\n  condition: keywords")
    assert fires(k, {"x": {"y": "run MIMIKATZ now"}})


def test_windash_expansion():
    r = rule("  s:\n    CommandLine|windash|contains: ' -enc '\n  condition: s")
    assert fires(r, {"CommandLine": "x /enc y"})
    assert fires(r, {"CommandLine": "x -enc y"})


def test_unsupported_constructs_are_reported():
    c = pl.convert(rule("  s:\n    CommandLine|expand: '%placeholder%'\n  condition: s"), None)
    assert not c.ok and c.reason == "unsupported"


def test_native_accessor_aliases_and_collector_exclusion():
    e = {"System": {"ProviderName": "P", "EventID": 1}, "EventData": {"Image": "i"}, "collector": {"Message": "m"}}
    acc = ev.NativeAccessor(e)
    assert acc.get("Provider_Name") == ["P"]
    assert acc.get("EventID") == [1]
    assert acc.get("Message") == []
    assert "m" not in list(acc.all_values())
