"""v0.3 tier-1 fields computed from Sigma rules (hand-checked on synthetic rules) and the packaged SigmaHQ result."""

from __future__ import annotations

import json
from pathlib import Path

from siem_bench.detection import tiers
from siem_bench.detection.rules import load_rule_files

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "tests" / "fixtures" / "v03-rules"
TIERS_FILE = ROOT / "src" / "siem_bench" / "data" / "tiers" / "sigmahq-r2026-07-01.json"


def test_tiers_from_rules_hand_checked():
    doc = tiers.compute(load_rule_files(RULES))
    t = doc["types"]
    assert t["sysmon:10"] == {"EventData.TargetImage": 2, "EventData.CallTrace": 1, "EventData.GrantedAccess": 1}
    assert t["sysmon:1"] == {"EventData.Image": 2, "EventData.CommandLine": 1, "EventData.ParentImage": 1}
    # the Security audit pipeline renames Image -> NewProcessName, ParentImage -> ParentProcessName on 4688
    assert t["security:4688"] == {"EventData.NewProcessName": 2, "EventData.CommandLine": 1, "EventData.ParentProcessName": 1}
    assert t["service control manager:7045"] == {"EventData.ImagePath": 1, "System.ProviderName": 1}
    # a service rule counts only for the event IDs it names
    assert t["security:4625"] == {"EventData.Status": 1} and "security:4624" not in t
    assert t["microsoft-windows-powershell:4104"] == {"EventData.ScriptBlockText": 1}


def test_packaged_tiers_file_matches_the_pinned_rules_header():
    doc = json.loads(TIERS_FILE.read_text())
    assert doc["source"]["commit"] == "552f3fee420ef232a8e5790c4fae591847e32347"
    assert doc["rules"]["files"] == 2403 and doc["rules"]["selected"] == 2121
    assert "EventData.CommandLine" in doc["types"]["sysmon:1"]
