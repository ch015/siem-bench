"""Lower-bound baseline: every event becomes a Base Event with all fields in ``unmapped``.

It classifies nothing and normalizes nothing, so Field F1 should be near 0
while Source Field Coverage is high (everything is kept, nothing is
queryable). Useful as a sanity check for the scorers.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from siem_bench import __version__, jsonutil
from siem_bench.mapping import transforms


class UnmappedBaselineMapper:
    name = "unmapped-baseline"
    description = "Base Event with all source fields in unmapped (lower bound)"

    def fingerprint(self) -> str:
        return jsonutil.sha256_bytes(f"siem-bench {__version__}\n".encode() + Path(__file__).read_bytes())

    def map(self, event: dict[str, Any]) -> dict[str, Any] | None:
        src = {"System": event.get("System", {}), "EventData": event.get("EventData", {})}
        unmapped = {}
        for section in ("System", "EventData"):
            for k, v in src[section].items():
                if not transforms.is_empty(v):
                    unmapped[k] = str(v)
        time = transforms.t_epoch_ms(event.get("System", {}).get("TimeCreated")) or transforms.t_epoch_ms(
            event.get("collector", {}).get("@timestamp")
        )
        out: dict[str, Any] = {
            "class_uid": 0,
            "category_uid": 0,
            "activity_id": 0,
            "type_uid": 0,
            "severity_id": 1,
            "metadata": {"product": {"name": "unknown"}, "version": "1.10.0"},
            "raw_data": jsonutil.dumps(src),
            "unmapped": unmapped,
        }
        if time is not None:
            out["time"] = time
        return out
