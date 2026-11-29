"""Event-type profile of G0 events (reproduces DESIGN.md §4.1.1)."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable
from typing import Any


def profile(events: Iterable[dict[str, Any]]) -> dict[str, Any]:
    types: Counter = Counter()
    datasets_per_type: dict[str, set] = defaultdict(set)
    layouts: Counter = Counter()
    total = 0
    for ev in events:
        total += 1
        types[ev["type_key"]] += 1
        datasets_per_type[ev["type_key"]].add(ev["dataset"])
        layouts[ev["source_format"]] += 1
    return {
        "records": total,
        "layouts": dict(sorted(layouts.items())),
        "types": [
            {"type_key": t, "records": n, "datasets": len(datasets_per_type[t])}
            for t, n in sorted(types.items(), key=lambda kv: (-kv[1], kv[0]))
        ],
    }
