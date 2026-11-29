"""Dataset-level split assignment (DESIGN.md §7.4).

Split unit = dataset file. Assignment is a deterministic function of the
dataset id and a seed, so the split can be regenerated from public inputs.
Because the dataset list is public, test *membership* is not secret; what
stays private (not implemented in v0.1) is reviewed test gold and the G1
specs of held-out event types.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable


def assign(dataset_ids: Iterable[str], *, seed: str, test_fraction: float = 0.3) -> dict[str, str]:
    if not 0.0 < test_fraction < 1.0:
        raise ValueError("test_fraction must be in (0, 1)")
    ranked = sorted(dataset_ids, key=lambda d: hashlib.sha256(f"{seed}:{d}".encode()).hexdigest())
    n_test = round(len(ranked) * test_fraction)
    return {d: ("test" if i < n_test else "dev") for i, d in enumerate(ranked)}


def split_ids(assignment: dict[str, str], split: str) -> list[str]:
    return sorted(d for d, s in assignment.items() if s == split)
