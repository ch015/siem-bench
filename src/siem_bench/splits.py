"""Dataset-level split assignment (DESIGN.md §7.4).

* **Split unit = simulation group** (review M3). Registry files that share
  an OTRF metadata id (same simulation) or a file name (host/network
  captures of one run) are joined into one group with union-find, and the
  whole group goes to one split.
* **Stable assignment.** A group goes to ``test`` iff
  ``sha256(seed:group_key) / 2**256 < test_fraction``. Adding datasets never
  moves existing ones (the old rank-based assignment did).
* **Pinned.** ``siem-bench splits --write`` stores the assignment with the
  registry's SHA-256 in ``specs/splits/``; experiments read that file.

Dataset membership of the test split is public (the registry is public);
what is meant to stay private is reviewed test gold and held-out type
specs (DESIGN.md §4.4).
"""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from collections.abc import Iterable
from pathlib import Path, PurePosixPath
from typing import Any

from siem_bench.datasets.registry import DatasetFile, Registry


def _unit(seed: str, key: str) -> float:
    return int(hashlib.sha256(f"{seed}:{key}".encode()).hexdigest(), 16) / 2**256


def assign_keys(keys: dict[str, str], *, seed: str, test_fraction: float = 0.3) -> dict[str, str]:
    """Map dataset id -> split, given dataset id -> group key."""
    if not 0.0 < test_fraction < 1.0:
        raise ValueError("test_fraction must be in (0, 1)")
    return {d: ("test" if _unit(seed, k) < test_fraction else "dev") for d, k in sorted(keys.items())}


def assign(dataset_ids: Iterable[str], *, seed: str, test_fraction: float = 0.3) -> dict[str, str]:
    """Each id is its own group."""
    return assign_keys({d: d for d in dataset_ids}, seed=seed, test_fraction=test_fraction)


def group_keys(files: Iterable[DatasetFile]) -> dict[str, str]:
    """Union files that share a metadata id or a file name; key = smallest member label."""
    files = list(files)
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        while parent.setdefault(x, x) != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[max(ra, rb)] = min(ra, rb)

    for f in files:
        node = f"file:{f.id}"
        union(node, f"name:{PurePosixPath(f.path).name}")
        if f.metadata:
            union(node, f"meta:{f.metadata}")
    members: dict[str, list[str]] = defaultdict(list)
    for f in files:
        members[find(f"file:{f.id}")].append(f.id)
    out = {}
    for ids in members.values():
        key = "group:" + min(ids)
        for i in ids:
            out[i] = key
    return dict(sorted(out.items()))


def assign_registry(reg: Registry, *, seed: str, test_fraction: float = 0.3) -> dict[str, str]:
    return assign_keys(group_keys(reg.files), seed=seed, test_fraction=test_fraction)


def split_ids(assignment: dict[str, str], split: str) -> list[str]:
    return sorted(d for d, s in assignment.items() if s == split)


def select(ids: Iterable[str], *, n: int, seed: str) -> list[str]:
    """Deterministic selection stratified by tactic (first path segment), round-robin (review m9)."""
    by_tactic: dict[str, list[str]] = defaultdict(list)
    for i in ids:
        by_tactic[i.split("/", 1)[0]].append(i)
    queues = {t: sorted(v, key=lambda d: hashlib.sha256(f"{seed}:{d}".encode()).hexdigest()) for t, v in by_tactic.items()}
    order = sorted(queues, key=lambda t: hashlib.sha256(f"{seed}:{t}".encode()).hexdigest())
    chosen: list[str] = []
    while len(chosen) < n and any(queues.values()):
        for t in order:
            if queues[t] and len(chosen) < n:
                chosen.append(queues[t].pop(0))
    return sorted(chosen)


def split_document(reg: Registry, registry_path: str | Path, *, seed: str, test_fraction: float) -> dict[str, Any]:
    keys = group_keys(reg.files)
    return {
        "registry": reg.id,
        "registry_sha256": hashlib.sha256(Path(registry_path).read_bytes()).hexdigest(),
        "seed": seed,
        "test_fraction": test_fraction,
        "method": "union(metadata id, file name) groups; test iff sha256(seed:group)/2^256 < test_fraction",
        "groups": keys,
        "assignment": assign_keys(keys, seed=seed, test_fraction=test_fraction),
    }


def load_split_file(path: str | Path, registry_path: str | Path) -> dict[str, Any]:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    actual = hashlib.sha256(Path(registry_path).read_bytes()).hexdigest()
    if doc.get("registry_sha256") != actual:
        raise ValueError(f"split file {path} was made for another registry version ({doc.get('registry_sha256')} != {actual})")
    return doc
