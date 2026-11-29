from __future__ import annotations

from pathlib import Path

import pytest

from siem_bench.adapters import otrf
from siem_bench.gold.spec import load_specs
from siem_bench.ocsf import load_schema

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).resolve().parent / "fixtures"


@pytest.fixture(scope="session")
def root() -> Path:
    return ROOT


@pytest.fixture(scope="session")
def schema():
    return load_schema("C1")


@pytest.fixture(scope="session")
def specs():
    return load_specs(ROOT / "specs/gold/dev")


@pytest.fixture(scope="session")
def layout_events():
    return list(otrf.iter_jsonl(FIXTURES / "otrf_layouts.jsonl", "fixture"))


@pytest.fixture(scope="session")
def sample_events():
    events = []
    for p in sorted((ROOT / "examples/sample").glob("synthetic-*.jsonl")):
        events.extend(otrf.iter_jsonl(p, p.stem))
    return events
