"""Regression tests for IMPL-REVIEW-v0.3 n3, n4 (documentation)."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_n3_readme_explains_locked_tool_install():
    readme = (ROOT / "README.md").read_text()
    assert "uv export" in readme and "--constraints" in readme


def test_n4_design_sentence_is_complete():
    assert "이 차이 하나에서 나왔다 나머지" not in (ROOT / "DESIGN.md").read_text()
