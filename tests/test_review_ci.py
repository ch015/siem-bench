"""Regression test for IMPL-REVIEW m14: CI actions are pinned to commit SHAs."""

import re


def test_m14_actions_pinned_by_sha(root):
    text = (root / ".github/workflows/ci.yml").read_text()
    uses = re.findall(r"uses:\s*(\S+)", text)
    assert uses
    for u in uses:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", u), u
