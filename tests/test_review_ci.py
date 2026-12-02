"""Regression test for IMPL-REVIEW m14: CI actions are pinned to commit SHAs."""

import re


def test_m14_actions_pinned_by_sha(root):
    text = (root / ".github/workflows/ci.yml").read_text()
    uses = re.findall(r"uses:\s*(\S+)", text)
    assert uses
    for u in uses:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", u), u


def test_ci_uses_no_secrets_and_keeps_live_llm_off(root):
    text = (root / ".github/workflows/ci.yml").read_text()
    assert "secrets." not in text
    assert 'SIEM_BENCH_LLM_LIVE: "0"' in text
    assert "ANTHROPIC_API_KEY" not in text
    # v0.3: network data steps only in the manual real-use job, never on push / pull_request
    default_job, _, real_use = text.partition("\n  real-use:\n")
    assert "fetch" not in default_job and "real_use.sh" not in default_job
    assert "if: github.event_name == 'workflow_dispatch' && inputs.real_use" in real_use
