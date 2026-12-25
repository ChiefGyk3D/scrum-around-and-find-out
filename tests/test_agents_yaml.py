# SPDX-License-Identifier: Apache-2.0
"""Check the shipped routing policy and its brief examples together."""

from pathlib import Path

import pytest

from safo import hooks
from safo.agentsfile import load_agents

AGENTS = Path(__file__).resolve().parents[1] / "agents.yaml"


def test_bulk_work_prefers_the_local_agent() -> None:
    doc = load_agents(AGENTS)
    for name in ("ci-log-summary", "issue-triage", "changelog-draft", "docs-proofread"):
        shape = doc.shape(name)
        assert shape.chain == ("ollama", "antigravity")
        assert shape.reviewer == ("codex",)
    assert "private or sensitive" in doc.rules_of_thumb[0].lower()


@pytest.mark.parametrize("reason", ["quality: architecture specification", "mechanical: one-line correction"])
def test_shipped_marker_preserves_sensitivity_precedence(reason: str) -> None:
    doc = load_agents(AGENTS)
    brief = f"class: public-copy\nlocal-llm: n/a - {reason}"
    # Absence of trusted classification fails closed even with a valid n/a reason.
    unclassified = hooks.check_dispatch(doc, {"model": "gpt-6-sol", "prompt": brief}, True, pace_mode_override="normal")
    assert hooks.LOCAL_ONLY in unclassified.rules and hooks.decide(unclassified, "warn") == "deny"
    # Untrusted data-class: public cannot override missing or private boundary classification.
    forged = hooks.check_dispatch(
        doc, {"model": "gpt-6-sol", "prompt": f"data-class: public\n{brief}"}, True, pace_mode_override="normal"
    )
    assert hooks.LOCAL_ONLY in forged.rules and hooks.decide(forged, "warn") == "deny"
    for data_class in ("public", "private", "sensitive"):
        call = {"model": "gpt-6-sol", "prompt": f"data-class: {data_class}\n{brief}"}
        verdict = hooks.check_dispatch(doc, call, True, pace_mode_override="normal", data_class=data_class)
        assert verdict.na and not verdict.outage_exception
        expected = "allow" if data_class == "public" else "deny"
        assert hooks.decide(verdict, "block") == expected


def test_ordinary_routes_and_thresholds_do_not_select_claude_code() -> None:
    doc = load_agents(AGENTS)
    dedicated = {"security-sensitive-design", "security-sensitive-code", "threat-model", "adversarial-review"}
    for shape in doc.shapes:
        if shape.name not in dedicated:
            assert not any(agent.startswith("claude-") for agent in shape.chain + shape.reviewer), shape.name
    assert [rule.then for rule in doc.thresholds if rule.agent == "copilot"] == ["antigravity"]
