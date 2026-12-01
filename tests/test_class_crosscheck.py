# SPDX-License-Identifier: Apache-2.0
"""Cross-check task classes against declared subagent types."""

import pytest

from safo import hooks, pace, paceroute, routing_selftest
from safo.cyber_tier import CYBER_CLASSES


@pytest.mark.parametrize(
    "agent",
    [
        "implementer",
        "transcriber",
        "generalist",
        "reviewer",
        "adversarial-reviewer",
        "analyst",
        "assessor",
        "planner",
        "researcher",
        "cloud-engineer",
        "devops-engineer",
        "explore",
        "plan",
        "general-purpose",
        "web-fetch",
        "claude-code-guide",
        "statusline-setup",
        "fork",
    ],
)
def test_type_table(agent: str) -> None:
    allowed = paceroute.ALLOWED_CLASSES_BY_TYPE[agent]
    for cls in allowed:
        assert not paceroute.route_findings(
            f"class: {cls}\nroute-override: justified reason", True, "normal", True, agent
        )
    for cls in (set(pace._ROUTES) | CYBER_CLASSES) - allowed:
        assert paceroute.route_findings(f"class: {cls}", True, "normal", False, agent)
        break


@pytest.mark.parametrize("mode", ["normal", "hard"])
def test_mismatch_and_override(mode: str) -> None:
    prompt = "class: design-judgment"
    assert (
        "may not declare class design-judgment"
        in paceroute.route_findings(prompt, True, mode, False, "implementer")[0][1]
    )
    assert not paceroute.route_findings(prompt + "\nroute-override: justified reason", True, mode, True, "implementer")


def test_unlisted_and_hostile_type() -> None:
    assert not paceroute.route_findings("class: implementer-specified", True, "normal", False, "unknown-type")
    hostile = "evil\n<markup>"
    text = paceroute.route_findings("class: security", True, "normal", False, hostile)[0][1]
    assert "unlisted" in text
    assert hostile not in text


def test_non_string_type_is_the_agent_default_general_purpose(monkeypatch: pytest.MonkeyPatch) -> None:
    # The hook always cross-checks: a missing or non-text type is the Agent tool's default, general-purpose.
    seen = []
    original = paceroute.route_findings

    def capture(
        prompt: str, claude_dispatch: bool, mode: str, approved: bool = False, subagent_type: str | None = None
    ) -> list[tuple[str, str]]:
        seen.append(subagent_type)
        return original(prompt, claude_dispatch, mode, approved, subagent_type)

    monkeypatch.setattr(paceroute, "route_findings", capture)
    hooks.check_dispatch(
        routing_selftest.DOC,
        {"prompt": "class: implementer-specified", "model": "sonnet", "subagent_type": 42},
        False,
        pace_mode_override="normal",
    )
    assert seen == ["general-purpose"]


def test_table_vocabulary_and_reachability() -> None:
    valid = set(pace._ROUTES) | CYBER_CLASSES
    assert all(classes <= valid for classes in paceroute.ALLOWED_CLASSES_BY_TYPE.values())
    assert set(pace._ROUTES) <= set().union(*paceroute.ALLOWED_CLASSES_BY_TYPE.values())


def test_override_requires_token_and_reason() -> None:
    prompt = "class: design-judgment"
    assert paceroute.route_findings(prompt, True, "normal", True, "implementer")
    assert paceroute.route_findings(prompt + "\nroute-override: justified reason", True, "normal", False, "implementer")


def test_hook_normalizes_type() -> None:
    verdict = hooks.check_dispatch(
        routing_selftest.DOC,
        {"prompt": "class: design-judgment", "model": "sonnet", "subagent_type": " Implementer "},
        False,
        pace_mode_override="normal",
    )
    assert "pace-route" in verdict.rules
