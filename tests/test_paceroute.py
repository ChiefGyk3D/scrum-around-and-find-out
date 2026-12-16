# SPDX-License-Identifier: Apache-2.0
"""Tests for the pure pace dispatch rule."""

import pytest

from safo import pace, paceroute
from safo.cyber_tier import CYBER_CLASSES


@pytest.mark.parametrize("mode", pace.MODES)
@pytest.mark.parametrize("cls", [*pace._ROUTES, *sorted(CYBER_CLASSES)])
def test_routes_match_pace(cls: str, mode: str) -> None:
    findings = paceroute.route_findings(f"class: {cls}", True, mode)
    letter = pace.route(cls, mode)
    assert bool(findings) == (letter != "C")
    if findings:
        assert f"route {letter}" in findings[0][1]


@pytest.mark.parametrize(
    ("cls", "command"),
    [
        ("implementer-specified", "safo-codex-run --class implementer --prompt-file FILE --worktree DIR"),
        ("second-review", "safo-codex-run --class review --prompt-file FILE --worktree DIR"),
        ("text-local", 'llm-local --task LABEL "PROMPT" < /dev/null'),
        ("merge-ci-wait", "run it yourself as a background command, no agent"),
        ("security", "~/.local/bin/ai-run bash SCRIPT (the Daybreak path)"),
    ],
)
def test_commands(cls: str, command: str) -> None:
    assert command in paceroute.route_findings(f"class: {cls}", True, "hard")[0][1]


def test_override_and_fences() -> None:
    prompt = "class: text-local\nroute-override: justified reason"
    assert paceroute.override_reason(prompt) == "justified reason"
    assert not paceroute.route_findings(prompt, True, "hard", approved=True)
    for reason in ("12345678901", "1234567!!!!!"):
        assert paceroute.route_findings(f"class: text-local\nroute-override: {reason}", True, "hard")
    assert paceroute.parse_class("```\nclass: text-local\n```") is None
    assert paceroute.parse_override("```\nroute-override: justified reason\n```") is None


@pytest.mark.parametrize("mode", pace.MODES)
def test_missing_and_unknown_class(mode: str) -> None:
    for prompt in ("nothing", "class: invented"):
        findings = paceroute.route_findings(prompt, True, mode)
        assert bool(findings) == (mode != "normal")
        if findings:
            assert findings == [(paceroute.PACE_ROUTE, paceroute.MISSING_TEXT)]
    assert not paceroute.route_findings("nothing", False, mode)


def test_unified_class_marker_style_and_conflict_rejection() -> None:
    assert paceroute.parse_class("  Class: TEXT-LOCAL") == "text-local"
    assert paceroute.parse_class("  Task-Class: TEXT-LOCAL") == "text-local"
    assert paceroute.parse_class("  Class: TEXT-LOCAL\ntask-class: text-local") == "text-local"
    assert paceroute.parse_class("  Class: TEXT-LOCAL\nclass: mechanical") is None
    assert paceroute.parse_class("class: invalid\nclass: text-local") is None
    assert paceroute.parse_override("  Route-Override: justified reason") == "justified reason"


@pytest.mark.parametrize("mode", pace.MODES)
def test_conflicting_class_and_task_class_rejected_in_every_mode(mode: str) -> None:
    prompt = "class: implementer-specified\ntask-class: live-host\nwork"
    assert paceroute.parse_class(prompt) is None
    findings = paceroute.route_findings(prompt, True, mode)
    assert findings == [(paceroute.PACE_ROUTE, paceroute.CONFLICTING_TEXT)]


def test_findings_do_not_echo_brief_or_invalid_mode() -> None:
    secret = "private-brief-sentinel"
    for cls in [*pace._ROUTES, *sorted(CYBER_CLASSES), "invented"]:
        for mode in (*pace.MODES, secret):
            for _, text in paceroute.route_findings(f"{secret}\nclass: {cls}", True, mode):
                assert secret not in text
                assert text.startswith("pace-route:")
    assert not paceroute.route_findings("class: design-judgment", True, "hard")


def test_missing_lists_every_accepted_class() -> None:
    from safo.cyber_tier import CYBER_CLASSES

    message = paceroute.MISSING_TEXT
    for name in set(pace._ROUTES) | CYBER_CLASSES:
        assert name in message


@pytest.mark.parametrize(
    "name,expected",
    [
        ("public-copy", "copy"),
        ("implementer-specified", "implementer"),
        ("mechanical", "implementer"),
        ("second-review", "review"),
    ],
)
def test_codex_policy_for_each_x_route(name: str, expected: str) -> None:
    assert f"--class {expected} " in paceroute.route_findings(f"class: {name}", True, "lockdown")[0][1]


@pytest.mark.parametrize("agent", ["implementer", "generalist", "cloud-engineer", "devops-engineer"])
def test_live_host_allowed(agent: str) -> None:
    assert not paceroute.route_findings("class: live-host", True, "lockdown", subagent_type=agent)


@pytest.mark.parametrize("agent", ["reviewer", "researcher", "analyst", "adversarial-reviewer"])
def test_live_host_denied(agent: str) -> None:
    findings = paceroute.route_findings("class: live-host", True, "hard", subagent_type=agent)
    assert "may not declare class live-host" in findings[0][1]
