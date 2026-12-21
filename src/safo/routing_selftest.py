# SPDX-License-Identifier: Apache-2.0
"""Exercise dispatch routing without reading local configuration or state."""

from collections.abc import Callable
from dataclasses import dataclass

from safo import hooks, pace, paceroute, routing_health
from safo.agentsfile import Agent, AgentsFile, Hooks

TEST_TOKEN = "routing-test-approval"  # noqa: S105


@dataclass(frozen=True)
class Case:
    name: str
    mode: str
    brief_text: str
    model: str
    expected_decision: str
    expected_rules: tuple[str, ...]
    expected_route_letter: str | None = None
    reason: str = ""
    override: str | None = None
    subagent_type: str | None = None


CASES = (
    Case(
        "implementer", "hard", "class: implementer-specified", "sonnet", "deny", ("pace-route",), "X", "safo-codex-run"
    ),
    Case("merge-wait", "hard", "class: merge-ci-wait", "sonnet", "deny", ("pace-route",), "S", "background command"),
    Case("local", "hard", "class: text-local", "haiku", "deny", ("pace-route",), "L", "llm-local"),
    Case("design", "hard", "class: design-judgment", "sonnet", "allow", (), "C"),
    Case(
        "override",
        "hard",
        f"class: implementer-specified\nroute-override: justified reason\n{TEST_TOKEN}",
        "sonnet",
        "allow",
        (),
        "X",
        override="justified reason",
    ),
    Case(
        "override-needs-token",
        "hard",
        "class: implementer-specified\nroute-override: justified reason",
        "sonnet",
        "deny",
        ("pace-route",),
        "X",
    ),
    Case(
        "short-override",
        "hard",
        f"class: implementer-specified\nroute-override: short\n{TEST_TOKEN}",
        "sonnet",
        "deny",
        ("pace-route",),
        "X",
    ),
    Case("missing-hard", "hard", "nothing", "sonnet", "deny", ("pace-route",)),
    Case("missing-normal", "normal", "nothing", "sonnet", "allow", ()),
    Case("unknown", "unknown", "class: implementer-specified", "sonnet", "deny", ("pace-route",), "X"),
    Case(
        "type-mismatch",
        "normal",
        "class: design-judgment",
        "sonnet",
        "deny",
        ("pace-route",),
        "C",
        subagent_type="implementer",
    ),
    Case("live-host", "lockdown", "class: live-host", "sonnet", "allow", (), "C", subagent_type="implementer"),
    Case("type-reviewer", "normal", "class: second-review", "sonnet", "allow", (), "C", subagent_type="reviewer"),
    Case(
        "type-unlisted",
        "normal",
        "class: implementer-specified",
        "sonnet",
        "deny",
        ("pace-route",),
        "C",
        subagent_type="unlisted-example",
    ),
    Case(
        "unlisted-type",
        "normal",
        "class: design-judgment",
        "sonnet",
        "deny",
        ("pace-route",),
        "C",
        subagent_type="unlisted-example",
    ),
    Case("codex", "hard", "class: implementer-specified", "codex", "allow", (), "X"),
)

PINNED_ROUTES = {
    "public-copy": ("X", "X", "X", "X", "X"),
    "text-local": ("L", "L", "L", "L", "L"),
    "implementer-specified": ("C", "X", "X", "X", "X"),
    "implementer-network": ("C", "C", "C", "C", "C"),
    "implementer-security": ("C", "X", "X", "X", "X"),
    "second-review": ("C", "X", "X", "X", "X"),
    "mechanical": ("C", "C", "C", "L", "X"),
    "design-judgment": ("C", "C", "C", "C", "C"),
    "live-host": ("C", "C", "C", "C", "C"),
    "web-read": ("C", "C", "C", "C", "C"),
    "merge-ci-wait": ("S", "S", "S", "S", "S"),
}
DOC = AgentsFile(
    tuple(Agent(m, m, k, "test", m) for m, k in (("sonnet", "claude"), ("haiku", "claude"), ("codex", "codex"))),
    (),
    (),
    (),
    hooks=Hooks(approval_token=TEST_TOKEN, approval_method="token"),
)


def check_case(case: Case) -> list[str]:
    verdict = hooks.check_dispatch(
        DOC,
        {"prompt": case.brief_text, "model": case.model, "subagent_type": case.subagent_type},
        False,
        pace_mode_override=case.mode,
        data_class="public",
    )
    errors = []
    if hooks.decide(verdict, "block") != case.expected_decision:
        errors.append("wrong decision")
    if verdict.rules != case.expected_rules:
        errors.append(f"wrong rules: {verdict.rules}")
    if case.expected_route_letter is not None and verdict.pace_route != case.expected_route_letter:
        errors.append("wrong route")
    if case.reason and case.reason not in " ".join(verdict.reasons):
        errors.append("missing route command")
    if verdict.pace_override != case.override:
        errors.append("wrong override")
    return errors


def _unknown_failures(router: Callable[[str, object], str]) -> list[str]:
    return [cls for cls, row in PINNED_ROUTES.items() if router(cls, "unknown") != row[2]]


def _broken_stub_failures() -> list[str]:
    return _unknown_failures(lambda cls, mode: "broken")


EXTRA_NAMES = ("route-table", "unknown-routes", "required-rules", "rule-policy", "broken-stub")


def run_selftest() -> list[str]:
    failures = []
    for case in CASES:
        try:
            errors = check_case(case)
        except Exception as exc:
            errors = [f"check raised {type(exc).__name__}"]
        if errors:
            failures.append(f"{case.name}: {', '.join(errors)}")
    checks: tuple[tuple[str, Callable[[], bool]], ...] = (
        ("route-table", lambda: pace._ROUTES == PINNED_ROUTES),
        ("unknown-routes", lambda: not _unknown_failures(pace.route)),
        ("required-rules", lambda: set(routing_health.REQUIRED_RULES) <= set(hooks.RULES)),
        (
            "rule-policy",
            lambda: (
                paceroute.PACE_ROUTE not in hooks.ALWAYS_BLOCK + hooks.WARN_ONLY
                and hooks.decide(hooks.Verdict((paceroute.PACE_ROUTE,), ("reason",), "sonnet", False, False), "block")
                == "deny"
            ),
        ),
        ("broken-stub", lambda: bool(_broken_stub_failures())),
    )
    for name, check in checks:
        try:
            passed = check()
        except Exception:
            passed = False
        if not passed:
            failures.append(f"{name}: check failed")
    return failures
