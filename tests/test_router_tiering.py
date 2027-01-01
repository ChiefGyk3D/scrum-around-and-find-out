# SPDX-License-Identifier: Apache-2.0
"""Routing policy, without a provider call or dependence on live quota files."""

from dataclasses import replace
from pathlib import Path

import pytest

from agentsdata import agents_dict
from safo import cyber_tier, hooks, multipool, router, router_activity, router_guard, router_telemetry
from safo.agentsfile import parse_agents
from safo.envelope import Action
from safo.errors import ConfigError


@pytest.mark.parametrize("task", ("docs", "rebase", "threads", "sync"))
def test_mechanical(task: str) -> None:
    decision = router.route_task(task)
    assert (decision.tier, decision.model) == ("T0_MECHANICAL", "gemini-helium-low")
    assert decision.overflow == ("codex:implementer", "kimi:leased", "claude-sonnet-5-5-low")


def test_scope() -> None:
    for size in ("XS", "S"):
        assert router.route_task("implementer", size).model == "gemini-helium-high"
    assert router.route_task("review-wrapper").tier == "T1_SMALL"
    standard = router.route_task("implementer", "M")
    assert standard.model == "gemini-4-hydrogen-medium"
    assert standard.overflow[-1] == "claude-sonnet-5-5-medium"
    for size in ("L", "XL"):
        assert router.route_task("implementer", size).model == "gemini-pro-orchestrator-neon"
    for label in ("architecture", "multi-module"):
        assert router.route_task("implementer", "S", labels=[label]).tier == "T3_COMPLEX"
    assert router.route_task("implementer", "S", file_count=4).tier == "T2_STANDARD"
    assert router.route_task("implementer", "S", diff_lines=500).tier == "T3_COMPLEX"


def test_all_router_models_support_lead_advice(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from safo import lead_advice

    settings = router.settings(tmp_path)
    monkeypatch.setattr(router, "settings", lambda: settings)
    reading = multipool.PoolReading(
        "agy-gemini", "antigravity", "google", "normal", "", weekly_pace=0.7, available=True
    )
    monkeypatch.setattr(multipool, "read_antigravity_usage", lambda: {"agy-gemini": reading})
    models = {*settings["tiers"].values(), "gemini-helium-medium", "gemini-4-neon-medium"}
    models.update(router.sonnet_model(tier) for tier in router.TIERS)
    for model in models:
        task = "architecture" if model == settings["lead_model"] else "docs"
        assert "/model gemini-" in lead_advice.advise_lead(task_class=task, model=model, env={})
    assert not lead_advice.advise_lead(model="unapproved", env={})
    monkeypatch.setattr(router, "settings", lambda: {**settings, "lead_model": router.sonnet_model(router.TIERS[0])})
    assert not lead_advice.advise_lead(model="gemini-helium-medium", env={})


def test_paths() -> None:
    assert router.route_task("docs", target_paths=["docs/index.md"]).tier == "T0_MECHANICAL"
    assert router.route_task("docs", target_paths=["src/geminibrief.py"]).tier == "T2_STANDARD"
    assert router.route_task("review-wrapper", target_paths=["auth.py"]).tier == "T2_STANDARD"
    assert router.route_task("implementer", "M", target_paths=["auth.py"]).tier == "T3_COMPLEX"


@pytest.mark.parametrize("signal", ("high-findings", "repeated-test-failure", "failed-revert-proof"))
def test_proof(signal: str) -> None:
    assert not router.route_task("docs", escalation_proof=signal).escalated
    raised = router.route_task("docs", round_number=3, escalation_proof=signal)
    assert raised.escalated and raised.tier == "T1_SMALL"
    assert not router.route_task("architecture", round_number=2, escalation_proof=signal).escalated


def test_no_implicit_raise() -> None:
    for proof in ("", "high", "no high-findings", "test-failure"):
        assert not router.route_task("docs", round_number=2, escalation_proof=proof).escalated
    assert not router.route_task("docs", labels=["owner-override"]).escalated
    assert router.route_task("docs", escalation_proof="owner-override").tier == "T1_SMALL"


def test_cyber_pinned() -> None:
    for task in (*cyber_tier.CYBER_CLASSES, "CYBER_SECURITY"):
        route = router.route_task(task, "XS", labels=["docs"], escalation_proof="owner-override")
        assert route.tier == "CYBER_SECURITY" and route.model == cyber_tier.CYBER_MODEL
        assert not route.overflow
        with pytest.raises(ValueError):
            router.sonnet_model(route.tier)


def test_trusted_config(tmp_path: Path) -> None:
    assert router.settings(tmp_path)["third_party_weekly_pct"] == 40
    folder = tmp_path / ".config" / "safo"
    folder.mkdir(parents=True)
    (folder / "agents.yaml").write_text("version: 1\nagents: {}\nshapes: {}\n")
    (folder / "agents.local.yaml").write_text("router:\n  tiers:\n    T2_STANDARD: gemini-4-neon-medium\n")
    assert router.route_task("implementer", config=router.settings(tmp_path)).model == "gemini-4-neon-medium"


@pytest.mark.parametrize(
    "bad",
    (
        {"tiers": {"T2_STANDARD": "gemini-4-neon-high"}},
        {"tiers": {"T0_MECHANICAL": "unapproved"}},
        {"third_party_weekly_pct": 101},
        {"max_concurrent_3p": True},
        *(
            {field: value}
            for field in ("lead_pace", "third_party_weekly_pct", "max_concurrent_3p")
            for value in (-1, float("nan"), float("inf"), float("-inf"))
        ),
        {"unknown": True},
    ),
)
def test_bad_config(bad: dict[str, object]) -> None:
    with pytest.raises(ConfigError, match="router"):
        parse_agents({**agents_dict(), "router": bad})


def reading(used: float, elapsed: float = 60) -> multipool.PoolReading:
    return multipool.PoolReading(
        "agy-sonnet-3p",
        "antigravity",
        "3p",
        "normal",
        "ok",
        weekly=multipool.WindowUsage(used, None, 604800, 0),
        weekly_elapsed=elapsed,
        available=True,
    )


def test_weekly_policy() -> None:
    deny = router.third_party_denial
    assert not deny(reading(39), 0, {})
    assert deny(reading(40), 0, {})
    assert deny(reading(30), 0, {"third_party_weekly_pct": 30})
    assert not deny(reading(10, 2), 0, {})
    assert deny(reading(15, 2), 0, {})
    assert deny(reading(20, 20), 0, {})
    assert not deny(reading(24), 1, {})
    assert deny(reading(24), 2, {})
    assert deny(reading(25), 1, {})
    assert deny(reading(10), 1, {"max_concurrent_3p": 1})
    assert deny(reading(float("nan")), 0, {})
    assert deny(reading(12), -1, {})
    assert deny(replace(reading(12), mode="unknown"), 0, {})
    assert deny(replace(reading(12), available=False), 0, {})


@pytest.mark.parametrize(
    "path",
    (
        "src/safo/hooks.py",
        "src/safo/guard.py",
        "src/safo/exemptions.py",
        "src/safo/approvalbroker.py",
        ".github/workflows",
        ".github/workflows/ci.yaml",
        "src/safo/geminibrief.py",
    ),
)
def test_sensitive_task_floor(path: str) -> None:
    small = router.route_task("docs", target_paths=[path])
    assert small.tier == "T2_STANDARD"
    assert small.model == "gemini-4-hydrogen-medium"
    assert small.overflow[-1] == "claude-sonnet-5-5-medium"
    assert router.route_task("implementer", "S", target_paths=[path]).tier == "T2_STANDARD"
    assert router.route_task("implementer", "M", target_paths=[path]).tier == "T3_COMPLEX"


def test_configurable_alternatives() -> None:
    models = ("gemini-helium-medium", "gemini-4-hydrogen-medium", "gemini-4-neon-medium", "gemini-4-neon-medium")
    config = {"tiers": dict(zip(router.TIERS, models, strict=True)), "third_party_weekly_pct": 40.0}
    for task, expected in zip(("docs", "review-wrapper", "implementer", "architecture"), models, strict=True):
        assert router.route_task(task, config=config).model == expected


def _dispatch(agent: str, prompt: str, **scope: object) -> dict[str, object]:
    args = {"TypeName": agent, "Prompt": prompt, "Model": "gemini-4-hydrogen-medium", **scope}
    return {"hookEventName": "PreToolUse", "toolCall": {"name": "invoke_subagent", "args": args}}


@pytest.mark.parametrize("agent", ["security", "adversarial-reviewer", "security-reviewer", "cyber", "Security_Review"])
def test_security_dispatch(agent: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(router, "settings", lambda: {})
    monkeypatch.setattr(router_telemetry, "record", lambda **kw: None)
    assert "Codex" in router_guard.admit(_dispatch(agent, "review"), {})
    assert "conflict" in router_guard.admit(_dispatch(agent, "class: mechanical"), {})
    assert "conflict" in router_guard.admit(_dispatch(agent, "review"), {"SAFO_TASK_CLASS": "implementer"})


def test_conflicting_launcher_class(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(router, "settings", lambda: {})
    monkeypatch.setattr(router_telemetry, "record", lambda **kw: None)
    for marker in ("security-review", "mechanical"):
        payload = _dispatch("generalist", f"class: {marker}")
        assert "conflict" in router_guard.admit(payload, {"SAFO_TASK_CLASS": "implementer"})


@pytest.mark.parametrize(
    "scope",
    [
        {"Prompt": "Scope: `src/safo/hooks.py`"},
        {"TargetPaths": ["approvalbroker.py"]},
        {"Paths": [".github/workflows/ci.yml"]},
    ],
)
def test_dispatch_scope_floor(scope: dict[str, object], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(router, "settings", lambda: {})
    event: dict[str, object] = {}
    monkeypatch.setattr(router_telemetry, "record", lambda **kw: event.update(kw))
    env = {"SAFO_TASK_CLASS": "mechanical", "SAFO_TASK_PATHS": "docs/index.md"}
    assert not router_guard.admit(_dispatch("worker", "edit", **scope), env)
    assert event["deterministic_tier"] == "T2_STANDARD"


def test_brief_paths_do_not_authorize_high_effort(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(router, "settings", lambda: {})
    monkeypatch.setattr(router_telemetry, "record", lambda **kw: None)
    payload = _dispatch("worker", "Edit hooks.py", Model="gemini-4-neon-high")
    assert "escalation proof" in router_guard.admit(payload, {})


@pytest.mark.parametrize(
    "script",
    (
        "while condition: agent('a')",
        "for item in items: agent(item)",
        "def run(): agent('a')",
        "[agent(item) for item in items]",
        "{agent(item) for item in items}",
        "{item: agent(item) for item in items}",
        "(agent(item) for item in items)",
        "handlers[0]('a')",
        "async for item in items: agent(item)",
        "async def run(): agent('a')",
        "run = lambda: agent('a')",
        "parallel(*tasks)",
        "parallel(tasks)",
        "map(agent, items)",
        "ex" + """ec("agent('a')")""",
        "ev" + """al("agent('a')")""",
        "getattr(worker, 'agent')('a')",
        "class Worker: agent('a')",
    ),
)
def test_dynamic_third_party_workflow_denied(script: str) -> None:
    # Exercise the router independently of the adapter's own syntax restrictions.
    act = Action(kind="dispatch", dispatch_prompt=script, dispatch_model="claude-sonnet-5-5-medium")
    assert router_guard._workflow_models(act, {}) is None


def test_dynamic_workflow_checks_explicit_child_model() -> None:
    lead = "gemini-4-hydrogen-medium"
    script = "while condition: agent('a', model='claude-sonnet-5-5-medium')"
    act = Action(
        kind="dispatch", dispatch_prompt=script, dispatch_model=lead, extra_models=("claude-sonnet-5-5-medium",)
    )
    assert router_guard._workflow_models(act, {}) is None
    native = replace(act, dispatch_prompt="while condition: agent('a')", extra_models=())
    assert router_guard._workflow_models(native, {}) == [lead]


def test_bounded_third_party_workflow_at_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(multipool, "read_antigravity_usage", lambda *_a, **_kw: {"agy-sonnet-3p": reading(3)})
    monkeypatch.setattr(router, "settings", lambda: {"max_concurrent_3p": 2})
    monkeypatch.setattr(router_activity, "_folder", lambda: tmp_path)
    monkeypatch.setattr(router_telemetry, "record", lambda **kw: None)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    payload = {
        "hookEventName": "PreToolUse",
        "modelName": "claude-sonnet-5-5-medium",
        "toolCall": {"name": "run_workflow", "args": {"Script": "parallel(agent('a'), agent('b'))"}},
    }
    assert router_guard.admit(payload, {}) == ""
    assert router_activity.active_3p() == 2
