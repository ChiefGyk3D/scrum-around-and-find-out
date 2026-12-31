# SPDX-License-Identifier: Apache-2.0

import io
import json
from pathlib import Path

import pytest

from safo import agyhook, hooks, multipool, router, router_activity, router_guard, router_telemetry

SONNET = "claude-sonnet-5-5-medium"
GEMINI = "gemini-4-hydrogen-medium"
ROOT = "11111111-1111-4111-8111-111111111111"
OTHER = "22222222-2222-4222-8222-222222222222"
CHILD = "33333333-3333-4333-8333-333333333333"


@pytest.fixture(autouse=True)
def admission(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(router_activity, "_folder", lambda: tmp_path)
    monkeypatch.setattr(router, "settings", lambda: {"max_concurrent_3p": 2})
    monkeypatch.setattr(router_telemetry, "record", lambda **kw: None)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    reading = multipool.PoolReading(
        "agy-sonnet-3p",
        "antigravity",
        "anthropic",
        "normal",
        "test",
        weekly=multipool.WindowUsage(5, None, 604800, 1),
        weekly_pace=0.5,
        available=True,
    )
    monkeypatch.setattr(multipool, "read_antigravity_usage", lambda: {"agy-sonnet-3p": reading})


@pytest.mark.parametrize(
    "env,brief",
    [
        ({"SAFO_TASK_CLASS": "securty-review"}, "review"),
        ({"SAFO_TASK_CLASS": "  "}, "review"),
        ({}, "class: securty-review"),
    ],
)
def test_unknown_task_class_denied(env: dict[str, str], brief: str) -> None:
    args = {"Model": SONNET, "Prompt": brief}
    payload = {"hookEventName": "PreToolUse", "toolCall": {"name": "invoke_subagent", "args": args}}
    assert "class" in router_guard.admit(payload, env)
    assert router_activity.active_3p() == 0


def switch(session: str, name: str, model: str = SONNET) -> str:
    return router_guard.admit(
        {
            "hookEventName": "PreToolUse",
            "rootConversationId": session,
            "toolCall": {"name": "swarm", "args": {"action": "model", "name": name, "model": model}},
        },
        {"SAFO_TASK_CLASS": "implementer"},
    )


def test_switch_requires_session_identity() -> None:
    assert "session" in switch("", "worker-one")
    assert router_activity.active_3p() == 0


def test_switch_replaces_only_same_session_and_worker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert not switch(ROOT, "worker-one")
    assert not switch(OTHER, "worker-one")
    assert not switch(ROOT, "worker-one")
    assert "concurrency" in switch(ROOT, "worker-two")
    assert router_activity.active_3p() == 2
    data = (tmp_path / "router-slots.json").read_text()
    assert ROOT not in data and "worker-one" not in data

    monkeypatch.setattr(router, "settings", lambda: {"third_party_weekly_pct": 1})
    assert "weekly limit" in switch(ROOT, "worker-one")
    assert router_activity.active_3p() == 2
    assert not switch(ROOT, "worker-one", GEMINI)
    assert not switch(ROOT, "worker-one", GEMINI)
    assert router_activity.active_3p() == 1
    assert not switch(OTHER, "worker-one", GEMINI)
    assert router_activity.active_3p() == 0


def add(session: str, name: str, **options: object) -> str:
    args = {"action": "add", "name": name, "model": SONNET, "brief": "Implement", **options}
    return router_guard.admit(
        {
            "hookEventName": "PreToolUse",
            "rootConversationId": session,
            "toolCall": {"name": "swarm", "args": args},
        },
        {"SAFO_TASK_CLASS": "implementer"},
    )


@pytest.mark.parametrize("bound", [False, True])
def test_child_stop_requires_matching_reservation(monkeypatch: pytest.MonkeyPatch, bound: bool) -> None:
    monkeypatch.setattr(agyhook, "_validate_guard_argv", lambda event, args, env: args)
    monkeypatch.setattr(agyhook, "run_guard", lambda *a, **kw: agyhook.GuardResult(0, b"", b""))
    monkeypatch.setattr(router_telemetry, "complete", lambda *args: None)
    assert not add(ROOT, "sibling")
    assert not add(ROOT, CHILD if bound else "another")
    assert router_activity.active_3p() == 2
    payload = {
        "hookEventName": "Stop",
        "rootConversationId": ROOT,
        "conversationId": CHILD,
        "modelName": SONNET,
        "cwd": "/workspace/demo",
        "fullyIdle": True,
        "continuationActive": False,
    }
    for _ in range(2):
        out = io.StringIO()
        agyhook.main(
            ["--event", "stop", "--", "safo", "hooks", "stop"],
            stdin=io.StringIO(json.dumps(payload)),
            stdout=out,
            env={},
        )
        assert json.loads(out.getvalue()) == {}
        assert router_activity.active_3p() == (1 if bound else 2)
    if bound:
        assert not add(ROOT, "replacement")
    assert "concurrency" in add(ROOT, "overflow")
    assert not switch(ROOT, "sibling", GEMINI)
    assert router_activity.active_3p() == 1


@pytest.mark.parametrize("options", [{"n": 2}, {"tasks": ["first", "second"]}])
def test_swarm_member_switch_releases_only_that_member(options: dict[str, object]) -> None:
    assert not add(ROOT, "team", **options)
    assert router_activity.active_3p() == 2
    assert not switch(ROOT, "team-1", GEMINI)
    assert not switch(ROOT, "team-1", GEMINI)
    assert router_activity.active_3p() == 1
    assert not add(ROOT, "replacement")
    assert not switch(ROOT, "team-2")
    assert "concurrency" in add(ROOT, "overflow")
    assert not switch(ROOT, "team-2", GEMINI)
    assert router_activity.active_3p() == 1


@pytest.mark.parametrize("target", ["team", "all"])
def test_swarm_group_switch_is_session_scoped(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, target: str) -> None:
    monkeypatch.setattr(router, "settings", lambda: {"max_concurrent_3p": 5})
    assert not add(ROOT, "team", n=2)
    assert not add(ROOT, "other")
    assert not add(OTHER, "team", n=2)
    assert router_activity.active_3p() == 5
    assert not switch(ROOT, target)
    assert router_activity.active_3p() == 5
    ledger = tmp_path / "router-slots.json"
    before = ledger.read_bytes()
    monkeypatch.setattr(router, "settings", lambda: {"max_concurrent_3p": 4})
    assert "concurrency" in switch(ROOT, target)
    assert ledger.read_bytes() == before
    assert not switch(ROOT, target, GEMINI)
    assert router_activity.active_3p() == (3 if target == "team" else 2)
    assert not switch(ROOT, "other", GEMINI)
    assert router_activity.active_3p() == 2
    assert not switch(OTHER, "team-1", GEMINI)
    assert router_activity.active_3p() == 1


def test_empty_swarm_all_cannot_reserve_third_party_slot() -> None:
    assert "size unavailable" in switch(ROOT, "all")
    assert router_activity.active_3p() == 0


def test_single_swarm_task_has_numbered_name() -> None:
    assert not add(ROOT, "team", tasks=["only"])
    assert router_activity.active_3p() == 1
    assert not switch(ROOT, "team-1", GEMINI)
    assert router_activity.active_3p() == 0
