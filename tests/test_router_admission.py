# SPDX-License-Identifier: Apache-2.0

from pathlib import Path

import pytest

from safo import hooks, multipool, router, router_activity, router_guard, router_telemetry

SONNET = "claude-sonnet-5-5-medium"
GEMINI = "gemini-4-hydrogen-medium"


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
    first = "11111111-1111-4111-8111-111111111111"
    second = "22222222-2222-4222-8222-222222222222"
    assert not switch(first, "worker-one")
    assert not switch(second, "worker-one")
    assert not switch(first, "worker-one")
    assert "concurrency" in switch(first, "worker-two")
    assert router_activity.active_3p() == 2
    data = (tmp_path / "router-slots.json").read_text()
    assert first not in data and "worker-one" not in data

    monkeypatch.setattr(router, "settings", lambda: {"third_party_weekly_pct": 1})
    assert "weekly limit" in switch(first, "worker-one")
    assert router_activity.active_3p() == 2
    assert not switch(first, "worker-one", GEMINI)
    assert not switch(first, "worker-one", GEMINI)
    assert router_activity.active_3p() == 1
    assert not switch(second, "worker-one", GEMINI)
    assert router_activity.active_3p() == 0
