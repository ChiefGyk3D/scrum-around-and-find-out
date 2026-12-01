# SPDX-License-Identifier: Apache-2.0
"""Already-passing session and guard behavior pinned alongside routing health."""

import pytest

from safo import hooks, pace, routing_health

pytestmark = pytest.mark.real_pace


def test_session_retains_local_and_runner_prefix(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(routing_health, "current_routing_status", lambda: (True, "Routing: PASS mode=normal"))
    message = hooks.session_message(None, {}, hooks.RUNNER_OK)
    assert message.startswith("Local LLM: not checked (agents.yaml could not be read)")
    assert "Runner: reachable. Routing: PASS mode=normal" in message


def test_guard_still_uses_current_decision(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pace, "read_decision", lambda: pace.Decision("hard", "ok"))
    assert hooks._pace_mode() == "hard"
