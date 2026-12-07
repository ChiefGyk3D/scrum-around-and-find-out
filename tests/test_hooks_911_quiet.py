# SPDX-License-Identifier: Apache-2.0
"""Bash outage reminders must not change unrelated calls on read failures."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from hooksdata import hooks, read_log
from safo.modes import hooks as mode


def test_bash_missing_agents_is_silent(_private_home: Path, tmp_path: Path) -> None:
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "ls"}})
    assert hooks("guard", "--agents", str(tmp_path / "missing"), home=_private_home, stdin=payload) == (0, "", "")
    assert read_log(_private_home) == []


def test_bash_reminder_follows_both_decision_checks(
    _private_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    monkeypatch.setattr(mode, "shell_vendor_check", lambda *_args: calls.append("shell"))
    monkeypatch.setattr(mode, "lead_wait", lambda *_args: calls.append("wait"))

    def reminder(*_args: object) -> str:
        calls.append("reminder")
        return ""

    monkeypatch.setattr(mode, "quiet_outage_reminder", reminder)
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "true"}})
    hooks("guard", "--agents", str(tmp_path / "missing"), home=_private_home, stdin=payload)
    assert calls == ["shell", "wait", "reminder"]


@pytest.fixture(autouse=True)
def _isolate_guard_watchdog(monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest) -> None:
    from safo.modes import hooks as guard_mode

    monkeypatch.setattr(guard_mode, "WATCHDOG_ENABLED", "watchdog" in request.node.name)
