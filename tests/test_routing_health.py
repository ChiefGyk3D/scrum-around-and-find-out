# SPDX-License-Identifier: Apache-2.0
"""Routing health reports failures and preserves the session and doctor contracts."""

import argparse
import io
import json
import time
from pathlib import Path
from unittest.mock import Mock

import pytest

from safo import hooks, pace, prereqs, routing_health
from safo.context import LocalContext
from safo.modes import doctor

pytestmark = pytest.mark.real_pace


def test_status_formats() -> None:
    rules = routing_health.REQUIRED_RULES
    assert routing_health.routing_status(pace.Decision("normal", "ok", 1.2, 10, 20, 1), rules, 100) == (
        True,
        "Routing: PASS mode=normal pace=1.20x used=10% elapsed=20%",
    )
    assert routing_health.routing_status(pace.Decision("unknown", "no-cache"), rules, 100) == (
        False,
        "ROUTING FAIL: pace UNKNOWN (pace cache missing); routing as hot",
    )
    assert routing_health.routing_status(pace.Decision("unknown", "bad-field"), rules, 100) == (
        False,
        "ROUTING FAIL: pace UNKNOWN (bad-field); routing as hot",
    )
    assert routing_health.routing_status(pace.Decision("hard", "ok", age=pace.STALE_SECONDS + 1), rules, 100) == (
        False,
        "ROUTING FAIL: pace UNKNOWN (stale); routing as hot",
    )
    assert routing_health.routing_status(None, rules, 100) == (
        False,
        "ROUTING FAIL: pace UNKNOWN (check failed); routing as hot",
    )
    assert routing_health.routing_status(pace.Decision("normal", "ok"), rules[1:], 100) == (
        False,
        "ROUTING FAIL: installed guard lacks rule pace-route",
    )


def test_session_and_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(routing_health, "current_routing_status", lambda: (True, "Routing: PASS mode=normal"))
    message = hooks.session_message(None, {})
    assert message.startswith("Local LLM: not checked")
    assert message.endswith("Routing: PASS mode=normal")
    assert message.index("Repo policy:") < message.index("Routing: PASS mode=normal")
    assert message.index("local-llm: n/a - examples:") < message.index("Routing: PASS mode=normal")

    def broken() -> tuple[bool, str]:
        raise RuntimeError("private")

    monkeypatch.setattr(routing_health, "current_routing_status", broken)
    failed = hooks.session_message(None, {})
    failure = "ROUTING FAIL: the routing check itself failed to run"
    assert failed.endswith(failure)
    assert failed.index("Repo policy:") < failed.index(failure)
    assert failed.index("local-llm: n/a - examples:") < failed.index(failure)


def test_current_and_hook(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(routing_health, "installed_rules", lambda: (True, ""))
    decision = pace.Decision("lean", "ok", age=0)
    monkeypatch.setattr(pace, "read_decision", lambda **kwargs: decision)
    assert pace.current_decision() == decision
    assert hooks._pace_mode() == "lean"
    assert routing_health.current_routing_status()[0]

    def broken(**kwargs: object) -> pace.Decision:
        raise OSError("private")

    monkeypatch.setattr(pace, "read_decision", broken)
    assert pace.current_decision() is None
    assert hooks._pace_mode() == "unknown"


def test_doctor_routing(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(routing_health, "installed_rules", lambda: (True, ""))
    monkeypatch.setattr(
        prereqs,
        "check_python",
        lambda: prereqs.Result("python", "present", True),
    )
    monkeypatch.setattr(prereqs, "TOOLS", ())
    monkeypatch.setattr(prereqs, "check_extras", lambda home: [])
    # A fresh normal-pace cache of its own, outside the private HOME (the HOME must stay empty, see test_hermetic_home).
    cache = tmp_path / "cache"
    (cache / "safo").mkdir(parents=True, mode=0o700)
    now = time.time()
    entry = cache / "safo" / "claude-usage.json"
    entry.write_text(
        json.dumps(
            {"windows": [{"label": "weekly", "used_percent": 10, "resets_at": now + 6 * 86400, "captured_at": now}]}
        )
    )
    entry.chmod(0o600)
    cache.chmod(0o700)
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    output = io.StringIO()
    ctx = Mock(spec=LocalContext, env={}, say=lambda line: print(line, file=output))
    assert doctor.run(ctx, argparse.Namespace()) == 0
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "missing"))
    assert doctor.run(ctx, argparse.Namespace()) != 0
    assert "FAIL: routing: ROUTING FAIL: pace UNKNOWN (pace cache missing); routing as hot" in output.getvalue()


def test_installed_guard_rules(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    guard = tmp_path / "safo-guard"
    settings = tmp_path / "settings.json"
    settings.write_text(
        json.dumps(
            {
                "hooks": {
                    "PreToolUse": [{"matcher": "Agent|Task", "hooks": [{"type": "command", "command": str(guard)}]}]
                }
            }
        )
    )
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(routing_health, "settings_path", lambda: settings)
    guard.write_text('#!/bin/sh\nprintf "no-issue\\n"\n')
    guard.chmod(0o700)
    assert not routing_health.installed_rules()[0]
    guard.write_text('#!/bin/sh\nprintf "pace-route\\nno-local-step\\nunknown-model\\nno-issue\\n"\n')
    assert routing_health.installed_rules()[0]


def test_no_installed_guard_is_not_a_stale_guard(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Nothing installed means nothing can be stale: a fresh home passes; an installed but invalid guard still fails."""
    settings = tmp_path / "settings.json"
    monkeypatch.setattr(routing_health, "settings_path", lambda: settings)
    assert routing_health.installed_rules() == (True, "")
    settings.write_text("{}")
    assert routing_health.installed_rules() == (True, "")
    settings.write_text(json.dumps({"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "other"}]}]}}))
    assert routing_health.installed_rules() == (True, "")
    settings.write_text("not json")
    ok, message = routing_health.installed_rules()
    assert not ok and message.startswith("ROUTING FAIL")
