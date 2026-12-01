"""Routing health reports failures and preserves the session and doctor contracts."""

import argparse
import io
from pathlib import Path
from unittest.mock import Mock

import pytest

from safo import hooks, pace, routing_health
from safo.context import LocalContext
from safo.modes import doctor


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

    def broken() -> tuple[bool, str]:
        raise RuntimeError("private")

    monkeypatch.setattr(routing_health, "current_routing_status", broken)
    assert hooks.session_message(None, {}).endswith("ROUTING FAIL: the routing check itself failed to run")


def test_current_and_hook(monkeypatch: pytest.MonkeyPatch) -> None:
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
    monkeypatch.setattr(
        doctor.prereqs,
        "check_python",
        lambda: doctor.prereqs.Result("python", "present", True),
    )
    monkeypatch.setattr(doctor.prereqs, "TOOLS", ())
    monkeypatch.setattr(doctor.prereqs, "check_extras", lambda home: [])
    output = io.StringIO()
    ctx = Mock(spec=LocalContext, env={}, say=lambda line: print(line, file=output))
    assert doctor.run(ctx, argparse.Namespace()) == 0
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "missing"))
    assert doctor.run(ctx, argparse.Namespace()) != 0
    assert "FAIL: routing: ROUTING FAIL: pace UNKNOWN (pace cache missing); routing as hot" in output.getvalue()
