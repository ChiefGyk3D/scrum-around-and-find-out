# SPDX-License-Identifier: Apache-2.0
"""Routing health reports failures and preserves the session and doctor contracts."""

import argparse
import io
import json
import time
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import Mock

import pytest

from safo import agyhook, hooks, pace, prereqs, routing_health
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
    assert "FAIL: routing: ROUTING FAIL:" in output.getvalue()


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


def _write_private_json(path: Path, payload: object, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    path.write_text(json.dumps(payload), encoding="utf-8")
    path.chmod(mode)


def _fresh_snapshot(now: float, *, age: float = 30.0) -> dict[str, object]:
    return {
        "quota": {
            "antigravity": {
                "gemini_weekly": {"used_pct": 22.0, "as_of": now - age, "stale": False},
                "gemini_5h": {"used_pct": 14.0, "as_of": now - age, "stale": False},
                "3p_weekly": {"used_pct": 5.0, "as_of": now - age, "stale": False},
                "3p_5h": {"used_pct": 1.0, "as_of": now - age, "stale": False},
            },
            "codex": {"wk": 8.0, "as_of": now - age, "stale": False},
        }
    }


def _fresh_agy_cache(now: float, *, age: float = 30.0) -> dict[str, object]:
    reset_iso = datetime.fromtimestamp(now + 4 * 86400, tz=UTC).isoformat()
    reset_5h_iso = datetime.fromtimestamp(now + 3 * 3600, tz=UTC).isoformat()
    return {
        "status": "SUCCESS",
        "captured_at": now - age,
        "command": {
            "name": "usage",
            "data": {
                "groups": [
                    {
                        "buckets": [
                            {"id": "gemini-weekly", "remaining_fraction": 0.75, "reset_time": reset_iso},
                            {"id": "gemini-5h", "remaining_fraction": 0.90, "reset_time": reset_5h_iso},
                            {"id": "3p-weekly", "remaining_fraction": 0.95, "reset_time": reset_iso},
                        ]
                    }
                ]
            },
        },
    }


def _stub_doctor_prereqs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(prereqs, "check_python", lambda: prereqs.Result("python", "present", True))
    monkeypatch.setattr(prereqs, "TOOLS", ())
    monkeypatch.setattr(prereqs, "check_extras", lambda home: [])


def test_healthy_active_pools_pass_with_absent_and_stale_claude_cache(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """SAFO#1193: healthy Antigravity + Codex pools PASS even when legacy Claude cache is absent or stale."""
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    state_dir = tmp_path / "state"
    state_dir.mkdir(mode=0o700)
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir(mode=0o700)
    now = time.time()

    _write_private_json(home / ".local" / "state" / "fafo" / "snapshot.json", _fresh_snapshot(now))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache_dir))
    monkeypatch.setenv("XDG_STATE_HOME", str(state_dir))
    _stub_doctor_prereqs(monkeypatch)

    # Absent Claude cache + absent ~/.claude/settings.json -> PASS.
    ok, msg = routing_health.current_routing_status()
    assert ok, msg
    assert msg.startswith("Routing: PASS pools=")
    assert "agy-gemini" in msg and "agy-sonnet-3p" in msg and "codex-general" in msg

    out = io.StringIO()
    ctx = LocalContext(out, {"HOME": str(home)}, datetime.now(UTC))
    assert doctor.run(ctx, argparse.Namespace()) == 0
    assert "ROUTING FAIL" not in out.getvalue()

    # Stale 10-day-old Claude cache must NOT trigger ROUTING FAIL when active pools are healthy.
    stale_ts = now - 10 * 86400
    _write_private_json(
        cache_dir / "safo" / "claude-usage.json",
        {"windows": [{"label": "weekly", "used_percent": 15, "resets_at": now + 3 * 86400, "captured_at": stale_ts}]},
    )
    ok2, msg2 = routing_health.current_routing_status()
    assert ok2, msg2
    assert "ROUTING FAIL" not in msg2
    # Strictly read-only: no state files written under XDG_STATE_HOME.
    assert list(state_dir.rglob("*")) == []


def test_healthy_agy_cache_passes_without_snapshot_or_claude_cache(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """SAFO#1193: fresh strict-0600 Antigravity cache alone satisfies active pool routing health."""
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir(mode=0o700)
    now = time.time()
    _write_private_json(cache_dir / "safo" / "antigravity-usage.json", _fresh_agy_cache(now))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache_dir))

    ok, msg = routing_health.current_routing_status()
    assert ok, msg
    assert "agy-gemini" in msg and "agy-sonnet-3p" in msg


def test_stale_active_pools_fail_loud_even_if_claude_cache_present(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """SAFO#1193: when ALL active pool sources are stale, routing health fails loud."""
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir(mode=0o700)
    now = time.time()
    _write_private_json(
        home / ".local" / "state" / "fafo" / "snapshot.json",
        _fresh_snapshot(now, age=pace.STALE_SECONDS + 600),
    )
    # Even a fresh legacy Claude cache does not mask stale active pool telemetry.
    _write_private_json(
        cache_dir / "safo" / "claude-usage.json",
        {"windows": [{"label": "weekly", "used_percent": 10, "resets_at": now + 6 * 86400, "captured_at": now}]},
    )
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache_dir))
    _stub_doctor_prereqs(monkeypatch)

    ok, msg = routing_health.current_routing_status()
    assert not ok
    assert msg.startswith("ROUTING FAIL: active pool telemetry unavailable")
    assert "stale" in msg

    out = io.StringIO()
    ctx = LocalContext(out, {"HOME": str(home)}, datetime.now(UTC))
    assert doctor.run(ctx, argparse.Namespace()) != 0
    assert "FAIL: routing: ROUTING FAIL:" in out.getvalue()


def test_antigravity_hooks_required_rules_pass_and_fail_loud(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """SAFO#1193: active Antigravity hooks.json is checked directly without requiring ~/.claude/settings.json."""
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    bindir = tmp_path / "bin"
    bindir.mkdir(mode=0o700)
    now = time.time()
    _write_private_json(home / ".local" / "state" / "fafo" / "snapshot.json", _fresh_snapshot(now))

    stub_bins = (
        "safo-agy-hook",
        "safo",
        "safo-pool-guard",
        "safo-pace-guard",
        "safo-rmguard",
        "safo-clone-guard",
        "safo-detachguard",
        "safo-merge-hint",
        "safo-idle-check",
    )
    for name in stub_bins:
        script = bindir / name
        script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        script.chmod(0o700)

    guard = bindir / "safo-guard"
    guard.write_text('#!/bin/sh\nprintf "no-issue\\n"\n', encoding="utf-8")
    guard.chmod(0o700)

    hooks_json = home / ".gemini" / "antigravity-cli" / "hooks.json"
    hooks_json.parent.mkdir(parents=True, mode=0o700)
    hooks_json.write_text(json.dumps(agyhook.generate_config(command_dir=str(bindir))), encoding="utf-8")

    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PATH", str(bindir))
    _stub_doctor_prereqs(monkeypatch)

    # Missing required rules in Antigravity safo-guard -> FAIL loud!
    ok, msg = routing_health.installed_rules()
    assert not ok
    assert msg == "ROUTING FAIL: installed guard lacks rule pace-route"
    ok_all, msg_all = routing_health.current_routing_status()
    assert not ok_all and msg_all == msg

    out = io.StringIO()
    ctx = LocalContext(out, {"HOME": str(home)}, datetime.now(UTC))
    assert doctor.run(ctx, argparse.Namespace()) != 0
    assert "FAIL: routing: ROUTING FAIL: installed guard lacks rule pace-route" in out.getvalue()

    # All required rules present -> PASS with no ~/.claude/settings.json!
    guard.write_text('#!/bin/sh\nprintf "pace-route\\nno-local-step\\nunknown-model\\nno-issue\\n"\n', encoding="utf-8")
    assert routing_health.installed_rules() == (True, "")
    ok_pass, msg_pass = routing_health.current_routing_status()
    assert ok_pass, msg_pass
    assert msg_pass.startswith("Routing: PASS pools=")

    # Missing safo-pool-guard executable in active Antigravity hooks -> FAIL loud!
    (bindir / "safo-pool-guard").unlink()
    ok_pg, msg_pg = routing_health.installed_rules()
    assert not ok_pg and "pool-guard" in msg_pg


def test_codex_hooks_missing_rule_and_invalid_pool_config_fail_loud(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """SAFO#1193: active Codex hooks.json and invalid pool-guard.json both fail loud."""
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    guard = tmp_path / "safo-guard"
    guard.write_text('#!/bin/sh\nprintf "pace-route\\nno-local-step\\nunknown-model\\n"\n', encoding="utf-8")
    guard.chmod(0o700)

    codex_hooks = home / ".codex" / "hooks.json"
    codex_hooks.parent.mkdir(parents=True, mode=0o700)
    codex_hooks.write_text(
        json.dumps(
            {"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": str(guard)}]}]}}
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("HOME", str(home))
    ok, msg = routing_health.installed_rules()
    assert not ok and msg == "ROUTING FAIL: installed guard lacks rule no-issue"

    # Fix Codex guard, then corrupt pool-guard.json -> FAIL loud.
    guard.write_text('#!/bin/sh\nprintf "pace-route\\nno-local-step\\nunknown-model\\nno-issue\\n"\n', encoding="utf-8")
    assert routing_health.installed_rules() == (True, "")
    cfg_path = home / ".config" / "safo" / "pool-guard.json"
    cfg_path.parent.mkdir(parents=True, mode=0o700)
    cfg_path.write_text("{corrupt", encoding="utf-8")
    cfg_path.chmod(0o600)
    ok_cfg, msg_cfg = routing_health.current_routing_status()
    assert not ok_cfg and msg_cfg.startswith("ROUTING FAIL: pool-guard config invalid")
