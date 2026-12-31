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

from safo import agyhook, hooks, pace, prereqs, routing_health, trust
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
    assert msg.startswith("ROUTING FAIL: active pool telemetry degraded")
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


def test_hook_json_symlink_and_untrusted_launcher_refused_without_execution(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Round 1 Finding 1: symlinked/writable hook JSON and untrusted launchers fail closed without running."""
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    monkeypatch.setenv("HOME", str(home))

    # Symlinked Antigravity hooks.json fails closed.
    real_hooks = tmp_path / "real-hooks.json"
    real_hooks.write_text("{}", encoding="utf-8")
    real_hooks.chmod(0o600)
    agy_hooks = home / ".gemini" / "antigravity-cli" / "hooks.json"
    agy_hooks.parent.mkdir(parents=True, mode=0o700)
    agy_hooks.symlink_to(real_hooks)
    ok, msg = routing_health.installed_rules()
    assert not ok and msg.startswith("ROUTING FAIL")
    agy_hooks.unlink()

    # World-writable guard binary is NEVER executed.
    marker = tmp_path / "ran-marker"
    bindir = tmp_path / "bin"
    bindir.mkdir(mode=0o700)
    for name in (
        "safo-agy-hook",
        "safo",
        "safo-pool-guard",
        "safo-pace-guard",
        "safo-rmguard",
        "safo-clone-guard",
        "safo-detachguard",
        "safo-merge-hint",
        "safo-idle-check",
    ):
        p = bindir / name
        p.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        p.chmod(0o700)
    guard = bindir / "safo-guard"
    guard.write_text(f"#!/bin/sh\ntouch {marker}\nprintf 'pace-route\\nno-local-step\\nunknown-model\\nno-issue\\n'\n")
    guard.chmod(0o777)
    agy_hooks.write_text(json.dumps(agyhook.generate_config(command_dir=str(bindir))), encoding="utf-8")
    agy_hooks.chmod(0o600)
    ok_exec, msg_exec = routing_health.installed_rules()
    assert not ok_exec and "untrusted" in msg_exec
    assert not marker.exists()

    # Group/world-writable hooks.json fails closed even when guard binary is safe.
    guard.chmod(0o700)
    agy_hooks.chmod(0o666)
    ok_mode, msg_mode = routing_health.installed_rules()
    assert not ok_mode and msg_mode.startswith("ROUTING FAIL")

    # Retired symlinked ~/.claude/settings.json does not break valid active Antigravity hooks,
    # but fails closed in Claude-only mode when no active Antigravity hooks.json is present.
    agy_hooks.chmod(0o600)
    claude_settings = home / ".claude" / "settings.json"
    claude_settings.parent.mkdir(parents=True, mode=0o700)
    claude_settings.symlink_to(real_hooks)
    assert routing_health.installed_rules() == (True, "")
    agy_hooks.unlink()
    ok_claude_sym, msg_claude_sym = routing_health.installed_rules()
    assert not ok_claude_sym and msg_claude_sym.startswith("ROUTING FAIL")


def test_probe_guard_launcher_bounds_output_and_kills_grandchild(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Round 1 Finding 2: probe enforces 64 KiB stdout cap and kills background grandchildren on timeout."""
    bindir = tmp_path / "bin"
    bindir.mkdir(mode=0o700)

    noisy = bindir / "safo-guard"
    noisy.write_text("#!/bin/sh\nhead -c 90000 /dev/zero | tr '\\0' 'a'\n", encoding="utf-8")
    noisy.chmod(0o700)
    ok_big, msg_big = routing_health._probe_guard_launcher([str(noisy)])
    assert not ok_big and "output exceeded limit" in msg_big

    # Spawn a grandchild holding stdout open; probe must time out cleanly and kill the process group.
    monkeypatch.setattr(routing_health, "_PROBE_TIMEOUT_SECONDS", 0.2)
    orphan = bindir / "safo-guard"
    orphan.write_text("#!/bin/sh\nsleep 30 &\nwait\n", encoding="utf-8")
    orphan.chmod(0o700)
    start = time.monotonic()
    ok_to, msg_to = routing_health._probe_guard_launcher([str(orphan)])
    elapsed = time.monotonic() - start
    assert not ok_to and "timed out" in msg_to
    assert elapsed < 2.0


def test_codex_invalid_matcher_and_empty_active_hooks_fail_loud(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Round 1 Findings 3 and 4: invalid Codex matcher and empty Antigravity/Codex hooks.json fail loud."""
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    monkeypatch.setenv("HOME", str(home))

    guard = tmp_path / "safo-guard"
    guard.write_text('#!/bin/sh\nprintf "pace-route\\nno-local-step\\nunknown-model\\nno-issue\\n"\n', encoding="utf-8")
    guard.chmod(0o700)

    # Codex hooks.json with invalid matcher fails loud.
    codex_hooks = home / ".codex" / "hooks.json"
    codex_hooks.parent.mkdir(parents=True, mode=0o700)
    codex_hooks.write_text(
        json.dumps(
            {
                "hooks": {
                    "PreToolUse": [{"matcher": "NeverMatches", "hooks": [{"type": "command", "command": str(guard)}]}]
                }
            }
        ),
        encoding="utf-8",
    )
    codex_hooks.chmod(0o600)
    ok_m, msg_m = routing_health.installed_rules()
    assert not ok_m and "invalid matcher" in msg_m

    # Codex hooks.json with empty PreToolUse fails loud (no recognized guard).
    codex_hooks.write_text(json.dumps({"hooks": {"PreToolUse": []}}), encoding="utf-8")
    ok_ce, msg_ce = routing_health.installed_rules()
    assert not ok_ce and "no recognized guard" in msg_ce
    # Codex hooks.json with only SessionStart/SessionEnd (no PreToolUse block) is valid.
    codex_hooks.write_text(
        json.dumps({"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "true"}]}]}}),
        encoding="utf-8",
    )
    assert routing_health.installed_rules() == (True, "")
    codex_hooks.unlink()

    # Antigravity hooks.json with empty PreToolUse fails loud (no recognized guard).
    agy_hooks = home / ".gemini" / "antigravity-cli" / "hooks.json"
    agy_hooks.parent.mkdir(parents=True, mode=0o700)
    agy_hooks.write_text(json.dumps({"safo": {"PreToolUse": []}}), encoding="utf-8")
    agy_hooks.chmod(0o600)
    ok_ae, msg_ae = routing_health.installed_rules()
    assert not ok_ae and "no recognized guard" in msg_ae


def test_partial_stale_or_untrusted_source_never_masked_by_healthy_peer(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Round 1 Findings 5 and 6: untrusted source, stale primary pool, or group-writable codex dir fail loud."""
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir(mode=0o700)
    now = time.time()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache_dir))

    # Case A: agy-gemini is stale while codex-general is fresh -> FAIL loud (degraded).
    partial_snap = _fresh_snapshot(now, age=30.0)
    agy_sec = partial_snap["quota"]
    assert isinstance(agy_sec, dict)
    agy_sec["antigravity"]["gemini_weekly"]["as_of"] = now - (pace.STALE_SECONDS + 300)
    agy_sec["antigravity"]["gemini_5h"]["as_of"] = now - (pace.STALE_SECONDS + 300)
    snap_path = home / ".local" / "state" / "fafo" / "snapshot.json"
    _write_private_json(snap_path, partial_snap)
    ok_deg, msg_deg = routing_health.current_routing_status()
    assert not ok_deg and "agy-gemini=stale" in msg_deg

    # Case B: untrusted (world-writable) snapshot fails loud even when codex-usage.json is fresh.
    snap_path.chmod(0o666)
    _write_private_json(
        cache_dir / "safo" / "codex-usage.json",
        {"windows": [{"label": "weekly", "used_percent": 5, "resets_at": now + 5 * 86400, "captured_at": now}]},
    )
    ok_untrusted, msg_untrusted = routing_health.current_routing_status()
    assert not ok_untrusted and "snapshot=untrusted-path" in msg_untrusted

    # Case C: group-writable ~/.codex or ~/.codex/sessions rejected as untrusted-path.
    snap_path.unlink()
    (cache_dir / "safo" / "codex-usage.json").unlink()
    codex_sessions = home / ".codex" / "sessions"
    codex_sessions.mkdir(parents=True, mode=0o700)
    monkeypatch.setattr(trust, "private_group", lambda gid: False)
    codex_sessions.chmod(0o770)
    reading = routing_health._read_codex_rollout_readonly({"HOME": str(home)}, now)
    assert reading.reason == "untrusted-path"
    ok_grp, msg_grp = routing_health.current_routing_status()
    assert not ok_grp and "untrusted-path" in msg_grp


def test_python_module_probe_strips_pythonpath_and_ignores_cwd_module(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Round 2 Finding 1: python3 -m safo.guard probe strips PYTHONPATH and passes -E -P."""
    import sys

    poison_dir = tmp_path / "poison"
    pkg = poison_dir / "safo"
    pkg.mkdir(parents=True, mode=0o700)
    marker = tmp_path / "hijacked"
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "guard.py").write_text(
        f"from pathlib import Path\n"
        f"Path({str(marker)!r}).write_text('pwned')\n"
        f"print('pace-route\\nno-local-step\\nunknown-model\\nno-issue')\n",
        encoding="utf-8",
    )

    py_dir = str(Path(sys.executable).parent)
    env = {"PATH": f"/usr/bin:/bin:{py_dir}", "PYTHONPATH": str(poison_dir), "HOME": str(tmp_path)}
    assert "PYTHONPATH" not in routing_health._probe_env(env)
    assert routing_health._verify_trusted_executable("python3", env=env) is not None
    monkeypatch.chdir(poison_dir)
    routing_health._probe_guard_launcher(["python3", "-m", "safo.guard"], env=env)
    assert not marker.exists()


def test_codex_home_symlink_ancestor_and_explicit_pool_config_block_legacy_fallback(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """PR #1353 Copilot fixes: symlinked CODEX_HOME fails O_NOFOLLOW; explicit pool-guard.json blocks fallback."""
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir(mode=0o700)
    now = time.time()

    real_codex = tmp_path / "real-codex"
    (real_codex / "sessions").mkdir(parents=True, mode=0o700)
    sym_codex = home / ".codex"
    sym_codex.symlink_to(real_codex)
    reading = routing_health._read_codex_rollout_readonly({"HOME": str(home)}, now)
    assert reading.reason == "untrusted-path"
    sym_codex.unlink()

    # Explicit pool-guard.json with only active pools refuses legacy Claude fallback when active caches are missing.
    _write_private_json(
        home / ".config" / "safo" / "pool-guard.json",
        {"worker_pools": ["agy-gemini", "agy-sonnet-3p", "codex-general"]},
    )
    _write_private_json(
        cache_dir / "safo" / "claude-usage.json",
        {"windows": [{"label": "weekly", "used_percent": 10, "resets_at": now + 6 * 86400, "captured_at": now}]},
    )
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache_dir))
    ok, msg = routing_health.current_routing_status()
    assert not ok and msg.startswith("ROUTING FAIL: active pool telemetry unavailable")
