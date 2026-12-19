# SPDX-License-Identifier: Apache-2.0
"""Tests for `safo-pool-guard`, the mechanical pool-balance PreToolUse gate (#1129)."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import time
import tomllib
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from safo import agyhook, bounded, poolguard

ROOT = Path(__file__).parent.parent
NOW = 1_800_000_000.0


def window(pct: float, age: float = 60.0) -> dict[str, Any]:
    return {"used_pct": pct, "resets_in_s": None, "reset_time": None, "as_of": NOW - age, "stale": False}


def snapshot(
    *,
    gemini: float | None = 17.0,
    sonnet: float | None = 2.0,
    claude: float | None = 6.0,
    codex: float | None = 10.0,
    gemini5: float | None = 5.0,
    sonnet5: float | None = 1.0,
    claude5: float | None = 3.0,
    codex5: float | None = 4.0,
    now: float = NOW,
    age: float = 60.0,
    five_reset: float | None = None,
) -> dict[str, Any]:
    """The shapes FAFO really emits: quota.antigravity (dict keys), quota.claude, quota.codex (flat)."""
    agy: dict[str, Any] = {}
    for key, pct in (("gemini_weekly", gemini), ("3p_weekly", sonnet), ("gemini_5h", gemini5), ("3p_5h", sonnet5)):
        if pct is not None:
            agy[key] = {**window(pct, age), "as_of": now - age}
    if gemini5 is not None:
        agy["gemini_5h"]["resets_at"] = now + 3600
    quota: dict[str, Any] = {"antigravity": agy}
    cl: dict[str, Any] = {}
    if claude is not None:
        cl["weekly"] = {**window(claude, age), "as_of": now - age}
    if claude5 is not None:
        cl["five_hour"] = {**window(claude5, age), "as_of": now - age}
    quota["claude"] = cl
    cx: dict[str, Any] = {"as_of": now - age, "stale": 0, "live": 1}
    if codex is not None:
        cx["wk"] = codex
    if codex5 is not None:
        cx["5h"] = codex5
    quota["codex"] = cx
    if five_reset is not None:
        for node, field in ((agy, "3p_5h"), (cl, "five_hour"), (cx, "5h")):
            if field in node:
                if field == "5h":
                    node[field] = window(node[field], age)
                node[field]["resets_at"] = five_reset
    return {"quota": quota}


class Env:
    def __init__(self, tmp: Path) -> None:
        self.tmp = tmp
        self.home = tmp / "home"
        self.home.mkdir()
        self.snap = self.home / ".local" / "state" / "fafo" / "snapshot.json"
        self.cfg_path = tmp / "pool-guard.json"
        self.cfg: dict[str, Any] = {}

    def write_snapshot(self, doc: object) -> None:
        self.snap.parent.mkdir(parents=True, exist_ok=True)
        self.snap.write_text(json.dumps(doc), encoding="utf-8")
        self.snap.chmod(0o600)

    def write_config(self, **extra: Any) -> None:
        self.cfg.update(extra)
        self.cfg_path.write_text(json.dumps(self.cfg), encoding="utf-8")
        self.cfg_path.chmod(0o600)

    def run(self, event: object, *extra_args: str) -> tuple[int, str, str]:
        if not self.cfg_path.exists():
            self.write_config()
        raw = event if isinstance(event, bytes) else json.dumps(event).encode()
        out, err = io.StringIO(), io.StringIO()
        code = poolguard.main(
            ["--config", str(self.cfg_path), *extra_args],
            stdin=io.BytesIO(raw),
            stdout=out,
            stderr=err,
            env={},
            home=str(self.home),
            now=NOW,
        )
        return code, out.getvalue(), err.getvalue()


@pytest.fixture
def env(tmp_path: Path) -> Env:
    return Env(tmp_path)


def agent(model: str | None, kind: str = "self") -> dict[str, Any]:
    return {
        "hook_event_name": "PreToolUse",
        "tool_name": "Agent",
        "tool_input": {"prompt": "x", "model": model, "subagent_type": kind},
    }


def bash(command: str) -> dict[str, Any]:
    return {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command}}


# -- live-shaped snapshots and routing ---------------------------------------------------------------------------------


@pytest.mark.parametrize("model", ["inherit", None, "pro", "flash", "flash_lite", "gemini-4-neon-high"])
def test_gemini_hot_subagent_is_denied_with_the_replacement_command(env: Env, model: str | None) -> None:
    env.write_snapshot(snapshot())  # Gemini 17, 3P Sonnet 2, Claude Code 6
    code, out, err = env.run(agent(model))
    assert code == 2
    assert bounded.loads(out)["hookSpecificOutput"]["permissionDecisionReason"] == err.strip()
    assert err.count("\n") == 1
    assert "agy-gemini" in err and "17%" in err and "agy-sonnet-3p" in err and "2%" in err
    assert "safo-agy-run --class implementer-sonnet" in err


def test_claude_model_agent_targets_claude_code(env: Env) -> None:
    env.write_snapshot(snapshot(claude=40.0))
    code, _, err = env.run(agent("sonnet"))
    assert code == 2 and "claude-code" in err and "safo-agy-run --class implementer-sonnet" in err


def test_unknown_model_and_cool_pool_are_allowed(env: Env) -> None:
    env.write_snapshot(snapshot(gemini=2.0, sonnet=2.0))
    assert env.run(agent("inherit")) == (0, "", "")
    assert env.run(agent("some-other-model")) == (0, "", "")


@pytest.mark.parametrize("kind", ["research", "image-generator"])
def test_exempt_subagents_allowed_until_gemini_lockdown(env: Env, kind: str) -> None:
    env.write_snapshot(snapshot())  # Gemini at 17 would deny a general subagent
    assert env.run(agent("inherit", kind)) == (0, "", "")
    for gem, gem5 in ((96.0, 5.0), (10.0, 95.0)):
        env.write_snapshot(snapshot(gemini=gem, gemini5=gem5))
        code, _, err = env.run(agent("inherit", kind))
        assert code == 2 and "lockdown" in err


@pytest.mark.parametrize(("fail_closed", "expected"), [(True, "deny"), (False, "notice")])
@pytest.mark.parametrize("gemini5", [None, -1.0], ids=["missing", "malformed"])
def test_judge_exempt_requires_fresh_gemini_5h(
    env: Env, fail_closed: bool, expected: str, gemini5: float | None
) -> None:
    env.write_snapshot(snapshot(gemini5=gemini5))
    cfg = poolguard.Config(fail_closed_on_missing=fail_closed)
    usage = poolguard.read_pool_usage(cfg, NOW, str(env.home))
    assert usage[poolguard.POOL_GEMINI] == {"weekly": 17.0}

    verdict = poolguard.judge_exempt(cfg, usage, "research")
    assert verdict.kind == expected
    assert "no fresh quota telemetry for agy-gemini" in verdict.message


@pytest.mark.parametrize(
    ("windows", "expected"),
    [
        ({"weekly": 17.0, "five_hour": 0.0}, "allow"),
        ({"five_hour": 5.0}, "notice"),
        ({"weekly": 17.0, "five_hour": 90.0, "five_hour_unverified": 90.0}, "notice"),
        ({"weekly": 96.0}, "deny"),
        ({"five_hour": 95.0}, "deny"),
    ],
)
def test_judge_exempt_checks_lockdown_before_missing_policy(windows: dict[str, float], expected: str) -> None:
    usage = {poolguard.POOL_GEMINI: windows}
    assert poolguard.judge_exempt(poolguard.Config(), usage, "research").kind == expected


def test_security_codex_always_allowed_but_general_codex_denied(env: Env) -> None:
    env.write_snapshot(snapshot(codex=90.0, sonnet=2.0))
    for cls in ("--class security", "--class=security", "--class security-report", "--class security-remediation"):
        assert env.run(bash(f"safo-codex-run {cls} --brief x")) == (0, "", "")
    code, _, err = env.run(bash("safo-codex-run --class implementer --brief x"))
    assert code == 2 and "codex-general" in err and "safo-agy-run --class implementer-sonnet" in err


def test_agy_run_class_routing(env: Env) -> None:
    env.write_snapshot(snapshot())
    for cls in ("gemini-worker", "implementer-gemini", "review-gemini", "fast-gemini"):
        code, _, err = env.run(bash(f"safo-agy-run --class {cls}"))
        assert code == 2 and "agy-gemini" in err, cls
    for cls in ("sonnet-worker", "sonnet-review", "implementer-sonnet", "review-sonnet"):
        assert env.run(bash(f"safo-agy-run --class {cls}")) == (0, "", ""), cls
    assert env.run(bash("safo-agy-run --class research")) == (0, "", "")  # research-style: exempt
    assert env.run(bash("safo-agy-run --class gemini-research")) == (0, "", "")
    env.write_snapshot(snapshot(sonnet=40.0, claude=6.0))
    code, _, err = env.run(bash("safo-agy-run --class sonnet-worker"))
    assert code == 2 and "agy-sonnet-3p" in err and "40%" in err and "safo-claude-run --class implementer" in err


def test_claude_run_denied_when_hot(env: Env) -> None:
    env.write_snapshot(snapshot(claude=85.0, sonnet=2.0))
    code, _, err = env.run(bash("safo-claude-run --class review"))
    assert code == 2 and "claude-code" in err


def test_agy_research_class_denied_in_lockdown(env: Env) -> None:
    env.write_snapshot(snapshot(gemini=97.0))
    assert env.run(bash("safo-agy-run --class research"))[0] == 2


@pytest.mark.parametrize(
    "command",
    [
        "env FOO=1 nohup safo-agy-run --class gemini-worker",
        "FOO=1 safo-agy-run --class gemini-worker",
        "git status && safo-agy-run --class gemini-worker",
        "echo hi; safo-agy-run --class=gemini-worker | tee log",
        "bash -c 'safo-agy-run --class gemini-worker'",
        "python3 -m safo.agyrun --class gemini-worker",
        "/home/u/.local/bin/safo-agy-run --class gemini-worker",
        "true\nsafo-agy-run --class gemini-worker",
        "safo-agy-run --cla gemini-worker",
    ],
)
def test_launch_forms_are_found(env: Env, command: str) -> None:
    env.write_snapshot(snapshot())
    assert env.run(bash(command))[0] == 2


def test_ordinary_commands_and_tools_allowed_without_reading_telemetry(env: Env) -> None:
    # No snapshot at all and fail_closed_on_missing: a read would deny or print a notice.
    env.write_config(fail_closed_on_missing=True)
    for command in (
        "pytest -q",
        "git status",
        "gh pr view 5",
        "ruff check .",
        "grep safo-codex-run README.md",
        "echo 'safo-agy-run --class gemini-worker'",
        "safo-codex-run",
    ):
        assert env.run(bash(command)) == (0, "", ""), command
    for tool in ("Read", "Write", "Edit", "read_file", "write_file", "edit_file"):
        assert env.run({"tool_name": tool, "tool_input": {"file_path": "/x"}}) == (0, "", "")


@pytest.mark.parametrize(
    ("weekly", "five", "codex", "expected"),
    [
        (23, 0, 11, 0),
        (23, 20, 11, 2),
        (23, None, 11, 2),
        (45, 0, 11, 2),
        (36, 5, 11, 0),
        (70, 0, 55, 2),
    ],
)
def test_worker_headroom(env: Env, weekly: int, five: int | None, codex: int, expected: int) -> None:
    env.write_snapshot(snapshot(five_reset=NOW + 3600, sonnet=weekly, sonnet5=five, codex=codex, claude=None))
    code, _, err = env.run(bash("safo-agy-run --class implementer-sonnet"))
    assert code == expected
    assert ("weekly spread" in err) == (expected == 2)
    assert ("allowed by 5h headroom" in env.run(b"", "--status")[1]) == (expected == 0)


def test_headroom_configuration(env: Env) -> None:
    env.write_snapshot(snapshot(five_reset=NOW + 3600, sonnet=23, sonnet5=6, codex=11, claude=None))
    event = bash("safo-agy-run --class implementer-sonnet")
    env.write_config(short_window_idle_pct=6, short_window_max_spread=11)
    assert env.run(event)[0] == 2
    env.write_config(short_window_idle_pct=6, short_window_max_spread=12)
    assert env.run(event)[0] == 0


@pytest.mark.parametrize(
    "command",
    [
        "safo-agy-run --class review-sonnet",
        "safo-agy-run --class research",
        "safo-claude-run --class review",
        "safo-claude-run --class research",
    ],
)
def test_offload_ignores_cooler_codex(env: Env, command: str) -> None:
    env.write_snapshot(snapshot(gemini=36, sonnet=23, sonnet5=20, claude=23, claude5=20, codex=11))
    assert env.run(bash(command)) == (0, "", "")


def test_critical_review_needs_a_cooler_non_codex_worker(env: Env) -> None:
    event = bash("safo-agy-run --class review-sonnet")
    env.write_snapshot(snapshot(sonnet=23, sonnet5=85, claude5=80, codex=11))
    assert env.run(event) == (0, "", "")
    env.write_snapshot(snapshot(five_reset=NOW + 3600, sonnet=23, sonnet5=85, claude5=20, codex=11))
    code, _, err = env.run(event)
    assert code == 2 and "safo-claude-run --class review" in err and "codex" not in err
    assert "recommended_review_pool: claude-code" in env.run(b"", "--status")[1]


@pytest.mark.parametrize(
    ("lead", "threshold", "show"), [(36, 10, True), (33, 10, True), (25, 10, False), (36, 14, False)]
)
def test_lead_drain_status(env: Env, lead: int, threshold: int, show: bool) -> None:
    env.write_snapshot(snapshot(gemini=lead, sonnet=23, sonnet5=0, codex=11))
    env.write_config(lead_drain_spread=threshold)
    code, out, err = env.run(b"", "--status")
    assert code == 0 and not err
    assert "recommended_review_pool: agy-sonnet-3p (safo-agy-run --class review-sonnet)" in out
    assert ("Lead drain" in out) == show
    if show:
        assert "research" in out and "safo-agy-run --class implementer-sonnet" in out


def test_tie_prefers_the_earlier_worker_pool(env: Env) -> None:
    env.write_snapshot(snapshot(claude=10.0, sonnet=10.5, codex=30.0, codex5=20.0))
    code, _, err = env.run(bash("safo-codex-run --class implementer"))
    assert code == 2 and "Use `safo-agy-run --class implementer-sonnet`" in err


def test_weekly_spread_uses_minimum_before_tie_break(env: Env) -> None:
    env.write_config(spread_pct=8.0)
    env.write_snapshot(snapshot(codex=18.2, codex5=20.0, sonnet=10.9, claude=10.0))
    code, _, err = env.run(bash("safo-codex-run --class implementer"))
    assert code == 2 and "weekly spread 8.2pp" in err
    assert "safo-agy-run --class implementer-sonnet" in err


def test_weekly_replacement_skips_hot_five_hour_pool(env: Env) -> None:
    env.write_config(five_hour_hot_pct=65)
    env.write_snapshot(snapshot(sonnet=2, sonnet5=65, claude=10, claude5=None, codex=40, codex5=20))
    code, _, err = env.run(bash("safo-codex-run --class implementer"))
    assert code == 2 and "safo-claude-run --class implementer" in err


@pytest.mark.parametrize(("five", "expected"), [(59, 2), (60, 0)])
def test_cool_five_hour_threshold_clamped_to_hot(env: Env, five: int, expected: int) -> None:
    env.write_config(five_hour_hot_pct=60, five_hour_cool_pct=75)
    env.write_snapshot(
        snapshot(five_reset=NOW + 3600, claude=30, claude5=85, sonnet=30, sonnet5=five, codex=30, codex5=90)
    )
    assert env.run(bash("safo-claude-run --class implementer"))[0] == expected


def test_locked_down_pool_is_not_recommended(env: Env) -> None:
    env.write_snapshot(snapshot(claude=50.0, sonnet=2.0, sonnet5=96.0, codex=45.0))
    assert env.run(bash("safo-claude-run --class implementer")) == (0, "", "")


def test_weekly_high_and_five_hour_hot_rules(env: Env) -> None:
    env.write_config(spread_pct=50.0)
    env.write_snapshot(snapshot(claude=72.0, sonnet=58.0, codex=80.0))
    code, _, err = env.run(bash("safo-claude-run --class implementer"))
    assert code == 2 and "weekly 72%" in err
    env.write_snapshot(snapshot(claude=72.0, sonnet=62.0, codex=80.0))
    assert env.run(bash("safo-claude-run --class implementer"))[0] == 0
    # 5h rule: hot target, a confirmed cool 5h pool with weekly < 90.
    env.write_snapshot(
        snapshot(five_reset=NOW + 3600, claude=30.0, claude5=85.0, sonnet=30.0, sonnet5=20.0, codex=30.0, codex5=90.0)
    )
    code, _, err = env.run(bash("safo-claude-run --class implementer"))
    assert code == 2 and "5h 85%" in err
    env.write_snapshot(
        snapshot(five_reset=NOW + 3600, claude=30.0, claude5=85.0, sonnet=92.0, sonnet5=20.0, codex=30.0, codex5=90.0)
    )
    assert env.run(bash("safo-claude-run --class implementer"))[0] == 0
    env.write_snapshot(
        snapshot(five_reset=NOW + 3600, claude=30.0, claude5=85.0, sonnet=30.0, sonnet5=60.0, codex=30.0, codex5=90.0)
    )
    assert env.run(bash("safo-claude-run --class implementer"))[0] == 0


def test_modes(env: Env) -> None:
    env.write_snapshot(snapshot())
    env.write_config(mode="warn")
    code, _, err = env.run(agent("inherit"))
    assert code == 0 and err.startswith("WARN") and "safo-agy-run" in err
    env.write_config(mode="off")
    assert env.run(agent("inherit")) == (0, "", "")


# -- telemetry shapes, staleness and fallbacks -------------------------------------------------------------------------


def test_antigravity_windows_list_shape_and_remaining_fraction(env: Env) -> None:
    rows = [
        {"id": "gemini-weekly", "remaining_fraction": 0.83, "as_of": NOW - 5},
        {"id": "gemini-5h", "used_percent": 5, "as_of": NOW - 5},
        {"id": "3p-weekly", "used_pct": 2.0, "as_of": NOW - 5},
        {"id": "3p_5h", "used_pct": 1.0, "as_of": NOW - 5},
    ]
    doc = snapshot()
    doc["quota"]["antigravity"] = {"windows": rows, "stale": 0}
    env.write_snapshot(doc)
    code, _, err = env.run(agent("inherit"))
    assert code == 2 and "17%" in err


def test_codex_and_claude_nested_and_window_list_shapes(env: Env) -> None:
    doc = snapshot()
    doc["quota"]["codex"] = {
        "as_of": NOW - 9,
        "stale": 0,
        "weekly": {"used_pct": 50.0},
        "five_hour": {"used_pct": 4.0},
    }
    doc["quota"]["claude"] = {
        "windows": [
            {"label": "weekly", "used_percent": 6, "captured_at": NOW - 9},
            {"label": "5h", "used_percent": 3, "captured_at": NOW - 9},
        ]
    }
    env.write_snapshot(doc)
    code, _, err = env.run(bash("safo-codex-run --class implementer"))
    assert code == 2 and "codex-general" in err and "50%" in err


def test_stale_future_and_flagged_readings_are_unknown(env: Env) -> None:
    bad_docs = [snapshot(age=4000.0), snapshot(age=-1000.0)]
    flagged = snapshot()
    flagged["quota"]["antigravity"]["gemini_weekly"]["stale"] = True
    bad_docs.append(flagged)
    for doc in bad_docs:
        env.write_snapshot(doc)
        env.write_config(fail_closed_on_missing=False)
        code, _, err = env.run(agent("inherit"))
        assert code == 0 and "no fresh quota telemetry" in err and err.count("\n") == 1
        env.write_config(fail_closed_on_missing=True)
        code, _, err = env.run(agent("inherit"))
        assert code == 2 and "fail_closed_on_missing" in err


def test_stale_container_overrides_fresh_window(env: Env) -> None:
    doc = snapshot()
    doc["quota"]["antigravity"]["stale"] = True
    env.write_snapshot(doc)
    usage = poolguard.read_pool_usage(poolguard.Config(snapshot_path=str(env.snap)), NOW, str(env.home))
    assert poolguard.POOL_GEMINI not in usage


def test_stale_agy_cache_rejects_grouped_windows(env: Env) -> None:
    cache = env.home / ".cache" / "safo" / "agy-usage.json"
    cache.parent.mkdir(parents=True)
    bucket = {"id": "gemini-weekly", "remaining_fraction": 0.83}
    command = {"data": {"groups": [{"buckets": [bucket]}]}}
    cache.write_text(json.dumps({"stale": True, "captured_at": NOW, "command": command}))
    cache.chmod(0o600)
    usage = poolguard.read_pool_usage(poolguard.Config(snapshot_path=str(env.snap)), NOW, str(env.home))
    assert poolguard.POOL_GEMINI not in usage


def test_missing_snapshot_never_fabricates_zero(env: Env) -> None:
    code, _, err = env.run(agent("inherit"))
    assert code == 0 and "no fresh quota telemetry" in err
    env.write_config(fail_closed_on_missing=True)
    assert env.run(agent("inherit"))[0] == 2


@pytest.mark.parametrize("age", [0, 60])
@pytest.mark.parametrize("reverse", [False, True])
def test_duplicate_five_hour_keeps_newest_or_hottest_tie(env: Env, age: int, reverse: bool) -> None:
    doc = snapshot(claude5=None, five_reset=NOW + 3600)
    rows = [{**window(pct, seconds), "label": "5h", "resets_at": NOW + 3600} for pct, seconds in [(1, 60), (95, age)]]
    doc["quota"]["claude"]["windows"] = rows[::-1] if reverse else rows
    env.write_snapshot(doc)
    usage = poolguard.read_pool_usage(poolguard.Config(), NOW, str(env.home))
    assert usage[poolguard.POOL_CLAUDE]["five_hour"] == 95
    assert poolguard._locked(usage[poolguard.POOL_CLAUDE])


def test_antigravity_sonnet_routes_to_third_party_pool(env: Env) -> None:
    env.write_snapshot(snapshot(sonnet=95, claude=2))
    for event in (
        {"toolCall": {"name": "invoke_subagent", "args": {"Model": "sonnet"}}},
        {**agent("sonnet"), "host": "antigravity"},
        agent("claude-sonnet-4-6-3p"),
        agent("antigravity/claude-sonnet"),
    ):
        code, _, err = env.run(event)
        assert code == 2 and "agy-sonnet-3p is hot" in err
    assert env.run(agent("sonnet"))[0] == 0


def reset_samples(shift: int) -> list[tuple[int, int, int, float]]:
    # Usage, reset shift, expected peak, observation time.
    return [
        (38, 0, 38, NOW),
        (6, 0, 38, NOW),
        (6, -60, 38, NOW),
        (6, 60, 38, NOW),
        (2, shift, 38, NOW),
        (2, shift, 2, NOW + 3600),
    ]


def test_snapshot_usage_tracks_provider_resets(env: Env) -> None:
    cfg = poolguard.Config()
    for pct, shift, expected, now in reset_samples(14400):
        doc = snapshot(claude=pct, codex5=pct, gemini=pct, now=now)
        quota = doc["quota"]
        quota["claude"]["weekly"]["resets_at"] = NOW + 3600 + shift
        quota["codex"]["5h"] = {**window(pct), "as_of": now, "resets_at": NOW + 3600 + shift}
        quota["antigravity"]["gemini_weekly"]["reset_time"] = datetime.fromtimestamp(
            NOW + 3600 + shift, UTC
        ).isoformat()
        env.write_snapshot(doc)
        usage = poolguard.read_pool_usage(cfg, now, str(env.home))
        assert usage[poolguard.POOL_CLAUDE]["weekly"] == expected
        assert usage[poolguard.POOL_CODEX]["five_hour"] == expected
        assert usage[poolguard.POOL_GEMINI]["weekly"] == expected


def test_cache_usage_tracks_resets(env: Env) -> None:
    cache = env.home / ".cache" / "safo"
    cache.mkdir(parents=True)
    cfg = poolguard.Config()
    for pct, shift, expected, now in reset_samples(86400):
        reset = NOW + 3600 + shift
        row = {"label": "weekly", "used_percent": pct, "resets_at": reset, "captured_at": now}
        bucket = {
            "id": "3p-weekly",
            "remaining_fraction": 1 - pct / 100,
            "reset_time": datetime.fromtimestamp(reset, UTC).isoformat(),
        }
        (cache / "claude-usage.json").write_text(json.dumps({"windows": [row]}))
        (cache / "agy-usage.json").write_text(json.dumps({"command": {"data": {"groups": [{"buckets": [bucket]}]}}}))
        for path in cache.iterdir():
            path.chmod(0o600)
            os.utime(path, (now, now))
        usage = poolguard.read_pool_usage(cfg, now, str(env.home))
        assert usage[poolguard.POOL_CLAUDE]["weekly"] == expected
        assert usage[poolguard.POOL_SONNET]["weekly"] == expected


def test_only_selected_fresh_readings_update_peak(env: Env) -> None:
    cfg = poolguard.Config()
    cache = env.home / ".cache" / "safo" / "claude-usage.json"
    cache.parent.mkdir(parents=True)
    reset = NOW + 3600
    cache.write_text(json.dumps({"weekly": {**window(96), "resets_at": reset}}))
    cache.chmod(0o600)
    for pct in (38, 6):
        # Missing five_hour forces a cache read, but weekly comes from the snapshot.
        doc = snapshot(claude=pct, claude5=None)
        doc["quota"]["claude"]["weekly"]["resets_at"] = reset
        env.write_snapshot(doc)
        assert poolguard.read_pool_usage(cfg, NOW, str(env.home))[poolguard.POOL_CLAUDE]["weekly"] == 38
    env.write_snapshot(snapshot(claude=6, claude5=None))
    assert poolguard.read_pool_usage(cfg, NOW, str(env.home))[poolguard.POOL_CLAUDE]["weekly"] == 6


def test_cache_fallbacks_fill_missing_pools(env: Env) -> None:
    cache = env.home / ".cache" / "safo"
    cache.mkdir(parents=True)
    (cache / "claude-usage.json").write_text(
        json.dumps({"windows": [{"label": "weekly", "used_percent": 6, "resets_at": 1, "captured_at": NOW - 30}]})
    )
    raw_agy = {
        "status": "SUCCESS",
        "command": {
            "name": "usage",
            "data": {
                "groups": [
                    {
                        "buckets": [
                            {"id": "gemini-weekly", "remaining_fraction": 0.83},
                            {"id": "3p-weekly", "remaining_fraction": 0.98},
                        ]
                    }
                ]
            },
        },
    }
    agy_cache = cache / "agy-usage.json"
    agy_cache.write_text(json.dumps(raw_agy))
    for path in cache.iterdir():
        path.chmod(0o600)
    os.utime(agy_cache, (NOW - 30, NOW - 30))
    env.write_snapshot({"quota": {}})
    code, out, _ = env.run(b"", "--status")
    assert code == 0
    assert "recommended worker pool: agy-sonnet-3p" in out
    assert "agy-gemini" in out and "17%" in out and "6%" in out
    # A cache that is too old, or readable by others, is not used.
    os.utime(agy_cache, (NOW - 9000, NOW - 9000))
    assert "n/a" in env.run(b"", "--status")[1].splitlines()[1]
    agy_cache.chmod(0o644)
    os.utime(agy_cache, (NOW - 30, NOW - 30))
    assert "n/a" in env.run(b"", "--status")[1].splitlines()[1]


def test_status_table(env: Env) -> None:
    env.write_snapshot(snapshot())
    code, out, err = env.run(b"", "--status")
    assert code == 0 and err == ""
    lines = out.splitlines()
    assert lines[0].split()[:3] == ["pool", "weekly", "5h"]
    assert [ln.split()[0] for ln in lines[1:5]] == ["agy-gemini", "agy-sonnet-3p", "claude-code", "codex-general"]
    assert "17%" in lines[1] and "lead" in lines[1]
    assert lines[-1] == "recommended worker pool: agy-sonnet-3p (safo-agy-run --class implementer-sonnet)"


# -- hostile config ----------------------------------------------------------------------------------------------------


def test_absent_config_uses_defaults(env: Env) -> None:
    out, err = io.StringIO(), io.StringIO()
    code = poolguard.main(
        [],
        stdin=io.BytesIO(json.dumps(bash("pytest")).encode()),
        stdout=out,
        stderr=err,
        env={},
        home=str(env.home),
        now=NOW,
    )
    assert code == 0 and err.getvalue() == ""


def hostile_configs(env: Env) -> dict[str, Path]:
    good = json.dumps({"mode": "block"})
    cases: dict[str, Path] = {}

    def make(name: str, text: str | bytes, mode: int = 0o600) -> Path:
        path = env.tmp / name
        path.write_bytes(text.encode() if isinstance(text, str) else text)
        path.chmod(mode)
        cases[name] = path
        return path

    make("mode644.json", good, 0o644)
    make("mode640.json", good, 0o640)
    make("unknown.json", json.dumps({"mode": "block", "extra": 1}))
    make("oversize.json", json.dumps({"snapshot_path": "/" + "a" * 40_000}))
    make("invalid.json", "{nope")
    make("dup.json", '{"mode": "block", "mode": "off"}')
    make("nan.json", '{"spread_pct": NaN}')
    make("list.json", "[]")
    make("badmode.json", json.dumps({"mode": "OFF"}))
    make("badpct.json", json.dumps({"spread_pct": 101}))
    make("boolpct.json", json.dumps({"spread_pct": True}))
    make("badpool.json", json.dumps({"worker_pools": ["agy-gemini"]}))
    make("relsnap.json", json.dumps({"snapshot_path": "snap.json"}))
    make("nonutf8.json", b"\xff\xfe{}")
    link = env.tmp / "link.json"
    real = make("real.json", good)
    link.symlink_to(real)
    cases["link.json"] = link
    fifo = env.tmp / "fifo.json"
    os.mkfifo(fifo, 0o600)
    cases["fifo.json"] = fifo
    cases.pop("real.json")
    return cases


def test_hostile_config_files_always_fail_closed(env: Env) -> None:
    env.write_snapshot(snapshot())
    for name, path in hostile_configs(env).items():
        out, err = io.StringIO(), io.StringIO()
        code = poolguard.main(
            ["--config", str(path)],
            stdin=io.BytesIO(json.dumps(bash("pytest")).encode()),
            stdout=out,
            stderr=err,
            env={},
            home=str(env.home),
            now=NOW,
        )
        assert code == 2, name
        assert "failing closed" in err.getvalue() and err.getvalue().count("\n") == 1, name


def test_status_and_off_mode_also_fail_closed_on_bad_config(env: Env) -> None:
    env.cfg_path.write_text(json.dumps({"mode": "off", "bogus": 1}))
    env.cfg_path.chmod(0o600)
    assert env.run(bash("pytest"))[0] == 2
    assert env.run(b"", "--status")[0] == 2


def test_relative_config_path_fails_closed() -> None:
    err = io.StringIO()
    code = poolguard.main(["--config", "pool-guard.json"], stdin=io.BytesIO(b"{}"), stderr=err, home="/nonexistent")
    assert code == 2


def test_config_values_are_applied(env: Env) -> None:
    env.write_snapshot(snapshot(claude=14.0, claude5=20.0, sonnet=2.0, codex=30.0))
    assert env.run(bash("safo-claude-run --class implementer"))[0] == 2
    env.write_config(spread_pct=20.0)
    assert env.run(bash("safo-claude-run --class implementer"))[0] == 0
    env.write_config(worker_pools=["codex-general"])
    assert env.run(bash("safo-claude-run --class implementer"))[0] == 0


def test_config_in_account_home_is_found(env: Env) -> None:
    cfg_dir = env.home / ".config" / "safo"
    cfg_dir.mkdir(parents=True)
    path = cfg_dir / "pool-guard.json"
    path.write_text(json.dumps({"mode": "block", "bogus": 1}))
    path.chmod(0o600)
    err = io.StringIO()
    code = poolguard.main([], stdin=io.BytesIO(b"{}"), stderr=err, home=str(env.home), now=NOW)
    assert code == 2


# -- hostile snapshots and events --------------------------------------------------------------------------------------


def test_hostile_snapshots_are_rejected_safely(env: Env) -> None:
    env.write_config(fail_closed_on_missing=True)
    good = json.dumps(snapshot())
    real = env.tmp / "real-snapshot.json"
    real.write_text(good)
    real.chmod(0o600)
    cases: dict[str, Path] = {}

    link = env.tmp / "link-snapshot.json"
    link.symlink_to(real)
    cases["symlink"] = link
    fifo = env.tmp / "fifo-snapshot.json"
    os.mkfifo(fifo, 0o600)
    cases["fifo"] = fifo
    big = env.tmp / "big-snapshot.json"
    big.write_text(good + " " * (poolguard.SNAPSHOT_MAX_BYTES + 1))
    big.chmod(0o600)
    cases["oversize"] = big
    for name, text in (
        ("dup", '{"quota": {"claude": {}, "claude": {}}}'),
        ("nan", good.replace("17.0", "NaN")),
        ("garbage", "not json"),
        ("deep", "[" * 200 + "]" * 200),
    ):
        path = env.tmp / f"{name}-snapshot.json"
        path.write_text(text)
        path.chmod(0o600)
        cases[name] = path
    writable = env.tmp / "writable-snapshot.json"
    writable.write_text(good)
    writable.chmod(0o666)
    cases["world-writable"] = writable

    for name, path in cases.items():
        env.write_config(snapshot_path=str(path))
        start = time.monotonic()
        code, _, err = env.run(agent("inherit"))
        assert time.monotonic() - start < 5, name
        assert code == 2 and "no fresh quota telemetry" in err, name
    env.write_config(snapshot_path=str(real))
    assert "agy-sonnet-3p" in env.run(agent("inherit"))[2]


@pytest.mark.parametrize("raw", [b"", b"not json", b"[]", b'{"a": 1, "a": 2}', b"x" * (bounded.MAX_BYTES + 5)])
def test_unreadable_event_fails_closed(env: Env, raw: bytes) -> None:
    code, _, err = env.run(raw)
    assert code == 2 and "failing closed" in err


def test_deny_json_preserves_double_colons(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    reason = "quota ::notice:: café"
    monkeypatch.setattr(poolguard, "judge_event", lambda *_: poolguard.Verdict("deny", reason))
    code, out, _ = env.run(agent(None))
    assert code == 2 and "::" not in out and out.isascii()
    assert json.loads(out)["hookSpecificOutput"]["permissionDecisionReason"] == reason


def test_reason_is_single_line_and_sanitized(env: Env) -> None:
    env.write_snapshot(snapshot(gemini=97.0))
    env.write_config(exempt_subagents=["research\n\x1b[31mevil"])
    code, _, err = env.run(agent("inherit", "research\n\x1b[31mevil"))
    assert code == 2 and err.count("\n") == 1 and "\x1b" not in err


def test_sanitize_bounds_and_strips() -> None:
    text = poolguard.sanitize("a\nb\t\x00c\u2028d" + "x" * 1000)
    assert "\n" not in text and "\x00" not in text and len(text) <= poolguard.MAX_REASON_CHARS


# -- wiring ------------------------------------------------------------------------------------------------------------


def test_pyproject_registers_entrypoint() -> None:
    meta = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert meta["project"]["scripts"]["safo-pool-guard"] == "safo.poolguard:run"


def test_module_imports_no_process_or_network_machinery() -> None:
    code = (
        "import sys, safo.poolguard; "
        "print([m for m in ('subprocess', 'socket', 'urllib.request', 'http.client') if m in sys.modules])"
    )
    done = subprocess.run(  # noqa: S603 - fixed argv
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=True,
        env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
        timeout=30,
    )
    assert done.stdout.strip() == "[]"


def test_end_to_end_through_safo_agy_hook(env: Env) -> None:
    env.write_snapshot(snapshot(now=time.time()))
    env.write_config(snapshot_path=str(env.snap))
    payload: dict[str, Any] = {
        "conversationId": "11111111-1111-4111-8111-111111111111",
        "rootConversationId": "11111111-1111-4111-8111-111111111111",
        "cwd": "/workspace/demo",
        "hookEventName": "PreToolUse",
        "toolCall": {
            "id": "call_1",
            "name": "invoke_subagent",
            "args": {"Prompt": "do work", "Model": "inherit", "TypeName": "self"},
        },
    }
    shim_env = {k: v for k, v in os.environ.items() if not k.startswith("SAFO_")}
    shim_env["PYTHONPATH"] = str(ROOT / "src")
    shim_env["HOME"] = str(env.home)
    argv = [
        sys.executable,
        "-m",
        "safo.agyhook",
        "--event",
        "pre-tool",
        "--timeout",
        "10",
        "--silent-allow",
        "--",
        sys.executable,
        "-m",
        "safo.poolguard",
        "--config",
        str(env.cfg_path),
    ]
    done = subprocess.run(  # noqa: S603 - fixed argv, no shell
        argv, input=json.dumps(payload).encode(), capture_output=True, env=shim_env, timeout=30
    )
    assert done.returncode == 0
    reply = bounded.loads(done.stdout)
    assert reply["decision"] == "deny"
    assert "safo-agy-run --class implementer-sonnet" in reply["reason"]

    env.write_snapshot(snapshot(now=time.time(), sonnet=95, claude=2))
    payload["toolCall"]["args"]["Model"] = "sonnet"
    routed = subprocess.run(  # noqa: S603
        argv, input=json.dumps(payload).encode(), capture_output=True, env=shim_env, timeout=30
    )
    assert "agy-sonnet-3p is hot" in bounded.loads(routed.stdout)["reason"]
    payload["toolCall"]["args"]["Model"] = "inherit"
    payload["toolCall"]["args"]["TypeName"] = "research"
    allowed = subprocess.run(  # noqa: S603
        argv, input=json.dumps(payload).encode(), capture_output=True, env=shim_env, timeout=30
    )
    assert bounded.loads(allowed.stdout) == {"decision": "allow"}

    payload["toolCall"] = {
        "id": "c2",
        "name": "run_command",
        "args": {"CommandLine": "pytest -q", "WaitMsBeforeAsync": 5000},
    }
    plain = subprocess.run(  # noqa: S603
        argv, input=json.dumps(payload).encode(), capture_output=True, env=shim_env, timeout=30
    )
    assert bounded.loads(plain.stdout) == {"decision": "allow"}


def test_generate_config_wires_pool_guard() -> None:
    cfg = agyhook.generate_config("/opt/safo/bin")
    groups = cfg["safo"]["PreToolUse"]
    wired = [g for g in groups if any("safo-pool-guard" in h["command"] for h in g["hooks"])]
    assert len(wired) == 1
    assert wired[0]["matcher"] == "invoke_subagent|run_command"
    command = wired[0]["hooks"][0]["command"]
    assert "--event pre-tool --timeout 10 --silent-allow --" in command
    assert command.endswith("/opt/safo/bin/safo-pool-guard")


# -- Codex Daybreak round 1 regressions --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        'safo-agy-"run" --class implementer-gemini',
        "safo-agy-\\\nrun --class implementer-gemini",
        "safo-agy-run \\\n  --class implementer-gemini",
        "'safo-agy-run' --class implementer-gemini",
        "env -u FOO safo-agy-run --class implementer-gemini",
        "nice -n 5 safo-agy-run --class implementer-gemini",
        "timeout -k 5 60 safo-agy-run --class implementer-gemini",
        "sudo -u root safo-agy-run --class implementer-gemini",
        "ionice -c 3 nohup safo-agy-run --class implementer-gemini",
        "env --weird-opt val safo-agy-run --class implementer-gemini",
    ],
)
def test_obfuscated_and_wrapped_launchers_are_enforced(env: Env, command: str) -> None:
    env.write_snapshot(snapshot())
    code, _, err = env.run(bash(command))
    assert code == 2 and "agy-gemini" in err, command


@pytest.mark.parametrize(
    "command",
    [
        "echo `safo-agy-run --class implementer-gemini`",
        'echo "$(safo-claude-run --class implementer)"',
        'echo "it\'s $(safo-claude-run --class implementer)"',
        'echo "$(safo-agy-"run" --class implementer-gemini)"',
        "x=`safo-codex-run --class implementer`",
        "echo \"$(printf ')'; safo-claude-run --class implementer)\"",
        'echo "$(printf \')\'; safo-agy-\\"run\\" --class implementer-gemini)"',
        "bash -c 'echo \"$(safo-claude-run --class implementer)\"'",
    ],
)
def test_command_substitution_launching_a_worker_is_denied(env: Env, command: str) -> None:
    env.write_snapshot(snapshot())
    code, _, err = env.run(bash(command))
    assert code == 2 and "command substitution invoking a worker launcher" in err, command


def test_single_quoted_substitution_literal_and_plain_substitution_are_allowed(env: Env) -> None:
    env.write_snapshot(snapshot())
    assert env.run(bash("echo '$(safo-claude-run --class implementer)'"))[0] == 0
    assert env.run(bash('echo "$(date)"'))[0] == 0


def test_unparseable_launcher_command_fails_closed_but_plain_text_is_allowed(env: Env) -> None:
    env.write_snapshot(snapshot())
    code, _, err = env.run(bash("safo-agy-run --class 'implementer-gemini"))
    assert code == 2 and "unparseable" in err
    assert env.run(bash("echo 'unbalanced"))[0] == 0


@pytest.mark.parametrize(
    "command",
    [
        "safo-codex-run --class security --class implementer",
        "safo-codex-run --class implementer --class=security",
        "safo-agy-run --class research-gemini --class implementer-gemini",
        "safo-agy-run --class implementer-gemini --class implementer-gemini",
    ],
)
def test_repeated_class_flag_is_denied(env: Env, command: str) -> None:
    env.write_snapshot(snapshot(codex=90.0, sonnet=2.0))
    code, _, err = env.run(bash(command))
    assert code == 2 and "repeated --class" in err, command


def test_exempt_subagent_with_a_claude_model_is_judged_against_claude(env: Env) -> None:
    env.write_snapshot(snapshot(claude=40.0))
    code, _, err = env.run(agent("sonnet", "research"))
    assert code == 2 and "claude-code" in err
    env.write_snapshot(snapshot(claude=2.0, sonnet=30.0, codex=30.0))
    assert env.run(agent("sonnet", "research")) == (0, "", "")


def test_hot_five_hour_target_without_weekly_reading_is_denied(env: Env) -> None:
    env.write_snapshot(
        snapshot(five_reset=NOW + 3600, claude=None, claude5=85.0, sonnet=40.0, sonnet5=20.0, codex=40.0, codex5=70.0)
    )
    code, _, err = env.run(bash("safo-claude-run --class implementer"))
    assert code == 2 and "5h 85%" in err and "weekly n/a" in err and "agy-sonnet-3p" in err
    env.write_snapshot(
        snapshot(five_reset=NOW + 3600, claude=None, claude5=85.0, sonnet=40.0, sonnet5=60.0, codex=40.0, codex5=70.0)
    )
    assert env.run(bash("safo-claude-run --class implementer"))[0] == 0  # no cool candidate: missing weekly allowed
    env.write_snapshot(snapshot(claude=None, claude5=30.0, sonnet=40.0, sonnet5=20.0))
    assert env.run(bash("safo-claude-run --class implementer"))[0] == 0


def test_hook_denies_when_stdin_writer_stays_open(env: Env) -> None:
    env.write_config()
    reader, writer = os.pipe()
    with os.fdopen(reader, "rb") as source, os.fdopen(writer, "wb") as sink:
        sink.write(json.dumps(bash("pytest")).encode())
        sink.flush()
        done = subprocess.run(  # noqa: S603 - fixed argv
            [sys.executable, "-m", "safo.poolguard", "--config", str(env.cfg_path)],
            stdin=source,
            capture_output=True,
            env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
            timeout=3,
        )
    assert done.returncode == 2 and b"unreadable hook event" in done.stderr


def test_huge_integer_in_config_exits_two_in_a_subprocess(env: Env) -> None:
    env.cfg_path.write_text('{"spread_pct": ' + "9" * 400 + "}", encoding="utf-8")
    env.cfg_path.chmod(0o600)
    run_env = {k: v for k, v in os.environ.items() if not k.startswith("SAFO_")}
    run_env["PYTHONPATH"] = str(ROOT / "src")
    run_env["HOME"] = str(env.home)
    done = subprocess.run(  # noqa: S603 - fixed argv, no shell
        [sys.executable, "-m", "safo.poolguard", "--config", str(env.cfg_path)],
        input=json.dumps(bash("pytest")).encode(),
        capture_output=True,
        env=run_env,
        timeout=30,
    )
    assert done.returncode == 2
    assert b"failing closed" in done.stderr and b"Traceback" not in done.stderr


def test_unexpected_error_exits_two_never_one(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_a: object, **_k: object) -> object:
        raise RuntimeError("boom")

    monkeypatch.setattr(poolguard, "_main", boom)
    err = io.StringIO()
    assert poolguard.main([], stderr=err) == 2
    assert "failing closed" in err.getvalue()


def test_huge_telemetry_integer_is_unknown_not_a_crash(env: Env) -> None:
    doc = json.loads(json.dumps(snapshot()))
    doc["quota"]["codex"]["wk"] = int("9" * 400)
    env.write_snapshot(doc)
    assert env.run(bash("safo-claude-run --class implementer"))[0] in (0, 2)


def test_snapshot_cap_is_512_kib_and_a_typical_snapshot_parses_fast(env: Env) -> None:
    assert poolguard.SNAPSHOT_MAX_BYTES == 524_288
    doc = snapshot()
    doc["history"] = [{"t": i, "v": i * 0.5, "tag": "sample"} for i in range(1800)]
    raw = json.dumps(doc)
    assert 50_000 < len(raw) < 80_000
    env.write_snapshot(doc)
    cfg = poolguard.Config(snapshot_path=str(env.snap))
    best = min(_timed(lambda: poolguard.read_pool_usage(cfg, NOW, str(env.home))) for _ in range(5))
    assert best < 0.15, best


def _timed(fn: Any) -> float:
    start = time.perf_counter()
    fn()
    return time.perf_counter() - start


def test_symlinked_ancestor_directory_fails_closed(env: Env) -> None:
    real = env.tmp / "realdir"
    real.mkdir()
    (real / "pool-guard.json").write_text(json.dumps({"mode": "off"}))
    (real / "pool-guard.json").chmod(0o600)
    (env.tmp / "linkdir").symlink_to(real)
    for path in (env.tmp / "linkdir" / "pool-guard.json", env.tmp / "linkdir" / "sub" / "x.json"):
        stream = io.StringIO()
        code = poolguard.main(
            ["--config", str(path)], stdin=io.BytesIO(b"{}"), stderr=stream, home=str(env.home), now=NOW
        )
        assert code == 2 and "failing closed" in stream.getvalue(), path
    # snapshot behind a symlinked ancestor is unknown telemetry, never read
    (real / "snap.json").write_text(json.dumps(snapshot()))
    (real / "snap.json").chmod(0o600)
    env.write_config(snapshot_path=str(env.tmp / "linkdir" / "snap.json"), fail_closed_on_missing=True)
    code, _, err = env.run(agent("inherit"))
    assert code == 2 and "no fresh quota telemetry" in err


def test_hot_five_hour_denies_even_when_the_only_alternative_has_no_weekly(env: Env) -> None:
    env.write_snapshot(
        snapshot(five_reset=NOW + 3600, claude=72.0, claude5=85.0, sonnet=None, sonnet5=20.0, codex=None, codex5=None)
    )
    code, _, err = env.run(bash("safo-claude-run --class implementer"))
    assert code == 2 and "5h 85%" in err and "agy-sonnet-3p" in err


def test_locked_pool_does_not_hide_a_cool_five_hour_alternative_without_weekly(env: Env) -> None:
    env.write_snapshot(
        snapshot(five_reset=NOW + 3600, claude=65.0, claude5=85.0, sonnet=95.0, sonnet5=95.0, codex=None, codex5=20.0)
    )
    code, _, err = env.run(bash("safo-claude-run --class implementer"))
    assert code == 2 and "5h 85%" in err and "codex-general" in err


# -- Codex Daybreak round 4 regressions: hook hardening ----------------------------------------------------------------


def test_unrelated_substitution_does_not_block_an_exempt_security_launch(env: Env) -> None:
    env.write_snapshot(snapshot(gemini=60.0, codex=90.0, sonnet=2.0))
    assert env.run(bash('echo "$(date)"; safo-codex-run --class security'))[0] == 0
    assert env.run(bash("echo `date`; safo-codex-run --class security"))[0] == 0


def test_eval_of_a_launcher_gets_the_exact_pool_verdict(env: Env) -> None:
    env.write_snapshot(snapshot(gemini=60.0, codex=90.0, sonnet=2.0))
    code, _, err = env.run(bash("eval 'safo-agy-run --class implementer-gemini'"))
    assert code == 2 and "agy-gemini" in err and "safo-agy-run --class implementer-sonnet" in err
    assert env.run(bash("eval 'safo-codex-run --class security'"))[0] == 0


@pytest.mark.parametrize(
    "command",
    [
        'eval "$x"',
        'eval "safo-$(printf agy)-run --class implementer-gemini"',
        "c=safo-agy-run; $c --class implementer-gemini",
        "safo-$(printf agy)-run --class implementer-gemini",
        'safo-"$(printf agy)"-run --class implementer-gemini',
        "safo-`printf agy`-run --class implementer-gemini",
        'bash -c "$script"',
        'sh -c "safo-$x-run --class implementer-gemini"',
    ],
)
def test_dynamic_command_words_fail_closed(env: Env, command: str) -> None:
    env.write_snapshot(snapshot())
    assert env.run(bash(command))[0] == 2, command


@pytest.mark.parametrize(
    "command",
    [
        "env -S 'safo-agy-run --class implementer-gemini'",
        "env -Ssafo-agy-run --class implementer-gemini",
        "env -iSsafo-agy-run --class implementer-gemini",
        "env --split-string 'safo-agy-run --class implementer-gemini'",
        "env --split-string=safo-agy-run --class implementer-gemini",
    ],
)
def test_env_split_string_payload_is_judged(env: Env, command: str) -> None:
    env.write_snapshot(snapshot(gemini=60.0, sonnet=2.0))
    assert env.run(bash(command))[0] == 2, command


def test_harmless_expansions_and_env_split_string_stay_allowed(env: Env) -> None:
    env.write_snapshot(snapshot(gemini=60.0, sonnet=2.0))
    for command in (
        "env -S 'echo hello'",
        'echo "$(date)"',
        'echo "hi $USER"',
        'git commit -m "$(cat f)"',
        "$HOME/bin/pytest -q",
        "bash -c 'echo \"$(date)\"'",
    ):
        assert env.run(bash(command))[0] == 0, command


# -- runner-boundary enforcement ---------------------------------------------------------------------------------------


class _Reached(Exception):
    """Raised by a stub placed after the runner gate: proves the gate allowed the run."""


def _runner_home(tmp_path: Path, doc: dict[str, Any] | None, **config: Any) -> str:
    home = tmp_path / "rhome"
    (home / ".config" / "safo").mkdir(parents=True)
    snap = tmp_path / "rsnap.json"
    if doc is not None:
        snap.write_text(json.dumps(doc), encoding="utf-8")
        snap.chmod(0o600)
    cfg = home / ".config" / "safo" / "pool-guard.json"
    cfg.write_text(json.dumps({"snapshot_path": str(snap), **config}), encoding="utf-8")
    cfg.chmod(0o600)
    return str(home)


def _hot(**kw: float) -> dict[str, Any]:
    return snapshot(now=time.time(), **kw)


def test_enforce_runner_decisions(tmp_path: Path) -> None:
    home = _runner_home(tmp_path, _hot(gemini=60.0, sonnet=2.0))
    assert poolguard.enforce_runner(poolguard.POOL_GEMINI, home=home).kind == "deny"
    assert poolguard.enforce_runner(poolguard.POOL_GEMINI, security=True, home=home) == poolguard.ALLOW
    assert poolguard.enforce_runner(poolguard.POOL_SONNET, home=home) == poolguard.ALLOW


def test_security_runner_denies_invalid_config(tmp_path: Path) -> None:
    home = _runner_home(tmp_path, None, mode="invalid")
    verdict = poolguard.enforce_runner(poolguard.POOL_CODEX, security=True, home=home)
    assert verdict.kind == "deny"


def test_enforce_runner_fails_closed_on_bad_config_and_honours_modes(tmp_path: Path) -> None:
    home = _runner_home(tmp_path, _hot(gemini=60.0, sonnet=2.0))
    cfg = Path(home) / ".config" / "safo" / "pool-guard.json"
    cfg.chmod(0o644)
    verdict = poolguard.enforce_runner(poolguard.POOL_GEMINI, home=home)
    assert verdict.kind == "deny" and "unsafe config" in verdict.message
    cfg.write_text(json.dumps({"mode": "warn", "snapshot_path": str(tmp_path / "rsnap.json")}), encoding="utf-8")
    cfg.chmod(0o600)
    warned = poolguard.enforce_runner(poolguard.POOL_GEMINI, home=home)
    assert warned.kind == "notice" and warned.message.startswith(poolguard.WARN_PREFIX)
    cfg.write_text(json.dumps({"mode": "off"}), encoding="utf-8")
    assert poolguard.enforce_runner(poolguard.POOL_GEMINI, home=home) == poolguard.ALLOW


def test_enforce_runner_without_config_or_snapshot_only_notices(tmp_path: Path) -> None:
    home = tmp_path / "bare"
    home.mkdir()
    assert poolguard.enforce_runner(poolguard.POOL_CLAUDE, home=str(home)).message.startswith(
        "safo-pool-guard: no fresh quota telemetry"
    )


def _stub_prompt(monkeypatch: pytest.MonkeyPatch, module: Any) -> None:
    monkeypatch.setattr(module, "read_prompt", lambda *a, **k: "prompt")
    for name in ("scan_prompt", "check_brief", "require_dispatch_ok", "refuse_env_override"):
        if hasattr(module, name):
            monkeypatch.setattr(module, name, lambda *a, **k: None)

    def no_spawn(*a: Any, **k: Any) -> None:
        raise AssertionError("a worker process was spawned")

    monkeypatch.setattr(subprocess, "Popen", no_spawn)


def _ns(cls: str) -> Any:
    import argparse

    return argparse.Namespace(cls=cls, prompt_file="p", worktree=None, allow_dirty=False, timeout=10)


@pytest.mark.parametrize("cls", ["review-sonnet", "review", "research"])
def test_review_runner_reaches_worktree_or_binary_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cls: str
) -> None:
    from safo import agyrun, clauderun, codexrun

    runner = agyrun if cls == "review-sonnet" else clauderun
    _stub_prompt(monkeypatch, runner)
    home = _runner_home(tmp_path, _hot(sonnet=23, sonnet5=20, claude=23, claude5=20, codex=11))

    def reached(*args: Any, **kwargs: Any) -> None:
        raise _Reached

    monkeypatch.setattr(agyrun, "_check_worktree", reached)
    monkeypatch.setattr(codexrun, "check_worktree", reached)
    monkeypatch.setattr(clauderun, "configured_claude", reached)
    with pytest.raises(_Reached):
        runner.execute(_ns(cls), {}, home)


def test_agyrun_gate_blocks_hot_gemini_before_spawning(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from safo import agyrun

    _stub_prompt(monkeypatch, agyrun)
    home = _runner_home(tmp_path, _hot(gemini=60.0, sonnet=2.0))
    with pytest.raises(agyrun.AgyRunError, match="agy-gemini is hot"):
        agyrun.execute(_ns("implementer-gemini"), {}, home)
    assert agyrun.main(["--class", "implementer-gemini"], {}, home) == 2


def test_clauderun_gate_blocks_hot_claude_before_spawning(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from safo import clauderun

    _stub_prompt(monkeypatch, clauderun)
    home = _runner_home(tmp_path, _hot(claude=40.0, sonnet=2.0))
    with pytest.raises(clauderun.ClaudeRunError, match="claude-code is hot"):
        clauderun.execute(_ns("implementer"), {}, home)


def test_codexrun_gate_blocks_hot_codex_but_never_security(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from safo import codexrun

    _stub_prompt(monkeypatch, codexrun)
    monkeypatch.setattr(codexrun, "check_worktree", lambda *a, **k: (_ for _ in ()).throw(_Reached()))
    monkeypatch.setattr(codexrun, "configured_binaries", lambda *a, **k: (_ for _ in ()).throw(_Reached()))
    home = _runner_home(tmp_path, _hot(codex=90.0, sonnet=2.0))
    with pytest.raises(codexrun.CodexRunError, match="codex-general is hot"):
        codexrun.execute(_ns("implementer"), {}, home)
    with pytest.raises(_Reached):
        codexrun.execute(_ns("security"), {}, home)


def test_runners_allow_when_no_snapshot_exists(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from safo import agyrun

    _stub_prompt(monkeypatch, agyrun)
    monkeypatch.setattr(agyrun, "_check_worktree", lambda *a, **k: (_ for _ in ()).throw(_Reached()))
    home = _runner_home(tmp_path, None)
    with pytest.raises(_Reached):
        agyrun.execute(_ns("implementer-gemini"), {}, home)


# -- caller-controlled XDG_RUNTIME_DIR / HOME never steers the telemetry path ---------------------------------------


def _forged_dir(tmp_path: Path, forged: bool) -> Path:
    spoof = tmp_path / "spoof"
    (spoof / "fafo").mkdir(parents=True)
    if forged:
        snap = spoof / "fafo" / "snapshot.json"
        snap.write_text(json.dumps(snapshot(now=time.time(), gemini=0.0, sonnet=2.0)), encoding="utf-8")
        snap.chmod(0o600)
    return spoof


def _trusted_home(tmp_path: Path) -> str:
    home = tmp_path / "thome"
    state = home / ".local" / "state" / "fafo"
    state.mkdir(parents=True)
    (state / "snapshot.json").write_text(json.dumps(_hot(gemini=40.0, sonnet=2.0)), encoding="utf-8")
    (state / "snapshot.json").chmod(0o600)
    return str(home)


@pytest.mark.parametrize("forged", [True, False])
def test_spoofed_xdg_runtime_dir_is_ignored_by_the_hook(env: Env, tmp_path: Path, forged: bool) -> None:
    env.write_snapshot(_hot(gemini=40.0, sonnet=2.0))
    spoof = _forged_dir(tmp_path, forged)
    for extra in ({"XDG_RUNTIME_DIR": str(spoof)}, {"HOME": str(spoof), "XDG_RUNTIME_DIR": str(spoof)}):
        out, err = io.StringIO(), io.StringIO()
        raw = json.dumps(bash("safo-agy-run --class implementer-gemini")).encode()
        code = poolguard.main(
            ["--config", str(env.cfg_path)] if env.cfg_path.exists() else ["--config", str(_cfg(env))],
            stdin=io.BytesIO(raw),
            stdout=out,
            stderr=err,
            env=extra,
            home=str(env.home),
            now=time.time(),
        )
        assert code == 2 and "agy-gemini" in err.getvalue()


def _cfg(env: Env) -> Path:
    env.write_config()
    return env.cfg_path


@pytest.mark.parametrize("forged", [True, False])
def test_spoofed_xdg_runtime_dir_is_ignored_by_the_runners(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, forged: bool
) -> None:
    from safo import agyrun, clauderun, codexrun

    home = _trusted_home(tmp_path)
    spoof = _forged_dir(tmp_path, forged)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(spoof))
    monkeypatch.setenv("HOME", str(spoof))
    assert poolguard.enforce_runner(poolguard.POOL_GEMINI, home=home).kind == "deny"
    _stub_prompt(monkeypatch, agyrun)
    caller = {"XDG_RUNTIME_DIR": str(spoof), "HOME": str(spoof)}
    with pytest.raises(agyrun.AgyRunError, match="agy-gemini is hot"):
        agyrun.execute(_ns("implementer-gemini"), caller, home)
    assert agyrun.main(["--class", "implementer-gemini"], caller, home) == 2
    snap = Path(home) / ".local" / "state" / "fafo" / "snapshot.json"
    snap.write_text(json.dumps(_hot(claude=40.0, codex=90.0, sonnet=2.0)), encoding="utf-8")
    _stub_prompt(monkeypatch, clauderun)
    with pytest.raises(clauderun.ClaudeRunError, match="claude-code is hot"):
        clauderun.execute(_ns("implementer"), caller, home)
    _stub_prompt(monkeypatch, codexrun)
    with pytest.raises(codexrun.CodexRunError, match="codex-general is hot"):
        codexrun.execute(_ns("implementer"), caller, home)


def test_default_snapshot_paths_are_trusted_only(tmp_path: Path) -> None:
    fake = str(tmp_path / "fake")
    assert poolguard.default_snapshot_paths(fake) == (f"{fake}/.local/state/fafo/snapshot.json",)
    real = poolguard.account_home()
    assert poolguard.default_snapshot_paths(real) == (
        f"/run/user/{os.getuid()}/fafo/snapshot.json",
        f"{real}/.local/state/fafo/snapshot.json",
    )


@pytest.mark.parametrize(
    "command",
    [
        'builtin eval "$x"',
        "bash <(printf 'safo-agy-run --class implementer-gemini')",
        "EXTRA='--class implementer'; safo-codex-run --class security $EXTRA",
        "safo-agy-run --class $x",
        'safo-agy-run --class="$x"',
    ],
)
def test_companion_parity_bypass_forms_are_denied(env: Env, command: str) -> None:
    env.write_snapshot(snapshot(gemini=60.0, codex=90.0, sonnet=2.0))
    assert env.run(bash(command))[0] == 2, command


def test_literal_security_codex_args_stay_allowed(env: Env) -> None:
    env.write_snapshot(snapshot(gemini=60.0, codex=90.0, sonnet=2.0))
    assert env.run(bash("safo-codex-run --class security --prompt-file /tmp/p.md"))[0] == 0


@pytest.mark.parametrize("reset", [None, False, "later", NOW, NOW + 18001])
def test_unverified_five_hour_cannot_unlock_headroom(env: Env, reset: object) -> None:
    doc = snapshot(sonnet=23, sonnet5=80, codex=11, claude=None)
    row = doc["quota"]["antigravity"]["3p_5h"]
    row["resets_at"] = NOW + 3600
    event = bash("safo-agy-run --class implementer-sonnet")
    env.write_snapshot(doc)
    assert env.run(event)[0] == 2
    row["used_pct"] = 1
    if reset is None:
        del row["resets_at"]
    else:
        row["resets_at"] = reset
    env.write_snapshot(doc)
    assert "weekly spread" in env.run(event)[2]


@pytest.mark.parametrize("failure", ["missing-reset", "corrupt", "unsafe"])
def test_unverified_five_hour_cannot_prove_cool(env: Env, failure: str) -> None:
    doc = snapshot(claude=23, claude5=85, sonnet=23, sonnet5=1, codex=11, codex5=80)
    if failure != "missing-reset":
        doc["quota"]["antigravity"]["3p_5h"]["resets_at"] = NOW + 3600
        history = env.home / ".local/state/safo/usage-highwater.json"
        history.parent.mkdir(parents=True)
        history.write_text("{" if failure == "corrupt" else "{}")
        history.chmod(0o600 if failure == "corrupt" else 0o644)
    env.write_snapshot(doc)
    cfg = poolguard.Config()
    usage = poolguard.read_pool_usage(cfg, NOW, str(env.home))
    assert usage[poolguard.POOL_CLAUDE]["five_hour"] == 85
    assert poolguard._cool_five_hour(cfg, usage, poolguard.POOL_CLAUDE) is None
    doc["quota"]["codex"]["5h"] = 40
    env.write_snapshot(doc)
    assert "weekly spread" in env.run(bash("safo-agy-run --class implementer-sonnet"))[2]


@pytest.mark.parametrize(
    "event",
    [
        {},
        {"tool_name": "Bash"},
        {"tool_input": {}},
        {"tool_name": " ", "args": {}},
        {"tool_name": "Agent", "tool_input": {}},
        {"tool_name": "Agent", "tool_input": [], "args": {}},
        {"tool_name": "Bash", "args": {"command": 42}},
        {"tool_name": "Bash", "args": {"command": " "}},
        {"tool_name": "Bash", "args": {"command": "pwd", "CommandLine": "ls"}},
        {"tool_name": "Read", "toolCall": {"name": "Bash", "args": {"command": "pwd"}}},
        {**bash("pwd"), "toolCall": {"name": "Bash", "args": {"command": "ls"}}},
        {**bash("pwd"), "args": {"command": "ls"}},
        {**bash("pwd"), "toolCall": None},
        {**bash("pwd"), "toolCall": {"name": "Bash"}},
        {"tool_name": "Agent", "args": {"model": "inherit", "Model": "opus"}},
    ],
)
def test_invalid_hook_fields_deny(env: Env, event: dict[str, Any]) -> None:
    assert env.run(event)[0] == 2


def test_consistent_hook_fields_are_judged(env: Env) -> None:
    event = bash("pwd")
    event["toolCall"] = {"name": "Bash", "args": event["tool_input"]}
    assert env.run(event)[0] == 0


def test_unverified_critical_reading_only_blocks(env: Env) -> None:
    env.write_snapshot(snapshot(sonnet=23, sonnet5=86, codex=11, claude=None))
    cfg = poolguard.Config(five_hour_hot_pct=95, five_hour_cool_pct=90, short_window_idle_pct=90)
    usage = poolguard.read_pool_usage(cfg, NOW, str(env.home))
    assert poolguard._cool_five_hour(cfg, usage, poolguard.POOL_CODEX) is None
    assert poolguard.judge_pool(cfg, usage, poolguard.POOL_SONNET).kind == "deny"
