# SPDX-License-Identifier: Apache-2.0
"""Tests for `safo-pool-guard`, the mechanical pool-balance PreToolUse gate (#1129)."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import time
import tomllib
from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import pytest

from safo import agyhook, bounded, poolguard

ROOT = Path(__file__).parent.parent
NOW = 1_800_000_000.0
DAY = 86_400
CLAUDE_WORKERS = ("agy-sonnet-3p", "claude-code", "codex-general")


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
) -> dict[str, Any]:
    """The shapes FAFO really emits: quota.antigravity (dict keys), quota.claude, quota.codex (flat)."""
    agy: dict[str, Any] = {}
    for key, pct in (("gemini_weekly", gemini), ("3p_weekly", sonnet), ("gemini_5h", gemini5), ("3p_5h", sonnet5)):
        if pct is not None:
            agy[key] = {**window(pct, age), "as_of": now - age}
            if key == "3p_weekly":
                agy[key]["resets_in_s"] = 3.5 * DAY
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

    def run(self, event: object, *extra_args: str, environ: dict[str, str] | None = None) -> tuple[int, str, str]:
        if not self.cfg_path.exists():
            self.write_config()
        raw = event if isinstance(event, bytes) else json.dumps(event).encode()
        out, err = io.StringIO(), io.StringIO()
        code = poolguard.main(
            ["--config", str(self.cfg_path), *extra_args],
            stdin=io.BytesIO(raw),
            stdout=out,
            stderr=err,
            env=environ or {},
            home=str(self.home),
            now=NOW,
        )
        return code, out.getvalue(), err.getvalue()


@pytest.fixture
def runnable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(poolguard, "_runner_readiness", lambda home, pool: poolguard.READY)


@pytest.fixture
def env(tmp_path: Path, runnable: None) -> Env:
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


def test_default_workers_and_claude_opt_in(env: Env) -> None:
    cfg = poolguard.parse_config({})
    assert cfg.worker_pools == poolguard.WORKER_POOLS == ("agy-gemini", "agy-sonnet-3p", "codex-general")
    assert cfg.primary_pool == "agy-gemini" and cfg.primary_pace_limit == 1.0
    event = bash("safo-claude-run --class implementer")
    assert "claude-code is disabled" in env.run(event)[2]
    env.write_snapshot(snapshot(gemini=3, sonnet=10, claude=0))
    for launch in (event, agent("sonnet")):
        code, _, err = env.run(launch)
        assert code == 2 and "claude-code is disabled" in err and "safo-agy-run --class implementer-gemini" in err
    env.write_config(worker_pools=CLAUDE_WORKERS)
    assert env.run(event) == (0, "", "")


def test_under_pace_beats_lower_raw_usage(env: Env) -> None:
    doc = snapshot(gemini=11, sonnet=46, codex=0)
    doc["quota"]["antigravity"]["gemini_weekly"]["resets_in_s"] = 5.1 * DAY
    doc["quota"]["codex"]["wk_resets_in_s"] = 6.99 * DAY
    env.write_snapshot(doc)
    assert env.run(agent("inherit")) == (0, "", "")
    assert env.run(bash("safo-agy-run --class implementer-gemini")) == (0, "", "")
    code, out, err = env.run(b"", "--status", "--json")
    assert code == 0 and err == ""
    data = json.loads(out)
    assert data["recommended"] == "agy-gemini"
    assert data["pools"]["agy-gemini"]["pace"] == 0.41
    assert data["pools"]["codex-general"]["pace"] == 0.0
    status = env.run(b"", "--status")[1]
    assert "pace" in status and "0.41" in status.splitlines()[1]
    assert "recommended worker pool: agy-gemini" in status


def test_over_pace_spills_to_sonnet_then_returns_immediately(env: Env) -> None:
    doc = snapshot(gemini=50, sonnet=25, codex=55, claude=0)
    row = doc["quota"]["antigravity"]["gemini_weekly"]
    row["resets_in_s"] = 4 * DAY
    env.write_snapshot(doc)
    assert json.loads(env.run(b"", "--json")[1])["recommended"] == "agy-sonnet-3p"
    code, _, err = env.run(agent("inherit"))
    assert code == 2 and "pace" in err and "1.17" in err and "safo-agy-run --class implementer-sonnet" in err
    assert env.run(bash("safo-agy-run --class implementer-sonnet")) == (0, "", "")
    row["resets_in_s"] = 2.88 * DAY
    env.write_snapshot(doc)
    data = json.loads(env.run(b"", "--json")[1])
    assert data["recommended"] == "agy-gemini" and data["pools"]["agy-gemini"]["pace"] == 0.85
    assert env.run(agent("inherit")) == (0, "", "")


@pytest.mark.parametrize("pool", [None, *poolguard.ALL_POOLS])
def test_primary_config(pool: str | None) -> None:
    cfg = poolguard.parse_config({"primary_pool": pool, "primary_pace_limit": 5})
    assert cfg.primary_pool == pool and cfg.primary_pace_limit == 5


@pytest.mark.parametrize("value", ["bogus", False, [], 1])
def test_invalid_primary_pool(value: object) -> None:
    with pytest.raises(poolguard.ConfigError):
        poolguard.parse_config({"primary_pool": value})


@pytest.mark.parametrize("value", [None, True, "1", -1, 0, 5.01, float("inf"), float("nan"), 10**400])
def test_invalid_primary_limit(value: object) -> None:
    with pytest.raises(poolguard.ConfigError):
        poolguard.parse_config({"primary_pace_limit": value})


def test_pace_limit_is_inclusive_and_overrides_raw_spread() -> None:
    usage = {"agy-gemini": {"weekly": 25.0, "resets_in_s": 3.5 * DAY}, "codex-general": {"weekly": 26.0}}
    cfg = poolguard.Config(primary_pace_limit=0.5)
    assert poolguard.recommend(cfg, usage) == "codex-general"
    assert poolguard.judge_pool(cfg, usage, "agy-gemini").kind == "deny"
    usage["codex-general"]["weekly"] = 0
    assert poolguard.recommend(poolguard.Config(primary_pace_limit=0.501), usage) == "agy-gemini"
    raw = poolguard.Config(primary_pool=None)
    assert poolguard.recommend(raw, usage) == "codex-general"
    assert poolguard.judge_pool(raw, usage, "agy-gemini").kind == "deny"


@pytest.mark.parametrize(("weekly", "five"), [(95, 1), (2, 80), (2, 95)])
def test_under_pace_cannot_override_lockdown_or_hot_five_hour(weekly: int, five: int) -> None:
    usage = {
        "agy-gemini": {"weekly": float(weekly), "five_hour": float(five), "resets_in_s": 3600.0},
        "agy-sonnet-3p": {"weekly": 20.0, "five_hour": 5.0, "resets_in_s": 3.5 * DAY},
    }
    assert poolguard.recommend(poolguard.Config(), usage) == "agy-sonnet-3p"
    assert poolguard.judge_pool(poolguard.Config(), usage, "agy-gemini").kind == "deny"


@pytest.mark.parametrize("seconds", [None, 0, -1, 7 * DAY + 1, "bad", True])
def test_unusable_reset_omits_pace(env: Env, seconds: object) -> None:
    doc = snapshot()
    doc["quota"]["antigravity"]["gemini_weekly"]["resets_in_s"] = seconds
    env.write_snapshot(doc)
    data = json.loads(env.run(b"", "--json")[1])
    assert "pace" not in data["pools"]["agy-gemini"]
    assert data["recommended"] == "agy-sonnet-3p" and env.run(agent("inherit"))[0] == 2


@pytest.mark.parametrize("seconds", [None, 0, -1, 7 * DAY + 1, "bad"])
def test_strict_primary_requires_valid_reset(env: Env, seconds: object) -> None:
    doc = snapshot(gemini=1)
    if seconds is not None:
        doc["quota"]["antigravity"]["gemini_weekly"]["resets_in_s"] = seconds
    env.write_snapshot(doc)
    assert env.run(agent("inherit"))[0] == 0
    env.write_config(fail_closed_on_missing=True)
    code, _, err = env.run(agent("inherit"))
    assert code == 2 and "agy-gemini reset" in err


def test_strict_first_hour_spills_at_real_pace(env: Env) -> None:
    env.write_config(fail_closed_on_missing=True, primary_pace_min_elapsed_seconds=0)
    doc = snapshot(gemini=1)
    doc["quota"]["antigravity"]["gemini_weekly"]["resets_in_s"] = 7 * DAY - 1800
    env.write_snapshot(doc)
    data = json.loads(env.run(b"", "--json")[1])
    assert data["pools"]["agy-gemini"]["pace"] == pytest.approx(3.36)
    assert data["recommended"] == "agy-sonnet-3p"
    code, _, err = env.run(agent("inherit"))
    assert code == 2 and "3.36x" in err and "implementer-sonnet" in err


def _damp_usage(weekly: float, elapsed_s: float, *, five: float = 5.0, sonnet: float = 5.0) -> poolguard.Usage:
    return {
        "agy-gemini": {"weekly": weekly, "five_hour": five, "resets_in_s": float(7 * DAY) - elapsed_s},
        "agy-sonnet-3p": {"weekly": sonnet, "five_hour": 0.0, "resets_in_s": 3.5 * DAY},
    }


def test_damped_pace_numbers() -> None:
    week = {"weekly": 9.0, "resets_in_s": float(7 * DAY) - 15 * 3600}
    assert poolguard.weekly_pace(week, min_elapsed_seconds=DAY) == pytest.approx(0.63)
    assert poolguard.weekly_pace(week) == pytest.approx(9 * 168 / (100 * 15))
    reset = {"weekly": 1.0, "resets_in_s": float(7 * DAY)}
    assert poolguard.weekly_pace(reset, min_elapsed_seconds=DAY) == pytest.approx(0.07)
    assert poolguard.weekly_pace(reset) == float("inf")
    runaway = {"weekly": 15.0, "resets_in_s": float(7 * DAY) - 3600}
    assert poolguard.weekly_pace(runaway, min_elapsed_seconds=DAY) == pytest.approx(1.05)
    mid = {"weekly": 40.0, "resets_in_s": 3.5 * DAY}
    assert poolguard.weekly_pace(mid, min_elapsed_seconds=DAY) == poolguard.weekly_pace(mid) == pytest.approx(0.8)


def test_post_reset_early_window_is_not_spilled() -> None:
    cfg = poolguard.Config()
    usage = _damp_usage(9.0, 15 * 3600, five=21.0, sonnet=18.0)
    assert poolguard.recommend(cfg, usage) == "agy-gemini"
    assert poolguard.judge_pool(cfg, usage, "agy-gemini") == poolguard.ALLOW
    raw = poolguard.Config(primary_pace_min_elapsed_seconds=0)
    assert poolguard.judge_pool(raw, usage, "agy-gemini").kind == "deny"


def test_reset_boundary_is_finite_and_allowed() -> None:
    cfg = poolguard.Config()
    usage = _damp_usage(1.0, 0.0)
    pace = poolguard.weekly_pace(usage["agy-gemini"], min_elapsed_seconds=cfg.primary_pace_min_elapsed_seconds)
    assert pace is not None and pace < 1.0
    assert poolguard.judge_pool(cfg, usage, "agy-gemini") == poolguard.ALLOW
    out = poolguard.status_json(cfg, usage)
    assert json.loads(out)["pools"]["agy-gemini"]["pace"] == 0.07
    assert "0.07x" in poolguard.status_text(cfg, usage)


def test_status_damping_applies_only_to_primary_pool() -> None:
    cfg = poolguard.Config()
    window = {"weekly": 9.0, "five_hour": 10.0, "resets_in_s": float(7 * DAY - 15 * 3600)}
    usage: Any = {"agy-gemini": dict(window), "agy-sonnet-3p": dict(window)}
    pools = json.loads(poolguard.status_json(cfg, usage))["pools"]
    assert pools["agy-gemini"]["pace"] == 0.63
    assert pools["agy-sonnet-3p"]["pace"] == 1.01
    text = poolguard.status_text(cfg, usage)
    gemini = next(line for line in text.splitlines() if line.startswith("agy-gemini"))
    sonnet = next(line for line in text.splitlines() if line.startswith("agy-sonnet-3p"))
    assert "0.63x" in gemini
    assert "1.01x" in sonnet


def test_day_one_runaway_burn_still_spills() -> None:
    cfg = poolguard.Config()
    usage = _damp_usage(15.0, 3600)
    assert poolguard.recommend(cfg, usage) == "agy-sonnet-3p"
    verdict = poolguard.judge_pool(cfg, usage, "agy-gemini")
    assert verdict.kind == "deny" and "1.05x" in verdict.message


def test_zero_min_elapsed_restores_raw_pace() -> None:
    cfg = poolguard.parse_config({"primary_pace_min_elapsed_seconds": 0})
    usage = _damp_usage(1.0, 0.0)
    assert poolguard.judge_pool(cfg, usage, "agy-gemini").kind == "deny"


def test_min_weekly_pct_floor_applies_to_pace_only() -> None:
    base: dict[str, Any] = {"primary_pace_min_elapsed_seconds": 0}
    usage = _damp_usage(10.0, 3600)
    assert poolguard.judge_pool(poolguard.parse_config(base), usage, "agy-gemini").kind == "deny"
    floored = poolguard.parse_config({**base, "primary_pace_min_weekly_pct": 15.0})
    assert poolguard.judge_pool(floored, usage, "agy-gemini") == poolguard.ALLOW
    assert poolguard.recommend(floored, usage) == "agy-gemini"
    hot = _damp_usage(10.0, 3600, five=85.0, sonnet=20.0)
    assert poolguard.judge_pool(floored, hot, "agy-gemini").kind == "deny"
    locked = _damp_usage(96.0, 3600, five=1.0, sonnet=20.0)
    pinned = poolguard.parse_config({**base, "primary_pace_min_weekly_pct": 100.0})
    assert poolguard.judge_pool(pinned, locked, "agy-gemini").kind == "deny"


def test_pace_damping_config_defaults() -> None:
    cfg = poolguard.parse_config({})
    assert cfg.primary_pace_min_elapsed_seconds == DAY and cfg.primary_pace_min_weekly_pct == 0.0
    cfg = poolguard.parse_config({"primary_pace_min_elapsed_seconds": 7 * DAY, "primary_pace_min_weekly_pct": 100})
    assert cfg.primary_pace_min_elapsed_seconds == 7 * DAY and cfg.primary_pace_min_weekly_pct == 100.0


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("primary_pace_min_elapsed_seconds", True),
        ("primary_pace_min_elapsed_seconds", -1),
        ("primary_pace_min_elapsed_seconds", 7 * DAY + 1),
        ("primary_pace_min_elapsed_seconds", 1.5),
        ("primary_pace_min_elapsed_seconds", float("nan")),
        ("primary_pace_min_elapsed_seconds", "60"),
        ("primary_pace_min_weekly_pct", True),
        ("primary_pace_min_weekly_pct", -0.1),
        ("primary_pace_min_weekly_pct", 100.1),
        ("primary_pace_min_weekly_pct", float("nan")),
    ],
)
def test_invalid_pace_damping_config_fails_closed(env: Env, key: str, value: object) -> None:
    with pytest.raises(poolguard.ConfigError):
        poolguard.parse_config({key: value})
    env.cfg_path.write_text(json.dumps({"mode": "off", key: value}))
    env.cfg_path.chmod(0o600)
    assert env.run(bash("pytest"))[0] == 2
    assert env.run(b"", "--status")[0] == 2


def test_pace_at_reset() -> None:
    window = {"weekly": 0.0, "resets_in_s": float(7 * DAY)}
    assert poolguard.weekly_pace(window) == 0.0
    window["weekly"] = 1.0
    assert poolguard.weekly_pace(window) == float("inf")
    assert "Infinity" not in poolguard.status_json(poolguard.Config(), {"agy-gemini": window})


def test_antigravity_returns_to_gemini_while_codex_runs_in_parallel() -> None:
    cfg = poolguard.Config()
    usage = {
        "agy-gemini": {"weekly": 40.0, "resets_in_s": 3.5 * DAY, "five_hour": 5.0},
        "agy-sonnet-3p": {"weekly": 12.0, "five_hour": 5.0, "resets_in_s": 3.5 * DAY},
        "codex-general": {"weekly": 10.0, "five_hour": 5.0},
    }
    verdict = poolguard.judge_pool(cfg, usage, "agy-sonnet-3p")
    assert verdict.kind == "deny" and "implementer-gemini" in verdict.message and "below" in verdict.message
    assert poolguard.judge_pool(cfg, usage, "codex-general") == poolguard.ALLOW
    assert poolguard.judge_pool(cfg, usage, "agy-gemini") == poolguard.ALLOW
    usage["codex-general"]["weekly"] = 30.0
    assert poolguard.judge_pool(cfg, usage, "codex-general").kind == "deny"


@pytest.mark.parametrize(("weekly", "remaining"), [(50.0, 3.5 * DAY), (7.0, 562464)])
def test_ranked_spillover_overrides_spread_at_pace_limit(weekly: float, remaining: float) -> None:
    cfg = poolguard.Config(primary_pace_min_elapsed_seconds=0)
    usage = {
        "agy-gemini": {"weekly": weekly, "resets_in_s": remaining, "five_hour": 5.0},
        "agy-sonnet-3p": {"weekly": 30.0, "five_hour": 5.0, "resets_in_s": 3.5 * DAY},
        "codex-general": {"weekly": 10.0, "five_hour": 5.0},
    }
    assert poolguard.weekly_pace(usage["agy-gemini"]) == 1.0
    assert poolguard.recommend(cfg, usage) == "agy-sonnet-3p"
    verdict = poolguard.judge_pool(cfg, usage, "agy-gemini")
    assert verdict.kind == "deny" and "implementer-sonnet" in verdict.message
    assert poolguard.judge_pool(cfg, usage, "agy-sonnet-3p") == poolguard.ALLOW
    reordered = poolguard.Config(
        worker_pools=("agy-gemini", "codex-general", "agy-sonnet-3p"),
        primary_pace_min_elapsed_seconds=0,
    )
    assert poolguard.recommend(reordered, usage) == "codex-general"
    usage["agy-sonnet-3p"]["weekly"] = cfg.weekly_high_pct
    assert poolguard.recommend(cfg, usage) == "codex-general"
    usage["agy-sonnet-3p"]["weekly"] = 85.0
    usage["codex-general"]["weekly"] = 75.0
    assert poolguard.recommend(cfg, usage) == "codex-general"


@pytest.mark.parametrize("target", [poolguard.POOL_GEMINI, poolguard.POOL_SONNET, poolguard.POOL_CODEX])
def test_strict_primary_requires_five_hour(target: str) -> None:
    usage = {target: {"weekly": 1.0, "resets_in_s": DAY}}
    assert poolguard.judge_pool(poolguard.Config(primary_pool=target), usage, target) == poolguard.ALLOW
    cfg = poolguard.Config(primary_pool=target, fail_closed_on_missing=True)
    verdict = poolguard.judge_pool(cfg, usage, target)
    assert verdict.kind == "deny" and "fail_closed_on_missing" in verdict.message
    assert poolguard.recommend(cfg, usage) is None


@pytest.mark.parametrize("target", [poolguard.POOL_SONNET, poolguard.POOL_CODEX])
@pytest.mark.parametrize("field", ["weekly", "five_hour"])
def test_strict_secondary_requires_both_windows(target: str, field: str) -> None:
    usage = {
        poolguard.POOL_GEMINI: {"weekly": 80.0, "five_hour": 5.0, "resets_in_s": 4 * DAY},
        target: {field: 30.0, **({"resets_in_s": 3.5 * DAY} if field == "weekly" else {})},
    }
    cfg = poolguard.Config(fail_closed_on_missing=True)
    verdict = poolguard.judge_pool(cfg, usage, target)
    assert verdict.kind == "deny" and "fail_closed_on_missing" in verdict.message
    assert poolguard.recommend(cfg, usage) is None
    if field == "weekly":
        assert poolguard.judge_pool(poolguard.Config(), usage, target) == poolguard.ALLOW


@pytest.mark.parametrize("field", ["weekly", "five_hour"])
def test_strict_research_requires_both_windows(field: str) -> None:
    usage = {poolguard.POOL_GEMINI: {field: 30.0}}
    cfg = poolguard.Config(fail_closed_on_missing=True)
    verdict = poolguard.judge_exempt(cfg, usage, "research")
    assert verdict.kind == "deny" and "fail_closed_on_missing" in verdict.message
    assert poolguard.judge_exempt(poolguard.Config(), usage, "research") == poolguard.ALLOW


@pytest.mark.parametrize("field", ["weekly", "five_hour"])
@pytest.mark.parametrize("invalid", [-1.0, 101.0, float("nan"), float("inf")])
def test_strict_invalid_windows_count_as_missing(field: str, invalid: float) -> None:
    cfg = poolguard.Config(fail_closed_on_missing=True)
    target = poolguard.POOL_GEMINI
    usage = {target: {"weekly": 30.0, "five_hour": 5.0, "resets_in_s": DAY, field: invalid}}
    for verdict in (poolguard.judge_pool(cfg, usage, target), poolguard.judge_exempt(cfg, usage, "research")):
        assert verdict.kind == "deny" and "fail_closed_on_missing" in verdict.message


@pytest.mark.parametrize("field", ["weekly", "five_hour"])
@pytest.mark.parametrize("target", [poolguard.POOL_GEMINI, poolguard.POOL_CODEX])
def test_lockdown_without_replacement(field: str, target: str) -> None:
    usage = {target: {field: 95.0}, poolguard.POOL_SONNET: {"weekly": 99.0}}
    for strict in (False, True):
        verdict = poolguard.judge_pool(poolguard.Config(fail_closed_on_missing=strict), usage, target)
        assert verdict.kind == "deny" and f"{target} is in lockdown" in verdict.message
        assert "no replacement worker pool is available; wait for a reset" in verdict.message


def test_lockdown_skips_incomplete_primary(env: Env) -> None:
    env.write_config(fail_closed_on_missing=True)
    env.write_snapshot(snapshot(gemini=1, sonnet=95))
    code, _, err = env.run(bash("safo-agy-run --class implementer-sonnet"))
    assert code == 2 and "lockdown" in err and "safo-codex-run --class implementer" in err


def test_hot_below_lockdown_with_no_cool_pool() -> None:
    cfg = poolguard.Config()
    usage = {pool: {"weekly": 10.0, "five_hour": 80.0} for pool in cfg.worker_pools}
    verdict = poolguard.judge_pool(cfg, usage, poolguard.POOL_CODEX)
    assert verdict.kind == "deny" and "all worker pools" in verdict.message
    usage[poolguard.POOL_SONNET]["five_hour"] = 60.0
    assert poolguard.judge_pool(cfg, usage, poolguard.POOL_CODEX) == poolguard.ALLOW


def test_hot_spillover_returns_to_primary_but_never_to_an_over_pace_pool() -> None:
    cfg = poolguard.Config(primary_pace_min_elapsed_seconds=0)
    usage = {
        "agy-gemini": {"weekly": 11.0, "five_hour": 10.0, "resets_in_s": 5.1 * DAY},
        "agy-sonnet-3p": {"weekly": 46.0, "five_hour": 85.0},
        "codex-general": {"weekly": 0.0, "five_hour": 0.0},
    }
    verdict = poolguard.judge_pool(cfg, usage, "agy-sonnet-3p")
    assert verdict.kind == "deny" and "implementer-gemini" in verdict.message
    usage["agy-gemini"]["resets_in_s"] = 6.5 * DAY
    usage["codex-general"]["weekly"] = 35.0
    assert poolguard.recommend(cfg, usage) == "codex-general"
    assert poolguard.judge_pool(cfg, usage, "codex-general") == poolguard.ALLOW
    assert "safo-codex-run" in poolguard.judge_pool(cfg, usage, "agy-sonnet-3p").message


def test_cache_reset_stays_with_its_weekly_sample(env: Env) -> None:
    cache = env.home / ".cache" / "safo" / "agy-usage.json"
    cache.parent.mkdir(parents=True)
    cache.write_text(json.dumps({"gemini_weekly": {"used_pct": 25, "resets_at": NOW + 3.5 * DAY}}))
    cache.chmod(0o600)
    os.utime(cache, (NOW, NOW))
    assert json.loads(env.run(b"", "--json")[1])["pools"]["agy-gemini"]["pace"] == 0.5
    env.write_snapshot(snapshot(gemini=10, gemini5=None))
    assert json.loads(env.run(b"", "--json")[1])["pools"]["agy-gemini"] == {"weekly": 10}


def test_reset_encodings_and_weekly_window_selection(env: Env) -> None:
    doc = snapshot(gemini=25, claude=25, codex=25, age=0)
    reset = NOW + 3.5 * DAY
    agy = doc["quota"]["antigravity"]
    agy["gemini_weekly"]["reset_time"] = datetime.fromtimestamp(reset, UTC).isoformat().replace("+00:00", "Z")
    agy["gemini_5h"]["resets_in_s"] = 120
    doc["quota"]["claude"]["weekly"]["resets_at"] = reset
    doc["quota"]["codex"]["wk_resets_in_s"] = 3.5 * DAY
    env.write_snapshot(doc)
    usage = poolguard.read_pool_usage(poolguard.Config(), NOW, str(env.home))
    for pool in ("agy-gemini", "claude-code", "codex-general"):
        assert usage[pool]["weekly"] == 25 and usage[pool]["resets_in_s"] == 3.5 * DAY
        assert poolguard.weekly_pace(usage[pool]) == pytest.approx(0.5)
    assert usage["agy-gemini"]["five_hour"] == 5


@pytest.mark.parametrize("model", ["inherit", None, "pro", "flash", "flash_lite", "gemini-4-neon-high"])
@pytest.mark.parametrize("kind", ["self", "browser"])
def test_gemini_hot_subagent_is_denied_with_the_replacement_command(env: Env, model: str | None, kind: str) -> None:
    env.write_snapshot(snapshot())  # Gemini 17, 3P Sonnet 2, Claude Code 6
    code, out, err = env.run(agent(model, kind))
    assert code == 2
    assert bounded.loads(out)["hookSpecificOutput"]["permissionDecisionReason"] == err.strip()
    assert err.count("\n") == 1
    assert "agy-gemini" in err and "17%" in err and "agy-sonnet-3p" in err and "2%" in err
    assert "safo-agy-run --class implementer-sonnet" in err


def test_claude_model_agent_targets_claude_code(env: Env) -> None:
    env.write_snapshot(snapshot(claude=40.0, gemini5=80.0))
    code, _, err = env.run(agent("sonnet"))
    assert code == 2 and "claude-code" in err and "safo-agy-run --class implementer-sonnet" in err


def test_sonnet_subagents_use_third_party_pool() -> None:
    cfg = poolguard.Config(disabled_pools=("agy-sonnet-3p",))
    usage = {"claude-code": {"weekly": 1.0}, "codex-general": {"weekly": 2.0}}
    for event in (agent("sonnet"), {"toolCall": {"name": "invoke_subagent", "args": {"Model": "Claude-Sonnet"}}}):
        verdict = poolguard.judge_event(cfg, lambda: (cfg, usage), event, host_client="antigravity-cli")
        assert verdict.kind == "deny" and "agy-sonnet-3p is disabled" in verdict.message
    legacy = bash("safo-claude-run --class implementer")
    usage["claude-code"]["weekly"] = 40.0
    verdict = poolguard.judge_event(cfg, lambda: (cfg, usage), legacy)
    assert verdict.kind == "deny" and "claude-code is disabled" in verdict.message


@pytest.mark.parametrize("reason", ["disabled", "failed", "degraded"])
def test_unavailable_gemini_blocks_direct_and_research(reason: Literal["disabled", "failed", "degraded"]) -> None:
    workers = dict.fromkeys(poolguard.WORKER_POOLS, poolguard.READY)
    if reason == "disabled":
        cfg = poolguard.Config(disabled_pools=("agy-gemini",))
    else:
        workers["agy-gemini"] = poolguard.Readiness("unavailable", reason)
        cfg = poolguard.Config(readiness=workers)
    usage = {"agy-gemini": {"weekly": 1.0}, "agy-sonnet-3p": {"weekly": 2.0, "resets_in_s": 3.5 * DAY}}
    for event in (agent("inherit"), agent("inherit", "research"), bash("safo-agy-run --class research")):
        verdict = poolguard.judge_event(cfg, lambda: (cfg, usage), event, host_client="antigravity-cli")
        assert verdict.kind == "deny" and reason in verdict.message
        assert "safo-agy-run --class implementer-sonnet" in verdict.message


@pytest.mark.parametrize("closed", [True, False])
def test_failed_target_without_quota_respects_missing_policy(closed: bool) -> None:
    workers = {"codex-general": poolguard.Readiness("unavailable", "failed"), "agy-gemini": poolguard.READY}
    cfg = poolguard.Config(readiness=workers, fail_closed_on_missing=closed)
    verdict = poolguard.judge_pool(cfg, {}, "codex-general")
    assert verdict.kind == "deny"
    assert ("safo-agy-run --class implementer-gemini" in verdict.message) == (not closed)


def test_disabled_gemini_denies_research_runner(env: Env) -> None:
    env.cfg_path = env.home / ".config/safo/pool-guard.json"
    env.cfg_path.parent.mkdir(parents=True)
    env.write_config(disabled_pools=["agy-gemini"])
    env.write_snapshot(snapshot(gemini=1))
    verdict = poolguard.enforce_runner("agy-gemini", research=True, home=str(env.home), now=NOW)
    assert verdict.kind == "deny" and "agy-gemini is disabled" in verdict.message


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
    assert code == 2 and "agy-sonnet-3p" in err and "40%" in err and "safo-codex-run --class implementer" in err


def test_claude_run_denied_when_hot(env: Env) -> None:
    env.write_snapshot(snapshot(claude=30.0, sonnet=2.0))
    code, _, err = env.run(bash("safo-claude-run --class review"))
    assert code == 2 and "claude-code" in err


@pytest.mark.parametrize(
    ("codex", "advice"),
    [(10.0, "safo-codex-run --class implementer"), (95.0, "no replacement worker pool is available; wait for a reset")],
)
def test_research_lockdown_skips_locked_sonnet(codex: float, advice: str) -> None:
    usage = {
        poolguard.POOL_GEMINI: {"weekly": 95.0, "five_hour": 5.0},
        poolguard.POOL_SONNET: {"weekly": 96.0, "five_hour": 5.0},
        poolguard.POOL_CODEX: {"weekly": codex, "five_hour": 5.0},
    }
    verdict = poolguard.judge_exempt(poolguard.Config(), usage, "research")
    assert verdict.kind == "deny"
    assert advice in verdict.message
    assert "implementer-sonnet" not in verdict.message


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


@pytest.mark.parametrize(
    "script",
    [
        "if true; then RUN; fi",
        "if false; then true; elif true; then RUN; fi",
        "if false; then true; else RUN; fi",
        "if ! false; then RUN; fi",
        "if ! RUN; then true; fi",
        "while true; do RUN; done",
        "until false; do RUN; done",
        "for x in a b; do RUN; done",
        "case x in x) RUN ;; esac",
        "{ RUN; }",
        "(RUN)",
        "bash -c 'if true; then RUN; fi'",
        "sh -c 'while true; do RUN; done'",
        "time -p RUN",
        "coproc RUN",
        "nocorrect noglob RUN",
    ],
)
def test_control_words_route_to_locked_pool(env: Env, script: str) -> None:
    command = script.replace("RUN", "safo-agy-run --class implementer-gemini")
    env.write_snapshot(snapshot(gemini=95))
    code, _, err = env.run(bash(command))
    assert code == 2 and "agy-gemini is in lockdown" in err


@pytest.mark.parametrize(
    "script",
    [
        "echo hi; then RUN",
        "(RUN)",
        "if true; then env FOO=1 RUN; fi",
        "function f { RUN; }; f",
        "function f() { RUN; }; f",
        "f() { RUN; }; f",
        "coproc WORKER RUN",
        "coproc WORKER { RUN; }",
        "coproc worker (RUN)",
        "coproc { RUN; }",
        "coproc RUN",
    ],
)
def test_compound_launcher_preserves_primary_class(script: str) -> None:
    command = script.replace("RUN", "safo-agy-run --class implementer-sonnet")
    assert poolguard.launches(command) == [("agy", ["implementer-sonnet"])]


@pytest.mark.parametrize("argument", ['")"', '"&&"', '"|"', "';'", r"\;"])
def test_echo_literal_separators_do_not_launch(argument: str) -> None:
    assert poolguard.launches(f"echo {argument} safo-agy-run --class implementer-sonnet") == []


@pytest.mark.parametrize(
    "command",
    [
        "echo hi # safo-agy-run --class implementer-sonnet",
        'echo "#notacomment" safo-agy-run',
        "echo hi # ignored; safo-agy-run --class implementer-sonnet",
        "echo hi # $(safo-agy-run --class implementer-sonnet)",
    ],
)
def test_shell_comments_and_echo_arguments_do_not_launch(command: str) -> None:
    assert poolguard.launches(command) == []


@pytest.mark.parametrize("prefix", ["echo hi # comment\n", "echo hi#there; ", 'echo "#"; '])
def test_launcher_after_comment_or_literal_hash(prefix: str) -> None:
    command = prefix + "safo-agy-run --class implementer-sonnet"
    assert poolguard.launches(command) == [("agy", ["implementer-sonnet"])]


def test_ordinary_commands_and_tools_allowed_without_reading_telemetry(env: Env) -> None:
    # No snapshot at all and fail_closed_on_missing: a read would deny or print a notice.
    env.write_config(fail_closed_on_missing=True)
    for command in (
        "pytest -q",
        "git status",
        "gh pr view 5",
        "ruff check .",
        "grep safo-codex-run README.md",
        'echo "(" safo-agy-run --class implementer-sonnet ")"',
        'echo ";" then safo-agy-run --class implementer-sonnet',
        "echo then safo-agy-run --class implementer-gemini",
        "echo function f safo-agy-run --class implementer-sonnet",
        "echo coproc WORKER safo-agy-run --class implementer-sonnet",
        "if true; then env echo safo-agy-run --class implementer-sonnet; fi",
        "env --argv0 val echo safo-agy-run --class implementer-sonnet",
        "env -S echo safo-agy-run --class implementer-sonnet",
        "nice -n 5 printf %s safo-agy-run --class implementer-sonnet",
        "timeout 5 grep safo-agy-run README.md",
        "coproc echo safo-agy-run --class implementer-sonnet",
        "if true; then echo safo-agy-run --class implementer-gemini; fi",
        "echo 'safo-agy-run --class gemini-worker'",
        "safo-codex-run",
    ):
        if command != "safo-codex-run":
            assert poolguard.launches(command) == [], command
        assert env.run(bash(command)) == (0, "", ""), command
    for tool in ("Read", "Write", "Edit", "read_file", "write_file", "edit_file"):
        assert env.run({"tool_name": tool, "tool_input": {"file_path": "/x"}}) == (0, "", "")


def test_tie_prefers_the_earlier_worker_pool(env: Env) -> None:
    env.write_snapshot(snapshot(gemini=10.5, sonnet=10.0, codex=30.0))
    code, _, err = env.run(bash("safo-codex-run --class implementer"))
    assert code == 2 and "Use `safo-agy-run --class implementer-gemini`" in err


def test_locked_down_pool_is_not_recommended(env: Env) -> None:
    env.write_snapshot(snapshot(gemini=50.0, sonnet=2.0, sonnet5=96.0, codex=45.0))
    assert env.run(bash("safo-agy-run --class implementer-gemini")) == (0, "", "")


@pytest.mark.parametrize("five", [75, 90])
def test_weekly_candidate_skips_hot_five_hour_pool(env: Env, five: int) -> None:
    env.write_config(worker_pools=CLAUDE_WORKERS, five_hour_hot_pct=75)
    env.write_snapshot(snapshot(claude=40, claude5=20, sonnet=2, sonnet5=five, codex=36))
    event = bash("safo-claude-run --class implementer")
    assert env.run(event) == (0, "", "")
    env.write_snapshot(snapshot(claude=40, claude5=20, sonnet=2, sonnet5=five, codex=15))
    code, _, err = env.run(event)
    assert code == 2 and "safo-codex-run" in err


def test_weekly_high_and_five_hour_hot_rules(env: Env) -> None:
    env.write_config(primary_pool=None, spread_pct=50.0)
    env.write_snapshot(snapshot(gemini=72.0, sonnet=80.0, codex=58.0))
    code, _, err = env.run(bash("safo-agy-run --class implementer-gemini"))
    assert code == 2 and "weekly 72%" in err
    env.write_snapshot(snapshot(gemini=72.0, sonnet=80.0, codex=62.0))
    assert env.run(bash("safo-agy-run --class implementer-gemini"))[0] == 0
    # 5h rule: hot target, a confirmed cool 5h pool with weekly < 90.
    (env.home / ".local" / "state" / "safo" / "quota-highwater.json").unlink(missing_ok=True)
    env.write_snapshot(snapshot(gemini=30.0, gemini5=85.0, sonnet=30.0, sonnet5=20.0, codex=30.0, codex5=90.0))
    code, _, err = env.run(bash("safo-agy-run --class implementer-gemini"))
    assert code == 2 and "5h 85%" in err
    env.write_snapshot(snapshot(gemini=30.0, gemini5=85.0, sonnet=92.0, sonnet5=20.0, codex=30.0, codex5=90.0))
    assert env.run(bash("safo-agy-run --class implementer-gemini"))[0] == 0
    env.write_snapshot(snapshot(gemini=30.0, gemini5=85.0, sonnet=30.0, sonnet5=60.0, codex=30.0, codex5=90.0))
    assert env.run(bash("safo-agy-run --class implementer-gemini"))[0] == 0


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
        {"id": "3p-weekly", "used_pct": 2.0, "resets_in_s": 3.5 * DAY, "as_of": NOW - 5},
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


def test_missing_snapshot_never_fabricates_zero(env: Env) -> None:
    code, _, err = env.run(agent("inherit"))
    assert code == 0 and "no fresh quota telemetry" in err
    env.write_config(fail_closed_on_missing=True)
    assert env.run(agent("inherit"))[0] == 2


def test_snapshot_usage_tracks_provider_resets(env: Env) -> None:
    cfg = poolguard.Config()
    for pct, shift, expected in ((38, 0, 38), (6, 0, 38), (6, -60, 38), (6, 60, 38), (2, 18000, 2)):
        doc = snapshot(claude=pct, codex5=pct, gemini=pct)
        quota = doc["quota"]
        quota["claude"]["weekly"]["resets_at"] = NOW + 3600 + shift
        quota["codex"]["5h"] = {**window(pct), "resets_at": NOW + 3600 + shift}
        quota["antigravity"]["gemini_weekly"]["reset_time"] = datetime.fromtimestamp(
            NOW + 3600 + shift, UTC
        ).isoformat()
        env.write_snapshot(doc)
        usage = poolguard.read_pool_usage(cfg, NOW, str(env.home))
        assert usage[poolguard.POOL_CLAUDE]["weekly"] == expected
        assert usage[poolguard.POOL_CODEX]["five_hour"] == expected
        assert usage[poolguard.POOL_GEMINI]["weekly"] == expected


def test_cache_usage_tracks_resets(env: Env) -> None:
    cache = env.home / ".cache" / "safo"
    cache.mkdir(parents=True)
    cfg = poolguard.Config()
    for pct, shift, expected in ((38, 0, 38), (6, 0, 38), (6, -60, 38), (6, 60, 38), (2, 86400, 2)):
        reset = NOW + 3600 + shift
        row = {"label": "weekly", "used_percent": pct, "resets_at": reset, "captured_at": NOW}
        bucket = {
            "id": "3p-weekly",
            "remaining_fraction": 1 - pct / 100,
            "reset_time": datetime.fromtimestamp(reset, UTC).isoformat(),
        }
        (cache / "claude-usage.json").write_text(json.dumps({"windows": [row]}))
        (cache / "agy-usage.json").write_text(json.dumps({"command": {"data": {"groups": [{"buckets": [bucket]}]}}}))
        for path in cache.iterdir():
            path.chmod(0o600)
            os.utime(path, (NOW, NOW))
        usage = poolguard.read_pool_usage(cfg, NOW, str(env.home))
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
                            {"id": "3p-weekly", "remaining_fraction": 0.98, "resets_at": NOW + 3.5 * DAY},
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


@pytest.mark.parametrize("args", [("--json",), ("--status", "--json")])
def test_json_status(env: Env, args: tuple[str, ...]) -> None:
    env.write_snapshot(snapshot())
    code, out, err = env.run(b"", *args)
    assert code == 0 and err == ""
    status = bounded.loads(out)
    assert status["usage"][poolguard.POOL_GEMINI]["weekly"] == 17
    assert status["recommended_worker_pool"] == poolguard.POOL_SONNET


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
    make("badpool.json", json.dumps({"worker_pools": ["bogus"]}))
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
    env.write_config(worker_pools=CLAUDE_WORKERS)
    env.write_snapshot(snapshot(claude=14.0, sonnet=2.0, codex=30.0))
    assert env.run(bash("safo-claude-run --class implementer"))[0] == 2
    env.write_config(spread_pct=20.0)
    assert env.run(bash("safo-claude-run --class implementer"))[0] == 0
    env.write_config(worker_pools=["codex-general", "claude-code"])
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
    doc = snapshot()
    doc["quota"]["antigravity"]["gemini_weekly"]["resets_in_s"] = 6 * DAY
    good = json.dumps(doc)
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


def test_deny_json_preserves_double_colons(env: Env) -> None:
    kind = "research::check::café\n\x1b"
    env.write_snapshot(snapshot(gemini=97))
    env.write_config(exempt_subagents=[kind])
    code, out, _ = env.run(agent("inherit", kind))
    assert code == 2 and out.isascii() and "::" not in out
    reply = json.loads(out)["hookSpecificOutput"]
    assert reply["permissionDecision"] == "deny"
    assert "research::check::café is blocked" in reply["permissionDecisionReason"]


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


def _open_pipe_cli(env: Env, *args: str, partial: bytes = b"") -> subprocess.CompletedProcess[str]:
    env.write_config()
    command = ["-m", "safo.poolguard"]
    if partial:
        command = ["-c", "from safo import poolguard; poolguard.STDIN_TIMEOUT_S = 0.1; poolguard.run()"]
    reader, writer = os.pipe()
    # Keep the writer open until the child exits so it never receives EOF.
    with os.fdopen(reader, "rb") as source, os.fdopen(writer, "wb", buffering=0) as sink:
        sink.write(partial)
        return subprocess.run(  # noqa: S603 - fixed Python entry points, no shell
            [sys.executable, *command, "--config", str(env.cfg_path), *args],
            stdin=source,
            capture_output=True,
            text=True,
            env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
            timeout=2,
        )


@pytest.mark.parametrize("flag", ["-h", "--help"])
def test_help_returns_without_waiting_for_stdin(env: Env, flag: str) -> None:
    done = _open_pipe_cli(env, flag)
    assert done.returncode == 0 and done.stderr == ""
    assert "usage: safo-pool-guard" in done.stdout.lower()
    assert "--status" in done.stdout and "--config" in done.stdout


@pytest.mark.parametrize("arg", ["--bogus", "positional"])
def test_unknown_argument_returns_without_waiting_for_stdin(env: Env, arg: str) -> None:
    done = _open_pipe_cli(env, arg)
    assert done.returncode == 2 and done.stdout == ""
    assert len(done.stderr.splitlines()) == 1 and done.stderr.startswith("safo-pool-guard:")
    assert "timed out" not in done.stderr


def test_duplicate_config_returns_without_waiting_for_stdin(env: Env) -> None:
    done = _open_pipe_cli(env, "--config", str(env.cfg_path))
    assert done.returncode == 2 and done.stdout == ""
    assert "duplicate --config" in done.stderr
    assert "timed out" not in done.stderr


def test_stalled_partial_hook_input_denies_with_reason(env: Env) -> None:
    done = _open_pipe_cli(env, partial=b'{"tool_name":')
    reason = "safo-pool-guard: timed out reading hook input; failing closed"
    assert done.returncode == 2 and done.stderr == reason + "\n"
    assert bounded.loads(done.stdout)["hookSpecificOutput"] == {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": reason,
    }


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


def test_end_to_end_through_safo_agy_hook(env: Env, tmp_path: Path) -> None:
    with tempfile.TemporaryDirectory(dir=ROOT) as private_dir:
        guard_root = Path(private_dir) if any(p.stat().st_mode & 0o022 for p in tmp_path.parents) else tmp_path
        guard = guard_root / "safo-pool-guard"
        guard.write_text(
            f"#!{sys.executable}\nimport sys\nfrom safo import poolguard as pg\n"
            "pg._runner_readiness = lambda home, pool: pg.READY\n"
            f"raise SystemExit(pg.main(['--config', {str(env.cfg_path)!r}, *sys.argv[1:]], home={str(env.home)!r}))\n",
            encoding="utf-8",
        )
        guard.chmod(0o700)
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
            str(guard),
        ]
        done = subprocess.run(  # noqa: S603 - fixed argv, no shell
            argv, input=json.dumps(payload).encode(), capture_output=True, env=shim_env, timeout=30
        )
        assert done.returncode == 0
        reply = bounded.loads(done.stdout)
        assert reply["decision"] == "deny"
        assert "safo-agy-run --class implementer-sonnet" in reply["reason"]

        payload["toolCall"]["args"]["TypeName"] = "research"
        allowed = subprocess.run(  # noqa: S603
            argv, input=json.dumps(payload).encode(), capture_output=True, env=shim_env, timeout=30
        )
        assert bounded.loads(allowed.stdout) == {"decision": "allow"}

        env.write_snapshot(snapshot(now=time.time(), gemini=96.0))
        blocked = subprocess.run(  # noqa: S603
            argv, input=json.dumps(payload).encode(), capture_output=True, env=shim_env, timeout=30
        )
        reply = bounded.loads(blocked.stdout)
        assert blocked.returncode == 0 and reply["decision"] == "deny"
        assert "lockdown" in reply["reason"]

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
    assert wired[0]["matcher"] == "invoke_subagent|swarm|run_workflow|run_command"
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
        "env --argv0 val safo-agy-run --class implementer-gemini",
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


@pytest.mark.parametrize("kind", ["research", "browser"])
def test_subagent_with_a_claude_model_is_judged_against_claude(env: Env, kind: str) -> None:
    env.write_config(worker_pools=CLAUDE_WORKERS)
    env.write_snapshot(snapshot(claude=40.0))
    code, _, err = env.run(agent("opus", kind))
    assert code == 2 and "claude-code" in err
    env.write_snapshot(snapshot(claude=2.0, sonnet=30.0, codex=30.0))
    assert env.run(agent("opus", kind)) == (0, "", "")


def test_hot_five_hour_target_without_weekly_reading_is_denied(env: Env) -> None:
    env.write_config(primary_pool=None)
    env.write_snapshot(snapshot(gemini=None, gemini5=85.0, sonnet=30.0, sonnet5=20.0, codex=40.0, codex5=70.0))
    code, _, err = env.run(bash("safo-agy-run --class implementer-gemini"))
    assert code == 2 and "5h 85%" in err and "weekly n/a" in err and "agy-sonnet-3p" in err
    env.write_snapshot(snapshot(gemini=None, gemini5=85.0, sonnet=30.0, sonnet5=60.0, codex=40.0, codex5=70.0))
    assert env.run(bash("safo-agy-run --class implementer-gemini"))[0] == 0  # no cool candidate: missing weekly allowed
    env.write_snapshot(snapshot(gemini=None, gemini5=30.0, sonnet=30.0, sonnet5=20.0))
    assert env.run(bash("safo-agy-run --class implementer-gemini"))[0] == 0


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
    env.write_snapshot(snapshot(gemini=72.0, gemini5=85.0, sonnet=None, sonnet5=None, codex=None, codex5=20.0))
    code, _, err = env.run(bash("safo-agy-run --class implementer-gemini"))
    assert code == 2 and "5h 85%" in err and "codex-general" in err


def test_locked_pool_does_not_hide_a_cool_five_hour_alternative_without_weekly(env: Env) -> None:
    env.write_snapshot(snapshot(gemini=65.0, gemini5=85.0, sonnet=95.0, sonnet5=95.0, codex=None, codex5=20.0))
    code, _, err = env.run(bash("safo-agy-run --class implementer-gemini"))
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


@pytest.mark.usefixtures("runnable")
def test_enforce_runner_decisions(tmp_path: Path) -> None:
    home = _runner_home(tmp_path, _hot(gemini=60.0, sonnet=2.0))
    assert poolguard.enforce_runner(poolguard.POOL_GEMINI, home=home).kind == "deny"
    assert poolguard.enforce_runner(poolguard.POOL_GEMINI, security=True, home=home) == poolguard.ALLOW
    assert poolguard.enforce_runner(poolguard.POOL_SONNET, home=home) == poolguard.ALLOW


@pytest.mark.usefixtures("runnable")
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


@pytest.mark.parametrize(("raw", "reason"), [("{", "corrupt config file"), ('{"mode": "invalid"}', "bad mode")])
def test_security_runner_requires_valid_config(tmp_path: Path, raw: str, reason: str) -> None:
    home = _runner_home(tmp_path, None)
    (Path(home) / ".config" / "safo" / "pool-guard.json").write_text(raw, encoding="utf-8")
    verdict = poolguard.enforce_runner(poolguard.POOL_CODEX, security=True, home=home)
    assert verdict.kind == "deny" and reason in verdict.message


@pytest.mark.usefixtures("runnable")
def test_enforce_runner_without_config_or_snapshot_only_notices(tmp_path: Path) -> None:
    home = tmp_path / "bare"
    home.mkdir()
    assert poolguard.enforce_runner(poolguard.POOL_GEMINI, home=str(home)).message.startswith(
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


@pytest.mark.usefixtures("runnable")
def test_agyrun_gate_blocks_hot_gemini_before_spawning(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from safo import agyrun

    _stub_prompt(monkeypatch, agyrun)
    home = _runner_home(tmp_path, _hot(gemini=60.0, sonnet=2.0))
    with pytest.raises(agyrun.AgyRunError, match="agy-gemini is hot"):
        agyrun.execute(_ns("implementer-gemini"), {}, home)
    assert agyrun.main(["--class", "implementer-gemini"], {}, home) == 2


@pytest.mark.usefixtures("runnable")
def test_clauderun_gate_blocks_hot_claude_before_spawning(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from safo import clauderun

    _stub_prompt(monkeypatch, clauderun)
    home = _runner_home(tmp_path, _hot(claude=40.0, sonnet=2.0), worker_pools=CLAUDE_WORKERS)
    with pytest.raises(clauderun.ClaudeRunError, match="claude-code is hot"):
        clauderun.execute(_ns("implementer"), {}, home)


@pytest.mark.usefixtures("runnable")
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


@pytest.mark.usefixtures("runnable")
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
@pytest.mark.usefixtures("runnable")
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
    with pytest.raises(clauderun.ClaudeRunError, match="claude-code is disabled"):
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


# -- Antigravity model routing (#1153) ---------------------------------------------------------------------------------


def native(name: str, **args: Any) -> dict[str, Any]:
    return {"hookEventName": "PreToolUse", "toolCall": {"name": name, "args": args}}


def assert_pool_locked(env: Env, event: object, pool: str, *args: str) -> None:
    code, out, err = env.run(event, *args)
    assert code == 2 and f"{pool} is in lockdown" in err
    assert bounded.loads(out)["hookSpecificOutput"]["permissionDecisionReason"] == err.strip()


@pytest.mark.parametrize("model", ["sonnet", "haiku", "opus", "claude", "Claude-Sonnet-4.6"])
def test_antigravity_and_claude_code_use_separate_pools(env: Env, model: str) -> None:
    env.write_snapshot(snapshot(sonnet5=99, claude5=98))
    assert_pool_locked(
        env, native("invoke_subagent", Model=model), poolguard.POOL_SONNET, "--host-client=antigravity-cli"
    )
    assert_pool_locked(env, native("Agent", model=model), poolguard.POOL_SONNET, "--host-client=antigravity-cli")
    assert_pool_locked(env, agent(model), poolguard.POOL_SONNET, "--host-client", "antigravity-cli")
    assert_pool_locked(env, agent(model), poolguard.POOL_SONNET, "--host-client=antigravity-cli")
    assert_pool_locked(env, agent(model), poolguard.POOL_CLAUDE)
    assert_pool_locked(env, agent(model), poolguard.POOL_CLAUDE, "--host-client", "claude-code")
    env.write_snapshot(snapshot(claude5=98))
    assert env.run(agent(model), "--host-client=antigravity-cli") == (0, "", "")
    assert_pool_locked(env, agent(model), poolguard.POOL_CLAUDE)


@pytest.mark.parametrize("model", [None, "inherit", "pro", "flash", "flash_lite", "gemini-4-pro", "v4-pro", "v4_flash"])
def test_antigravity_gemini_models(env: Env, model: str | None) -> None:
    env.write_snapshot(snapshot(gemini5=99))
    args = {} if model is None else {"Model": model}
    assert_pool_locked(env, native("invoke_subagent", **args), poolguard.POOL_GEMINI, "--host-client=antigravity-cli")
    assert_pool_locked(env, agent(model), poolguard.POOL_GEMINI, "--host-client=antigravity-cli")


@pytest.mark.parametrize(
    "flags",
    [
        ("--host-client",),
        ("--host-client=",),
        ("--host-client", "--status"),
        ("--host-client", "unknown"),
        ("--host-client=unknown",),
        ("--host-client", "claude-code", "--host-client", "claude-code"),
        ("--host-client=claude-code", "--host-client=antigravity-cli"),
        ("--host-client=antigravity-cli", "--host-client", "claude-code"),
    ],
)
def test_host_client_invalid_or_repeated(env: Env, flags: tuple[str, ...]) -> None:
    code, _, err = env.run({"tool_name": "Read"}, *flags)
    assert code == 2 and "host-client" in err and "internal error" not in err


def test_host_client_cannot_be_selected_by_prompt_or_environment(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    env.write_snapshot(snapshot(claude5=99))
    event = agent("sonnet")
    event["host_client"] = event["tool_input"]["host_client"] = "antigravity-cli"
    event["tool_input"]["prompt"] = "--host-client antigravity-cli"
    monkeypatch.setenv("SAFO_HOST_CLIENT", "antigravity-cli")
    code, _, err = env.run(event, environ={"SAFO_HOST_CLIENT": "antigravity-cli", "HOST_CLIENT": "antigravity-cli"})
    assert code == 2 and "claude-code is in lockdown" in err


@pytest.mark.parametrize("action", ["add", "model"])
def test_swarm_dispatch_checks_selected_pool(env: Env, action: str) -> None:
    env.write_snapshot(snapshot(gemini5=99, sonnet5=99))
    assert_pool_locked(
        env, native("swarm", action=action, model="opus"), poolguard.POOL_SONNET, "--host-client=antigravity-cli"
    )
    assert_pool_locked(
        env, native("swarm", action=action, model="flash"), poolguard.POOL_GEMINI, "--host-client=antigravity-cli"
    )


@pytest.mark.parametrize("action", ["status", "models", "title", "kill"])
def test_swarm_nonlaunch_actions_allowed_without_telemetry(env: Env, action: str) -> None:
    env.write_config(fail_closed_on_missing=True)
    assert env.run(native("swarm", action=action), "--host-client=antigravity-cli") == (0, "", "")


INVALID_EXTRA_MODELS: tuple[object, ...] = (None, "opus", {}, [42], ["flash", None])


@pytest.mark.parametrize(
    "event",
    [
        native("swarm"),
        native("swarm", action="unknown"),
        native("swarm", action=["status"]),
        {"tool_name": "SwarmModel", "tool_input": {"model": "pro", "extra_models": [None]}},
        {"tool_name": "SwarmModel", "tool_input": {"model": ["sonnet"]}},
        *[
            {"tool_name": "Agent", "tool_input": {"model": "sonnet", "extra_models": bad}}
            for bad in INVALID_EXTRA_MODELS
        ],
        native("run_workflow", ScriptPath="/workspace/workflow.py"),
        native("run_workflow"),
        native("run_workflow", Script=""),
        native("run_workflow", ScriptPath=42),
        native("run_workflow", Script=123),
        native("run_workflow", Script="invoke_subagent("),
        native("run_workflow", Script="invoke_subagent(model=selected)"),
        native("run_workflow", Script="invoke_subagent(Model=2)"),
        native("run_workflow", Script="pass #" + "a" * (64 * 1024)),
        native("run_workflow", Script='jobs = [{"model": None}]'),
        native("run_workflow", Script="pass", ScriptPath="workflow.py"),
    ],
)
def test_malformed_dispatch_denies_even_with_cool_pools(env: Env, event: dict[str, Any]) -> None:
    env.write_snapshot(snapshot(gemini=2))
    code, out, err = env.run(event, "--host-client=antigravity-cli")
    assert code == 2 and "internal error" not in err
    assert bounded.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_translated_swarm_model(env: Env) -> None:
    env.write_snapshot(snapshot(sonnet5=99))
    event: dict[str, Any] = {"tool_name": "SwarmModel", "tool_input": {"model": "haiku"}}
    assert_pool_locked(env, event, poolguard.POOL_SONNET, "--host-client=antigravity-cli")
    event["tool_input"] = {"model": "flash", "extra_models": ["sonnet"]}
    assert_pool_locked(env, event, poolguard.POOL_SONNET, "--host-client=antigravity-cli")


@pytest.mark.parametrize("models", [("sonnet", "flash"), ("flash", "sonnet")])
def test_mixed_models_deny_before_notice_before_allow(env: Env, models: tuple[str, str]) -> None:
    event = agent(models[0])
    event["tool_input"]["extra_models"] = [models[1]]
    host = "--host-client=antigravity-cli"
    env.write_snapshot(snapshot(gemini=None, gemini5=None, sonnet5=99))
    assert_pool_locked(env, event, poolguard.POOL_SONNET, host)
    env.write_snapshot(snapshot(gemini=None, gemini5=None))
    code, _, err = env.run(event, host)
    assert code == 0 and "no fresh quota telemetry" in err and poolguard.POOL_GEMINI in err
    env.write_snapshot(snapshot(gemini=2))
    assert env.run(event, host) == (0, "", "")


def test_mixed_research_exemption_is_gemini_only(env: Env) -> None:
    event = agent("inherit", "research")
    event["tool_input"]["extra_models"] = ["opus"]
    host = "--host-client=antigravity-cli"
    env.write_snapshot(snapshot(gemini5=85))
    code, _, err = env.run(event, host)
    assert code == 2 and poolguard.POOL_GEMINI in err
    event["tool_input"]["extra_models"] = ["pro"]
    assert env.run(event, host) == (0, "", "")
    event["tool_input"]["extra_models"] = ["opus"]
    env.write_snapshot(snapshot(gemini=2, sonnet5=99))
    assert_pool_locked(env, event, poolguard.POOL_SONNET, host)


@pytest.mark.parametrize(
    "script",
    [
        'invoke_subagent(model="flash")\ninvoke_subagent(Model="sonnet")',
        'parallel([agent(prompt="x", model="gemini"), agent(prompt="y", model="sonnet")])',
        'jobs = [{"Model": "flash"}, {"model": "sonnet"}]',
        'jobs = [{"model": "flash"}, {"Model": "sonnet"}]',
    ],
)
def test_workflow_checks_every_model(env: Env, script: str) -> None:
    event = native("run_workflow", Script=script)
    env.write_snapshot(snapshot(gemini=2, sonnet5=99))
    assert_pool_locked(env, event, poolguard.POOL_SONNET, "--host-client=antigravity-cli")
    env.write_snapshot(snapshot(gemini5=99))
    assert_pool_locked(env, event, poolguard.POOL_GEMINI, "--host-client=antigravity-cli")
    env.write_snapshot(snapshot(gemini=2))
    assert env.run(event, "--host-client=antigravity-cli") == (0, "", "")


def test_workflow_omitted_model_defaults_to_gemini(env: Env) -> None:
    env.write_snapshot(snapshot(gemini5=99))
    assert_pool_locked(
        env,
        native("run_workflow", Script='invoke_subagent(prompt="sonnet")'),
        poolguard.POOL_GEMINI,
        "--host-client=antigravity-cli",
    )


@pytest.mark.parametrize("args", [{}, {"model": None}, {"model": ""}, {"model": "inherit"}])
def test_swarm_add_defaults_to_gemini(env: Env, args: dict[str, Any]) -> None:
    env.write_snapshot(snapshot(gemini5=99))
    assert_pool_locked(
        env, native("swarm", action="add", **args), poolguard.POOL_GEMINI, "--host-client=antigravity-cli"
    )


@pytest.mark.parametrize("action", ["add", "model"])
@pytest.mark.parametrize("model", ["sonnet", "claude"])
def test_swarm_claude_uses_antigravity_even_without_envelope(env: Env, action: str, model: str) -> None:
    env.write_snapshot(snapshot(sonnet5=99))
    event = {"tool_name": "swarm", "tool_input": {"action": action, "model": model}}
    assert_pool_locked(env, event, poolguard.POOL_SONNET, "--host-client=antigravity-cli")


def test_workflow_single_model_only_checks_its_pool_without_execution(env: Env) -> None:
    sonnet = native("run_workflow", Script='invoke_subagent(prompt=unbound_name, Model="sonnet")')
    gemini = native("run_workflow", Script='invoke_subagent(model="gemini-4-pro")')
    env.write_snapshot(snapshot(gemini5=99))
    assert env.run(sonnet, "--host-client=antigravity-cli") == (0, "", "")
    assert_pool_locked(env, gemini, poolguard.POOL_GEMINI, "--host-client=antigravity-cli")
    env.write_snapshot(snapshot(sonnet5=99))
    assert env.run(gemini, "--host-client=antigravity-cli") == (0, "", "")
    assert_pool_locked(env, sonnet, poolguard.POOL_SONNET, "--host-client=antigravity-cli")


@pytest.mark.parametrize("flags", [(), ("--host-client", "claude-code")])
@pytest.mark.parametrize(
    "event",
    [
        native("Agent", model="sonnet"),
        native("invoke_subagent", Model="opus"),
        {"tool_name": "invoke_subagent", "tool_input": {"Model": "claude"}},
        native("swarm", action="add", model="haiku"),
        native("SwarmModel", Model="sonnet"),
        native("run_workflow", Script='invoke_subagent(Model="opus")'),
    ],
)
def test_event_shape_cannot_select_antigravity(env: Env, flags: tuple[str, ...], event: dict[str, Any]) -> None:
    env.write_snapshot(snapshot(claude5=99))
    assert_pool_locked(env, event, poolguard.POOL_CLAUDE, *flags)


@pytest.mark.parametrize(
    "script",
    [
        'd = {"model": "gemini"}; d["model"] = "sonnet"; invoke_subagent(**d)',
        'agents = [{"model": "gemini"}]; agents[0].update(dict([("model", "sonnet")]))',
        """f = eval; f('agent(model="sonnet")')""",
        'g = agent; g(model="sonnet")',
        "unbound_name()",
        "dict()",
        "g = agent",
        "agent = g",
        "f = eval",
        "value = __name__",
        "value = job.model",
        'd["model"] = "sonnet"',
        'd.model = "sonnet"',
        "a, d.model = pair",
        "for d.model in models: pass",
        "invoke_subagent(**d)",
        "invoke_subagent(*args)",
        "d = {**options}",
        'd = {key: "sonnet"}',
        'd = base | {"model": "sonnet"}',
        "[invoke_subagent() for x in jobs]",
        "{x: x for x in jobs}",
        "{x for x in jobs}",
        "gen = (x for x in jobs)",
        '(selected := "sonnet")',
        'invoke_subagent(model="son" + "net")',
        'invoke_subagent(Model=f"{selected}")',
        'd = {"model": choose()}',
        'd = {"Model": selected}',
        "import os",
        "def launch(): pass",
        "launch = lambda: None",
        "d |= options",
        "d: dict = {}",
        "del d",
        "raise RuntimeError()",
        pytest.param("pass #" + "é" * 32766, id="over-byte-limit"),
        pytest.param("pass\n" * 2000, id="over-node-limit"),
    ],
)
def test_uninspectable_workflow_denied(env: Env, script: str) -> None:
    env.write_snapshot(snapshot(gemini=2))
    code, _, err = env.run(native("run_workflow", Script=script), "--host-client=antigravity-cli")
    assert code == 2 and "cannot inspect workflow" in err


def test_literal_workflow_at_limits(env: Env) -> None:
    env.write_snapshot(snapshot(gemini=2))
    for script in (
        "pass #" + "a" * (65536 - 6),
        "pass\n" * 1999,
        'a, b = pair\nfor job in jobs:\n    if job: invoke_subagent(Model="sonnet")',
    ):
        assert env.run(native("run_workflow", Script=script), "--host-client=antigravity-cli") == (0, "", "")


CODEX_LAUNCH = bash("safo-codex-run --class implementer")


@pytest.mark.parametrize("hot", [False, True])
def test_ready_replacement_hook_runner_and_status(env: Env, hot: bool) -> None:
    env.write_snapshot(
        snapshot(codex=12 if hot else 65, sonnet=5, gemini=35, codex5=85 if hot else 20, sonnet5=10, gemini5=30)
    )
    env.cfg_path = env.home / ".config" / "safo" / "pool-guard.json"
    env.cfg_path.parent.mkdir(parents=True)
    env.write_config(disabled_pools=["agy-sonnet-3p"])
    code, _, err = env.run(CODEX_LAUNCH)
    assert code == 2 and "safo-agy-run --class implementer-gemini" in err
    assert ("5h 85%" if hot else "weekly spread 30pp") in err
    assert "agy-sonnet-3p (disabled)" in err and "implementer-sonnet" not in err
    verdict = poolguard.enforce_runner("codex-general", home=str(env.home), now=NOW)
    assert verdict == poolguard.Verdict("deny", err.strip())
    table = env.run(b"", "--status")[1]
    assert "unavailable (disabled)" in table and "recommended worker pool: agy-gemini" in table
    status = json.loads(env.run(b"", "--status", "--json")[1])
    assert status["recommended_worker_pool"] == "agy-gemini"
    assert status["readiness"]["agy-sonnet-3p"] == {"state": "unavailable", "reason": "disabled"}


@pytest.mark.parametrize("closed", [False, True])
def test_unverified_alternatives_do_not_count_as_missing_telemetry(env: Env, closed: bool) -> None:
    env.write_config(fail_closed_on_missing=closed, disabled_pools=["agy-sonnet-3p", "agy-gemini"])
    env.write_snapshot(snapshot(codex=65, sonnet=5, gemini=None))
    code, _, err = env.run(CODEX_LAUNCH)
    assert code == 0 and "no verified alternative" in err and "disabled" in err
    env.write_config(disabled_pools=["agy-sonnet-3p"])
    code, _, err = env.run(CODEX_LAUNCH)
    assert code == (2 if closed else 0) and "no fresh quota telemetry" in err
    env.write_snapshot(snapshot(codex=None))
    env.write_config(disabled_pools=["agy-sonnet-3p", "agy-gemini"])
    code, _, err = env.run(CODEX_LAUNCH)
    assert code == (2 if closed else 0) and "no fresh quota telemetry for codex-general" in err


@pytest.mark.parametrize("bad", ["claude-code", ["bogus"], ["claude-code"] * 2, [True], None])
def test_invalid_disabled_pools_fail_closed_even_when_off(env: Env, bad: object) -> None:
    env.write_config(mode="off", disabled_pools=bad)
    assert env.run(CODEX_LAUNCH)[0] == 2


@pytest.mark.parametrize(
    ("status", "age", "expected"),
    [
        ("failed", 1800, "failed"),
        ("failed", 1801, "stale-health"),
        ("degraded", 1801, "stale-health"),
        ("healthy", 1800, "ok"),
        ("degraded", 10, "degraded"),
        ("healthy", 1801, "stale-health"),
        ("healthy", -10, "stale-health"),
        ("untrusted text", 10, "invalid-health"),
        ("healthy", 10, "ok"),
    ],
)
def test_optional_local_health(env: Env, status: str, age: int, expected: str) -> None:
    path = env.home / ".local/state/safo/pool-health.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"agy-sonnet-3p": {"status": status, "as_of": NOW - age}}))
    path.chmod(0o600)
    env.write_snapshot(snapshot(codex=65, sonnet=5, gemini=35))
    env.write_config(fail_closed_on_missing=True, primary_pool=None)
    code, _, err = env.run(CODEX_LAUNCH)
    assert code == 2 and "untrusted text" not in err
    if expected == "ok":
        assert "implementer-sonnet" in err
    else:
        assert "implementer-gemini" in err and expected in err
        env.write_config(disabled_pools=["agy-gemini"])
        assert env.run(CODEX_LAUNCH)[0] == 0


@pytest.mark.parametrize("excluded", [False, True])
@pytest.mark.parametrize(
    "status, age, reason",
    [
        ("healthy", 1800, None),
        ("healthy", 1801, "stale-health"),
        ("unknown", 0, "invalid-health"),
        ("failed", 1800, "failed"),
        ("degraded", 0, "degraded"),
        ("failed", 1801, "stale-health"),
        ("degraded", 1801, "stale-health"),
    ],
)
def test_target_health_with_ready_codex(
    monkeypatch: pytest.MonkeyPatch, runnable: None, excluded: bool, status: str, age: int, reason: str | None
) -> None:
    raw = json.dumps({"agy-gemini": {"status": status, "as_of": NOW - age}}).encode()
    monkeypatch.setattr(poolguard, "_read_file", lambda path, limit, private: (raw, NOW))
    cfg = poolguard.Config(worker_pools=("codex-general",) if excluded else poolguard.WORKER_POOLS)
    cfg = replace(cfg, readiness=poolguard.pool_readiness("/home/test", NOW, cfg=cfg))
    usage = {"agy-gemini": {"weekly": 90.0, "five_hour": 90.0}, "codex-general": {"weekly": 10.0}}
    research = poolguard.judge_exempt(cfg, usage, "research")
    if reason is None:
        assert research.kind == "allow"
        assert poolguard.judge_pool(cfg, usage, "agy-gemini").kind == "deny"
    else:
        assert research.kind == "deny" and reason in research.message
        if reason in ("failed", "degraded"):
            usage["agy-gemini"] = {"weekly": 1.0}
            ordinary = poolguard.judge_pool(cfg, usage, "agy-gemini")
            assert ordinary.kind == "deny" and reason in ordinary.message
            assert "safo-codex-run" in ordinary.message


def test_malformed_health_blocks_research_with_fresh_quota(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(poolguard, "_read_file", lambda path, limit, private: (b"{", NOW))
    cfg = poolguard.Config()
    cfg = replace(cfg, readiness=poolguard.pool_readiness("/home/test", NOW, cfg=cfg))
    assert not cfg.ready_workers
    verdict = poolguard.judge_exempt(cfg, {"agy-gemini": {"weekly": 5.0}}, "research")
    assert verdict.kind == "deny" and "invalid-health" in verdict.message


def test_research_requires_a_verified_worker_even_when_target_excluded() -> None:
    workers = {"codex-general": poolguard.UNKNOWN, "agy-gemini": poolguard.Readiness("unavailable", "excluded")}
    cfg = poolguard.Config(worker_pools=("codex-general",), readiness=workers)
    verdict = poolguard.judge_exempt(cfg, {"agy-gemini": {"weekly": 5.0}}, "research")
    assert verdict.kind == "deny" and "no verified ready worker" in verdict.message


@pytest.mark.parametrize("kind", ["symlink", "permissions", "oversize", "fifo"])
def test_unsafe_health_is_unknown(env: Env, kind: str) -> None:
    path = env.home / ".local/state/safo/pool-health.json"
    path.parent.mkdir(parents=True)
    if kind == "fifo":
        os.mkfifo(path)
    elif kind == "symlink":
        env.write_config()
        path.symlink_to(env.cfg_path)
    else:
        path.write_text("{}" + " " * (4096 if kind == "oversize" else 0))
        path.chmod(0o600 if kind == "oversize" else 0o644)
    assert all(r.state == "unknown" for r in poolguard.pool_readiness(str(env.home), NOW).values())


@pytest.mark.parametrize("kind", ["missing", "nonexec", "invalid", "fifo", "symlink", "writable"])
def test_real_runner_validators_never_spawn_or_search(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    import shutil
    import socket

    env = Env(tmp_path)
    folder = env.home / ".config/safo"
    folder.mkdir(parents=True)
    binary = env.home / "private-name"
    if kind != "missing":
        binary.write_text("unused")
        binary.chmod(0o600 if kind == "nonexec" else 0o700)
    (env.home / ".codex").mkdir(mode=0o700)
    for name in ("agy", "claude", "codex"):
        path = folder / f"{name}-run.json"
        if kind == "fifo":
            os.mkfifo(path)
        elif kind == "symlink":
            path.symlink_to(binary)
        else:
            path.write_text("{" if kind == "invalid" else json.dumps({name: str(binary)}))
            path.chmod(0o666 if kind == "writable" else 0o600)

    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("unexpected process, PATH search or network access")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(shutil, "which", forbidden)
    monkeypatch.setattr(os, "system", forbidden)
    env.write_snapshot(snapshot(codex=65))
    workers = poolguard.pool_readiness(str(env.home), NOW)
    assert all(r.state == "unavailable" for r in workers.values())
    code, _, err = env.run(CODEX_LAUNCH)
    assert code == 2 and "private-name" not in err and "safo-agy-run" not in err
    assert "invalid-runner" in err


def test_unusable_lockdown_hint_security_warn_and_off(env: Env) -> None:
    env.write_config(disabled_pools=["agy-sonnet-3p"])
    env.write_snapshot(snapshot(gemini=98, codex=99))
    code, _, err = env.run(agent("inherit", "research"))
    assert code == 2 and "lockdown" in err and "Use" not in err
    assert env.run(bash("safo-codex-run --class security")) == (0, "", "")
    env.write_snapshot(snapshot(gemini=10, codex=99))
    env.write_config(mode="warn", disabled_pools=["agy-sonnet-3p"])
    code, _, err = env.run(CODEX_LAUNCH)
    assert code == 0 and "WARN" in err and "implementer-gemini" in err
    env.write_config(mode="off")
    assert env.run(CODEX_LAUNCH) == (0, "", "")


def test_readiness_lazy_and_once_per_event(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []

    def ready(home: str, now: float, *, cfg: poolguard.Config) -> dict[str, poolguard.Readiness]:
        calls.append((home, now))
        return dict.fromkeys(poolguard.WORKER_POOLS, poolguard.READY)

    monkeypatch.setattr(poolguard, "pool_readiness", ready)
    env.write_snapshot(snapshot(codex=3, claude=4))
    for event in (bash("pytest"), bash("safo-codex-run --class security"), {"tool_name": "Read"}):
        assert env.run(event) == (0, "", "")
    assert not calls
    assert env.run(bash("safo-codex-run --class implementer && safo-agy-run --class implementer-sonnet"))[0] == 0
    assert calls == [(str(env.home), NOW)]


@pytest.mark.parametrize("present", [False, True])
@pytest.mark.parametrize("health", [False, True])
def test_private_parent_checked_before_read_or_absence(env: Env, health: bool, present: bool) -> None:
    parent = env.home / (".local/state" if health else ".config")
    path = parent / "safo" / ("pool-health.json" if health else "pool-guard.json")
    path.parent.mkdir(parents=True)
    if present:
        path.write_text("{}")
        path.chmod(0o600)
    home = str(env.home)
    assert poolguard.pool_readiness(home, NOW)[poolguard.POOL_CODEX] == poolguard.READY
    parent.chmod(0o777)
    verdict = poolguard.enforce_runner(poolguard.POOL_CODEX, home=home, now=NOW)
    assert verdict.kind == "deny"
    assert ("invalid-health" if health else "unsafe config") in verdict.message


@pytest.mark.parametrize("reason", ["disabled", "failed", "invalid-health"])
@pytest.mark.parametrize("telemetry", [True, False])
def test_zero_ready_workers_deny_hook_and_runner(env: Env, reason: str, telemetry: bool) -> None:
    env.cfg_path = env.home / ".config/safo/pool-guard.json"
    env.cfg_path.parent.mkdir(parents=True)
    if telemetry:
        env.write_snapshot(snapshot(codex=5))
    if reason == "disabled":
        env.write_config(disabled_pools=list(poolguard.WORKER_POOLS))
    else:
        health = env.home / ".local/state/safo/pool-health.json"
        health.parent.mkdir(parents=True)
        failed = {p: {"status": "failed", "as_of": NOW} for p in poolguard.WORKER_POOLS}
        health.write_text(json.dumps(failed) if reason == "failed" else "{")
        health.chmod(0o600)
    code, _, err = env.run(CODEX_LAUNCH)
    assert code == 2 and "no verified ready worker" in err
    assert all(f"{p} ({reason})" in err for p in poolguard.WORKER_POOLS)
    assert poolguard.enforce_runner(poolguard.POOL_CODEX, home=str(env.home), now=NOW) == poolguard.Verdict(
        "deny", err.strip()
    )
    assert env.run(agent("inherit"))[0] == 2

    code, _, err = env.run(agent("inherit", "research"))
    assert code == 2 and "no verified ready worker" in err
    verdict = poolguard.enforce_runner(poolguard.POOL_GEMINI, research=True, home=str(env.home), now=NOW)
    assert verdict.kind == "deny" and reason in verdict.message


def test_legacy_claude_config_cannot_reactivate_recommendations() -> None:
    assert poolguard.Config().worker_pools == ("agy-gemini", "agy-sonnet-3p", "codex-general")
    cfg = poolguard.parse_config({"worker_pools": ["claude-code", "codex-general"]})
    assert cfg.ready_workers == ("codex-general",)
    assert poolguard.recommend(cfg, {"claude-code": {"weekly": 1}}) is None


def test_research_denied_when_all_workers_failed() -> None:
    workers = dict.fromkeys(poolguard.WORKER_POOLS, poolguard.Readiness("unavailable", "failed"))
    cfg = poolguard.Config(readiness=workers)
    verdict = poolguard.judge_exempt(cfg, {"agy-gemini": {"weekly": 5.0}}, "research")
    assert verdict.kind == "deny" and "failed" in verdict.message
    assert "Use" not in verdict.message


@pytest.mark.parametrize("closed, weekly", [(True, None), (False, 55.0), (False, None)])
def test_hot_codex_redirect_and_status_pick_admitted_worker(closed: bool, weekly: float | None) -> None:
    cfg = poolguard.Config(fail_closed_on_missing=closed)
    usage = {
        "codex-general": {"weekly": 60.0, "five_hour": 85.0},
        "agy-sonnet-3p": {"five_hour": 5.0},
        "agy-gemini": {"weekly": 1.0, "five_hour": 40.0, "resets_in_s": DAY},
    }
    if weekly is not None:
        usage["agy-sonnet-3p"]["weekly"] = weekly
    verdict = poolguard.judge_pool(cfg, usage, "codex-general")
    assert verdict.kind == "deny" and "safo-agy-run --class implementer-gemini" in verdict.message
    pick = poolguard.recommend(cfg, usage)
    assert pick == "agy-gemini"
    assert poolguard.judge_pool(cfg, usage, pick) == poolguard.ALLOW


def test_strict_recommendation_needs_another_weekly_reading() -> None:
    cfg = poolguard.Config(fail_closed_on_missing=True)
    usage = {"codex-general": {"five_hour": 85.0}, "agy-sonnet-3p": {"weekly": 5.0, "five_hour": 5.0}}
    assert poolguard.recommend(cfg, usage) is None
    verdict = poolguard.judge_pool(cfg, usage, "codex-general")
    assert verdict.kind == "deny" and "Use" not in verdict.message


def test_weekly_tie_preference_cannot_override_admission() -> None:
    cfg = poolguard.Config(spread_pct=0.5)
    usage = {
        "codex-general": {"weekly": 60.0},
        "agy-gemini": {"weekly": 5.8},
        "agy-sonnet-3p": {"weekly": 5.0, "resets_in_s": 3.5 * DAY},
    }
    verdict = poolguard.judge_pool(cfg, usage, "codex-general")
    assert verdict.kind == "deny" and "implementer-sonnet" in verdict.message
    assert poolguard.recommend(cfg, usage) == "agy-sonnet-3p"
    assert poolguard.judge_pool(cfg, usage, "agy-sonnet-3p") == poolguard.ALLOW


def test_hot_sonnet_redirects_to_codex_without_reciprocal_denial() -> None:
    cfg = poolguard.Config()
    usage = {
        "agy-sonnet-3p": {"weekly": 5.0, "five_hour": 85.0},
        "codex-general": {"weekly": 65.0, "five_hour": 20.0},
    }
    verdict = poolguard.judge_pool(cfg, usage, "agy-sonnet-3p")
    assert verdict.kind == "deny" and "safo-codex-run --class implementer" in verdict.message
    assert poolguard.judge_pool(cfg, usage, "codex-general") == poolguard.ALLOW
    assert poolguard.recommend(cfg, usage) == "codex-general"
    usage["codex-general"]["five_hour"] = 60.0
    assert poolguard.recommend(cfg, usage) == "codex-general"


@pytest.mark.parametrize("configured", [True, False])
def test_disabled_target_denied_even_without_target_telemetry(configured: bool) -> None:
    workers = dict.fromkeys(poolguard.WORKER_POOLS, poolguard.READY)
    if not configured:
        workers["codex-general"] = poolguard.DISABLED
    cfg = poolguard.Config(disabled_pools=("codex-general",) if configured else (), readiness=workers)
    usage = {
        "agy-gemini": {"weekly": 1.0, "five_hour": 85.0},
        "agy-sonnet-3p": {"weekly": 20.0, "resets_in_s": 3.5 * DAY},
    }
    verdict = poolguard.judge_pool(cfg, usage, "codex-general")
    assert verdict.kind == "deny" and "codex-general is disabled" in verdict.message
    assert "safo-agy-run --class implementer-sonnet" in verdict.message
    assert poolguard.judge_event(cfg, lambda: (cfg, usage), CODEX_LAUNCH) == verdict
    workers["agy-sonnet-3p"] = poolguard.UNKNOWN
    verdict = poolguard.judge_pool(cfg, usage, "codex-general")
    assert verdict.kind == "deny" and "Wait" in verdict.message and "Use" not in verdict.message


@pytest.mark.parametrize("reason", ["unsafe", "corrupt"])
def test_security_validates_pool_config_before_balance_exemption(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reason: str
) -> None:
    from safo import codexrun

    _stub_prompt(monkeypatch, codexrun)
    home = _runner_home(tmp_path, None, mode="off")
    cfg = Path(home) / ".config/safo/pool-guard.json"
    if reason == "unsafe":
        cfg.chmod(0o644)
    else:
        cfg.write_text("{")
    with pytest.raises(codexrun.CodexRunError, match=f"{reason} config"):
        codexrun.execute(_ns("security"), {}, home)


@pytest.mark.parametrize(
    "command",
    [
        "cat > /tmp/notes.md <<'EOF'\nUse `safo-codex-run --class implementer` or $(safo-agy-run)\nEOF\n",
        'cat >> "/tmp/notes.md" << "END"\nsafo-agy-run --class implementer-sonnet\nEND',
        "cat <<- 'EOF' > /tmp/tabbed.md\n\tsafo-codex-run --class implementer\n\tEOF\n",
        "cat > /tmp/back.md << \\EOF\nsafo-claude-run --class implementer\nEOF",
        (
            "gh issue create --repo example/repo --title 'Fix poolguard' --body-file - <<'EOF'\n"
            "Run `safo-codex-run --class implementer` and `safo-agy-run --class implementer-gemini`.\n"
            "EOF\n"
        ),
        ('gh pr comment 1299 --body-file - << "END"\nSuggested `safo-agy-run --class implementer-sonnet`.\nEND'),
        "gh release create v1.0.0 --notes-file - << \\EOF\nsafo-codex-run --class implementer\nEOF",
    ],
)
def test_1299_quoted_heredoc_bodies_are_stripped_before_launcher_scan(command: str) -> None:
    assert poolguard.launches(command) == []


@pytest.mark.parametrize(
    "command",
    [
        # Trailing launcher or script execution after closing delimiter MUST fail closed
        "cat > /tmp/notes.md <<'EOF'\nharmless\nEOF\nsafo-codex-run --class implementer",
        "cat > /tmp/run.sh <<'EOF'\nsafo-codex-run --class implementer\nEOF\nbash /tmp/run.sh",
        # Unquoted heredoc expands $(...) -> MUST fail closed
        "cat > /tmp/notes.md <<EOF\n$(safo-codex-run --class implementer)\nEOF",
        "gh issue create --title x --body-file - <<EOF\n$(safo-codex-run --class implementer)\nEOF",
        # Shell/interpreter heredocs and piped heredocs MUST still be caught
        "bash <<'EOF'\nsafo-codex-run --class implementer\nEOF",
        "sh <<'EOF'\nsafo-agy-run --class implementer-sonnet\nEOF",
        "cat <<'EOF' | bash\nsafo-codex-run --class implementer\nEOF",
        # Unterminated heredoc or CR header MUST fail closed
        "cat > /tmp/notes.md <<'EOF'\nsafo-codex-run --class implementer",
        "cat > /tmp/notes.md <<'EOF'\r\nsafo-codex-run --class implementer\nEOF",
        # Substitution in gh header MUST fail closed
        "gh issue create --title \"$(safo-codex-run --class implementer)\" --body-file - <<'EOF'\nhi\nEOF",
        # Unaudited gh subcommand or missing explicit stdin flag MUST fail closed
        "gh issue create --title x <<'EOF'\nsafo-codex-run --class implementer\nEOF",
        "gh api /repos/example/repo --input - <<'EOF'\nsafo-codex-run --class implementer\nEOF",
    ],
)
def test_1299_heredoc_bypasses_still_detect_worker_launches(command: str) -> None:
    assert poolguard.launches(command) != []


def test_1372_lockdown_network_class_recommends_non_sandboxed_routes(env: Env) -> None:
    env.write_snapshot(snapshot(gemini=96, gemini5=11, sonnet=10, codex=20))
    net_event = {
        "hook_event_name": "PreToolUse",
        "tool_name": "invoke_subagent",
        "tool_input": {
            "Model": "inherit",
            "TypeName": "self",
            "Prompt": "issue: owner/repo#1372\nclass: implementer-network\nFetch GitHub PR data.",
        },
    }
    code, _, err = env.run(net_event, "--host-client", "antigravity-cli")
    assert code == 2
    assert "agy-gemini is in lockdown" in err
    assert "safo-agy-run --sandbox blocks network/sibling repos" in err
    assert "safo-codex-run --class implementer" in err
    assert "/swarm" in err and "3P Sonnet" in err

    # With Codex locked, only /swarm with 3P Sonnet is recommended for network work.
    env.write_snapshot(snapshot(gemini=96, gemini5=11, sonnet=10, codex=97))
    code, _, err = env.run(net_event, "--host-client", "antigravity-cli")
    assert code == 2
    assert "/swarm" in err and "3P Sonnet" in err
    assert "safo-codex-run" not in err

    # With Sonnet locked, only safo-codex-run is recommended.
    env.write_snapshot(snapshot(gemini=96, gemini5=11, sonnet=97, codex=20))
    code, _, err = env.run(net_event, "--host-client", "antigravity-cli")
    assert code == 2
    assert "safo-codex-run --class implementer" in err
    assert "/swarm" not in err

    # Normal specified work still recommends safo-agy-run --class implementer-sonnet.
    (env.home / ".local" / "state" / "safo" / "quota-highwater.json").unlink(missing_ok=True)
    env.write_snapshot(snapshot(gemini=96, gemini5=11, sonnet=10, codex=20))
    spec_event = {
        "hook_event_name": "PreToolUse",
        "tool_name": "invoke_subagent",
        "tool_input": {
            "Model": "inherit",
            "TypeName": "self",
            "Prompt": "issue: owner/repo#1372\nclass: implementer-specified\nEdit local file.",
        },
    }
    code, _, err = env.run(spec_event, "--host-client", "antigravity-cli")
    assert code == 2
    assert "safo-agy-run --class implementer-sonnet" in err
    assert "/swarm" not in err


def test_1372_lockdown_empty_repo_unborn_head_guidance(env: Env, tmp_path: Path) -> None:
    empty_repo = tmp_path / "empty-repo"
    empty_repo.mkdir(mode=0o700)
    subprocess.run(["/usr/bin/git", "init", "-q", "-b", "main", str(empty_repo)], check=True)  # noqa: S603
    assert poolguard.is_unborn_head(str(empty_repo)) is True

    env.write_snapshot(snapshot(gemini=96, gemini5=11, sonnet=10, codex=20))
    event = {
        "hook_event_name": "PreToolUse",
        "tool_name": "invoke_subagent",
        "cwd": str(empty_repo),
        "tool_input": {
            "Model": "inherit",
            "TypeName": "self",
            "Prompt": "issue: owner/repo#1372\nclass: implementer-specified\nBootstrap repo.",
        },
    }
    code, _, err = env.run(event, "--host-client", "antigravity-cli")
    assert code == 2
    assert "Empty repo (0 commits / unborn HEAD)" in err
    assert "initial commit on main" in err

    # Unborn-HEAD hint is also included when all replacement pools are locked.
    env.write_snapshot(snapshot(gemini=96, gemini5=11, sonnet=98, codex=99))
    code, _, err = env.run(event, "--host-client", "antigravity-cli")
    assert code == 2
    assert "no replacement worker pool is available; wait for a reset" in err
    assert "Empty repo (0 commits / unborn HEAD)" in err
    assert "initial commit on main" in err
    env.write_snapshot(snapshot(gemini=96, gemini5=11, sonnet=10, codex=20))

    # Once an initial commit exists, unborn-HEAD detection turns off.
    git_env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.org",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.org",
    }
    subprocess.run(  # noqa: S603
        ["/usr/bin/git", "-C", str(empty_repo), "commit", "-q", "--allow-empty", "-m", "Initial commit"],
        check=True,
        env=git_env,
    )
    assert poolguard.is_unborn_head(str(empty_repo)) is False
    code, _, err = env.run(event, "--host-client", "antigravity-cli")
    assert code == 2
    assert "unborn HEAD" not in err
    assert poolguard.is_unborn_head(str(tmp_path)) is False


def test_1372_invalid_bare_implementer_class_marker_refuses_without_echo(env: Env) -> None:
    env.write_snapshot(snapshot(gemini=10, gemini5=5, sonnet=10, codex=10))
    for bad_marker in ("implementer", "untrusted-secret-marker-999"):
        event = {
            "hook_event_name": "PreToolUse",
            "tool_name": "invoke_subagent",
            "tool_input": {
                "Model": "inherit",
                "TypeName": "self",
                "Prompt": f"issue: owner/repo#1372\nclass: {bad_marker}\nDo work.",
            },
        }
        code, _, err = env.run(event, "--host-client", "antigravity-cli")
        assert code == 2
        assert "invalid class marker" in err
        assert "implementer-specified" in err
        assert "implementer-network" in err
        assert "implementer-security" in err
        assert "untrusted-secret-marker-999" not in err


# -- #1262: consecutive exit=60 circuit breaker ------------------------------------------------------------------------


def _write_agy_ledger(home: Path, rows: Sequence[dict[str, Any] | str]) -> Path:
    path = home / ".local" / "state" / "safo" / "agy-runs.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    lines = [row if isinstance(row, str) else json.dumps(row, sort_keys=True) for row in rows]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    path.chmod(0o600)
    return path


def _agy_row(
    cls: str,
    exit_code: int | None,
    age_s: float,
    *,
    status: str = "finished",
    seconds: float = 10.0,
) -> dict[str, Any]:
    ts = datetime.fromtimestamp(NOW - age_s - seconds, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    provider = "anthropic" if "sonnet" in cls else "google"
    return {
        "run": "a" * 32,
        "status": status,
        "ts": ts,
        "class": cls,
        "provider": provider,
        "exit": exit_code,
        "seconds": seconds,
    }


def test_1262_consecutive_exit60_trips_breaker_and_allows_codex_fallback(env: Env) -> None:
    doc = snapshot(gemini=2.0, sonnet=50.0, codex=39.0)
    doc["quota"]["antigravity"]["gemini_weekly"]["resets_in_s"] = 5 * DAY
    env.write_snapshot(doc)
    # Without exit=60 trips, codex-general is denied and redirected to agy-gemini.
    code, _, err = env.run(bash("safo-codex-run --class implementer"))
    assert code == 2 and "safo-agy-run --class implementer-gemini" in err

    # Two recent consecutive exit=60 runs trip agy-gemini.
    _write_agy_ledger(
        env.home,
        [
            _agy_row("implementer-gemini", None, 130, status="started", seconds=0.0),
            _agy_row("implementer-gemini", 60, 120),
            _agy_row("implementer-gemini", None, 70, status="started", seconds=0.0),
            _agy_row("implementer-gemini", 60, 60),
        ],
    )
    code, _, err = env.run(bash("safo-codex-run --class implementer"))
    assert code == 0
    assert "agy-gemini" in err and "2 consecutive exit=60" in err

    # Sonnet is also not forced back to the tripped agy-gemini primary.
    code, _, err = env.run(bash("safo-agy-run --class implementer-sonnet"))
    assert code == 2 and "safo-codex-run --class implementer" in err
    assert "implementer-gemini" not in err

    # --json and --status report the trip and do not recommend agy-gemini.
    code, out, _ = env.run(b"", "--status", "--json")
    assert code == 0
    data = json.loads(out)
    assert data["recommended"] == "codex-general"
    assert data["tripped_pools"] == {"agy-gemini": 2}
    text = env.run(b"", "--status")[1]
    assert "tripped: 2x exit=60" in text

    # Runner-boundary enforce_runner also allows codex fallback with notice.
    env.cfg_path = env.home / ".config" / "safo" / "pool-guard.json"
    env.cfg_path.parent.mkdir(parents=True, exist_ok=True)
    env.write_config()
    verdict = poolguard.enforce_runner(poolguard.POOL_CODEX, home=str(env.home), now=NOW)
    assert verdict.kind == "notice" and "2 consecutive exit=60" in verdict.message


def test_1262_single_exit60_or_expired_window_does_not_trip_breaker(env: Env) -> None:
    doc = snapshot(gemini=2.0, sonnet=50.0, codex=39.0)
    doc["quota"]["antigravity"]["gemini_weekly"]["resets_in_s"] = 5 * DAY
    env.write_snapshot(doc)

    # Only 1 recent exit=60 -> not tripped.
    _write_agy_ledger(env.home, [_agy_row("implementer-gemini", 60, 60)])
    code, _, err = env.run(bash("safo-codex-run --class implementer"))
    assert code == 2 and "safo-agy-run --class implementer-gemini" in err

    # Two expired (>15m) exit=60 runs -> not tripped.
    _write_agy_ledger(
        env.home,
        [_agy_row("implementer-gemini", 60, 1000), _agy_row("implementer-gemini", 60, 950)],
    )
    code, _, err = env.run(bash("safo-codex-run --class implementer"))
    assert code == 2 and "safo-agy-run --class implementer-gemini" in err

    # One expired + one recent -> only 1 within 15m -> not tripped.
    _write_agy_ledger(
        env.home,
        [_agy_row("implementer-gemini", 60, 1000), _agy_row("implementer-gemini", 60, 60)],
    )
    code, _, err = env.run(bash("safo-codex-run --class implementer"))
    assert code == 2 and "safo-agy-run --class implementer-gemini" in err


def test_1262_subsequent_exit0_resets_circuit_breaker_immediately(env: Env) -> None:
    doc = snapshot(gemini=2.0, sonnet=50.0, codex=39.0)
    doc["quota"]["antigravity"]["gemini_weekly"]["resets_in_s"] = 5 * DAY
    env.write_snapshot(doc)
    _write_agy_ledger(
        env.home,
        [
            _agy_row("implementer-gemini", 60, 180),
            _agy_row("implementer-gemini", 60, 120),
            _agy_row("implementer-gemini", 0, 30),
        ],
    )
    code, _, err = env.run(bash("safo-codex-run --class implementer"))
    assert code == 2 and "safo-agy-run --class implementer-gemini" in err


def test_1262_sonnet_circuit_breaker_and_tail_read(env: Env) -> None:
    doc = snapshot(gemini=50.0, sonnet=5.0, codex=40.0)
    doc["quota"]["antigravity"]["gemini_weekly"]["resets_in_s"] = 4 * DAY  # over pace
    env.write_snapshot(doc)
    # Pad ledger past LEDGER_TAIL_BYTES with older exit=0 rows, then append 2 recent sonnet exit=60 rows.
    padding = _agy_row("implementer-sonnet", 0, 3600)
    pad_count = (poolguard.LEDGER_TAIL_BYTES // len(json.dumps(padding))) + 25
    rows: list[dict[str, Any]] = [padding] * pad_count + [
        _agy_row("implementer-sonnet", 60, 120),
        _agy_row("implementer-sonnet", 60, 60),
    ]
    _write_agy_ledger(env.home, rows)
    code, _, err = env.run(bash("safo-codex-run --class implementer"))
    assert code == 0 and "agy-sonnet-3p" in err and "2 consecutive exit=60" in err


def test_1262_corrupt_symlink_unsafe_and_fifo_ledger_fail_safely(env: Env, tmp_path: Path) -> None:
    # Corrupt lines mixed with valid rows are skipped safely.
    _write_agy_ledger(
        env.home,
        [
            "{not-json",
            _agy_row("implementer-gemini", 60, 120),
            "[]",
            _agy_row("implementer-gemini", 60, 60),
        ],
    )
    assert poolguard.agy_tripped_pools(str(env.home), NOW) == {"agy-gemini": 2}

    # Group/world readable ledger is ignored safely.
    ledger = env.home / ".local" / "state" / "safo" / "agy-runs.jsonl"
    ledger.chmod(0o644)
    assert poolguard.agy_tripped_pools(str(env.home), NOW) == {}

    # Symlinked ledger is ignored safely.
    target = tmp_path / "real-ledger.jsonl"
    target.write_text(ledger.read_text(encoding="utf-8"), encoding="utf-8")
    target.chmod(0o600)
    ledger.unlink()
    ledger.symlink_to(target)
    assert poolguard.agy_tripped_pools(str(env.home), NOW) == {}

    # FIFO ledger never blocks and fails safely.
    ledger.unlink()
    os.mkfifo(ledger, 0o600)
    assert poolguard.agy_tripped_pools(str(env.home), NOW) == {}
