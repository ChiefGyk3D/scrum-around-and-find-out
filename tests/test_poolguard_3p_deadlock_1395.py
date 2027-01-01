# SPDX-License-Identifier: Apache-2.0
"""Regression tests for #1395: deadlock between safo-pool-guard and safo-agy-run 3P admission."""

from __future__ import annotations

import hashlib
import io
import json
import os
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
import yaml

from safo import multipool, pool3p, poolguard, router, router_activity

DAY = 86_400


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=UTC).isoformat().replace("+00:00", "Z")


def _fafo_snapshot(
    now: float,
    *,
    gemini_wk: float = 50.0,
    gemini_resets_in_s: float = 3.5 * DAY,
    sonnet_wk: float = 20.0,
    sonnet_resets_in_s: float = 2.0 * DAY,
    codex_wk: float | None = 10.0,
    age: float = 30.0,
    stale: bool = False,
) -> dict[str, Any]:
    as_of = now - age
    agy: dict[str, Any] = {
        "gemini_weekly": {
            "used_pct": gemini_wk,
            "resets_in_s": gemini_resets_in_s,
            "reset_time": _iso(now + gemini_resets_in_s),
            "as_of": as_of,
            "stale": stale,
        },
        "gemini_5h": {"used_pct": 10.0, "resets_in_s": 7200.0, "as_of": as_of, "stale": stale},
        "3p_weekly": {
            "used_pct": sonnet_wk,
            "resets_in_s": sonnet_resets_in_s,
            "reset_time": _iso(now + sonnet_resets_in_s),
            "as_of": as_of,
            "stale": stale,
        },
        "3p_5h": {"used_pct": 5.0, "resets_in_s": 7200.0, "as_of": as_of, "stale": stale},
    }
    quota: dict[str, Any] = {"antigravity": agy}
    if codex_wk is not None:
        quota["codex"] = {"wk": codex_wk, "5h": 5.0, "as_of": as_of, "stale": 0, "live": 1}
    return {"quota": quota}


def _write_private_json(path: Path, doc: object, *, mtime: float | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    path.write_text(json.dumps(doc), encoding="utf-8")
    path.chmod(0o600)
    if mtime is not None:
        os.utime(path, (mtime, mtime))


def _stale_agy_cache(now: float, *, age: float = 3600.0, sonnet_wk: float = 15.0) -> dict[str, Any]:
    captured = now - age
    return {
        "status": "SUCCESS",
        "source": "fafo-snapshot",
        "captured_at": captured,
        "command": {
            "name": "usage",
            "data": {
                "captured_at": captured,
                "groups": [
                    {
                        "buckets": [
                            {
                                "id": "gemini-weekly",
                                "remaining_fraction": 0.5,
                                "captured_at": captured,
                                "reset_time": _iso(now + 3 * DAY),
                            },
                            {
                                "id": "3p-weekly",
                                "remaining_fraction": round(1.0 - sonnet_wk / 100.0, 4),
                                "captured_at": captured,
                                "reset_time": _iso(now + 2 * DAY),
                            },
                        ]
                    }
                ],
            },
        },
    }


def _write_agents_yaml(home: Path, *, third_party_weekly_pct: int = 40, max_concurrent_3p: int = 2) -> None:
    cfg_dir = home / ".config" / "safo"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    cfg_dir.chmod(0o700)
    path = cfg_dir / "agents.yaml"
    doc = {
        "version": 1,
        "agents": {},
        "shapes": {},
        "router": {
            "third_party_weekly_pct": third_party_weekly_pct,
            "max_concurrent_3p": max_concurrent_3p,
        },
    }
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    path.chmod(0o600)


def _run_poolguard(
    home: Path,
    cfg_path: Path,
    event: dict[str, Any] | bytes,
    *extra_args: str,
    now: float,
) -> tuple[int, str, str]:
    raw = event if isinstance(event, bytes) else json.dumps(event).encode()
    out, err = io.StringIO(), io.StringIO()
    code = poolguard.main(
        ["--config", str(cfg_path), *extra_args],
        stdin=io.BytesIO(raw),
        stdout=out,
        stderr=err,
        env={},
        home=str(home),
        now=now,
    )
    return code, out.getvalue(), err.getvalue()


def test_1395_launch_3p_syncs_fresh_fafo_snapshot_over_stale_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """(a) Stale antigravity-usage.json + fresh FAFO snapshot -> launch_3p syncs and admits cleanly."""
    now = time.time()
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    state_dir = home / ".local" / "state" / "safo"
    state_dir.mkdir(parents=True, mode=0o700)
    monkeypatch.setattr(router_activity, "_folder", lambda: state_dir)

    cache = home / ".cache" / "safo" / "antigravity-usage.json"
    _write_private_json(cache, _stale_agy_cache(now, age=7200.0), mtime=now - 7200.0)
    snap = home / ".local" / "state" / "fafo" / "snapshot.json"
    _write_private_json(snap, _fafo_snapshot(now, sonnet_wk=20.0, sonnet_resets_in_s=2.0 * DAY, age=20.0))

    recorded: list[bool] = []
    reason = router_activity.launch_3p(str(home), lambda: recorded.append(True))
    assert reason == ""
    assert recorded == [True]


def test_1395_launch_3p_survives_readonly_cache_dir_with_fresh_fafo_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Read-only cache dir + stale cache + fresh FAFO snapshot -> launch_3p still reads fresh FAFO and admits."""
    now = time.time()
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    state_dir = home / ".local" / "state" / "safo"
    state_dir.mkdir(parents=True, mode=0o700)
    monkeypatch.setattr(router_activity, "_folder", lambda: state_dir)

    cache = home / ".cache" / "safo" / "antigravity-usage.json"
    _write_private_json(cache, _stale_agy_cache(now, age=7200.0), mtime=now - 7200.0)
    snap = home / ".local" / "state" / "fafo" / "snapshot.json"
    _write_private_json(snap, _fafo_snapshot(now, sonnet_wk=20.0, sonnet_resets_in_s=2.0 * DAY, age=20.0))

    # Make cache directory read-only so cache rewrite fails with PermissionError.
    cache.parent.chmod(0o500)
    try:
        recorded: list[bool] = []
        reason = router_activity.launch_3p(str(home), lambda: recorded.append(True))
        assert reason == ""
        assert recorded == [True]
    finally:
        cache.parent.chmod(0o700)


def test_1395_launch_3p_fails_closed_when_both_cache_and_snapshot_stale_or_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """(b) Both cache and FAFO snapshot stale/missing -> launch_3p fails closed with 3p quota unavailable or locked."""
    now = time.time()
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    state_dir = home / ".local" / "state" / "safo"
    state_dir.mkdir(parents=True, mode=0o700)
    monkeypatch.setattr(router_activity, "_folder", lambda: state_dir)

    # Both missing
    recorded: list[bool] = []
    reason = router_activity.launch_3p(str(home), lambda: recorded.append(True))
    assert reason == "3p quota unavailable or locked"
    assert recorded == []

    # Both stale
    cache = home / ".cache" / "safo" / "antigravity-usage.json"
    _write_private_json(cache, _stale_agy_cache(now, age=7200.0), mtime=now - 7200.0)
    snap = home / ".local" / "state" / "fafo" / "snapshot.json"
    _write_private_json(snap, _fafo_snapshot(now, sonnet_wk=20.0, age=7200.0, stale=True), mtime=now - 7200.0)
    reason = router_activity.launch_3p(str(home), lambda: recorded.append(True))
    assert reason == "3p quota unavailable or locked"
    assert recorded == []


def test_1395_launch_3p_never_masks_unsafe_cache_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An unsafe cache file (bad mode) must remain fail-closed even when FAFO snapshot is fresh."""
    now = time.time()
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    state_dir = home / ".local" / "state" / "safo"
    state_dir.mkdir(parents=True, mode=0o700)
    monkeypatch.setattr(router_activity, "_folder", lambda: state_dir)

    cache = home / ".cache" / "safo" / "antigravity-usage.json"
    _write_private_json(cache, _stale_agy_cache(now, age=7200.0), mtime=now - 7200.0)
    cache.chmod(0o644)
    snap = home / ".local" / "state" / "fafo" / "snapshot.json"
    _write_private_json(snap, _fafo_snapshot(now, sonnet_wk=20.0, sonnet_resets_in_s=2.0 * DAY, age=20.0))

    recorded: list[bool] = []
    reason = router_activity.launch_3p(str(home), lambda: recorded.append(True))
    assert reason == "3p quota unavailable or locked"
    assert recorded == []


def test_1395_poolguard_no_deadlock_when_gemini_over_pace_and_sonnet_over_default_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """(c) Gemini pace ~1.07x + Sonnet 50% (>= 40% default cap): never recommend Sonnet; no Gemini deadlock."""
    monkeypatch.setattr(poolguard, "_runner_readiness", lambda home, pool: poolguard.READY)
    now = 1_800_000_000.0
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    cfg_path = tmp_path / "pool-guard.json"
    snap = home / ".local" / "state" / "fafo" / "snapshot.json"

    # Gemini: 50% used with 3.73 days remaining -> elapsed ~46.7% -> pace ~1.07x.
    # Sonnet: 50% used (>= 40% default third_party_weekly_pct).
    # Case 1: Codex disabled (no other spillover pool eligible) -> Gemini MUST be allowed (no deadlock).
    _write_private_json(cfg_path, {"disabled_pools": ["codex-general"]})
    _write_private_json(
        snap,
        _fafo_snapshot(
            now,
            gemini_wk=50.0,
            gemini_resets_in_s=3.73 * DAY,
            sonnet_wk=50.0,
            sonnet_resets_in_s=1.0 * DAY,
            codex_wk=None,
        ),
    )
    gemini_event = {
        "hook_event_name": "PreToolUse",
        "tool_name": "Agent",
        "tool_input": {"prompt": "work", "model": "inherit", "subagent_type": "self"},
    }
    code, _, err = _run_poolguard(home, cfg_path, gemini_event, now=now)
    assert code == 0, err
    assert "implementer-sonnet" not in err

    status_code, status_out, _ = _run_poolguard(home, cfg_path, b"", "--status", "--json", now=now)
    assert status_code == 0
    assert json.loads(status_out)["recommended"] != "agy-sonnet-3p"

    # Case 2: Codex ready and eligible (10% weekly) -> spills over to codex-general, NOT implementer-sonnet.
    _write_private_json(cfg_path, {})
    _write_private_json(
        snap,
        _fafo_snapshot(
            now,
            gemini_wk=50.0,
            gemini_resets_in_s=3.73 * DAY,
            sonnet_wk=50.0,
            sonnet_resets_in_s=1.0 * DAY,
            codex_wk=10.0,
        ),
    )
    code, _, err = _run_poolguard(home, cfg_path, gemini_event, now=now)
    assert code == 2
    assert "safo-codex-run --class implementer" in err
    assert "implementer-sonnet" not in err


def test_1395_poolguard_and_launch_3p_agree_with_custom_weekly_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """(d) agents.yaml third_party_weekly_pct=60 + Sonnet 50% (pace < 1.0, active < cap) -> both agree."""
    monkeypatch.setattr(poolguard, "_runner_readiness", lambda home, pool: poolguard.READY)
    now = time.time()
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    state_dir = home / ".local" / "state" / "safo"
    state_dir.mkdir(parents=True, mode=0o700)
    monkeypatch.setattr(router_activity, "_folder", lambda: state_dir)

    _write_agents_yaml(home, third_party_weekly_pct=60, max_concurrent_3p=2)
    cfg_path = tmp_path / "pool-guard.json"
    _write_private_json(cfg_path, {})
    snap = home / ".local" / "state" / "fafo" / "snapshot.json"
    # Gemini 50% at 3.73d remaining (1.07x pace); Sonnet 50% at 1.0d remaining (85.7% elapsed -> 0.58x pace).
    _write_private_json(
        snap,
        _fafo_snapshot(
            now,
            gemini_wk=50.0,
            gemini_resets_in_s=3.73 * DAY,
            sonnet_wk=50.0,
            sonnet_resets_in_s=1.0 * DAY,
            codex_wk=55.0,
        ),
    )

    code, out, _ = _run_poolguard(home, cfg_path, b"", "--status", "--json", now=now)
    assert code == 0
    assert json.loads(out)["recommended"] == "agy-sonnet-3p"

    sonnet_bash = {
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "safo-agy-run --class implementer-sonnet"},
    }
    code, _, err = _run_poolguard(home, cfg_path, sonnet_bash, now=now)
    assert code == 0, err

    recorded: list[bool] = []
    assert router_activity.launch_3p(str(home), lambda: recorded.append(True)) == ""
    assert recorded == [True]


def test_1395_poolguard_respects_3p_concurrency_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """(e) active_3p at concurrency cap -> poolguard does not recommend implementer-sonnet."""
    monkeypatch.setattr(poolguard, "_runner_readiness", lambda home, pool: poolguard.READY)
    now = time.time()
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    state_dir = home / ".local" / "state" / "safo"
    state_dir.mkdir(parents=True, mode=0o700)
    monkeypatch.setattr(router_activity, "_folder", lambda: state_dir)

    # Record 1 active 3P slot; at Sonnet weekly=30% (>= 25%), router caps concurrency to min(1, limit) = 1.
    slot = {
        "id": uuid4().hex,
        "session": hashlib.sha256(b"sess-1").hexdigest(),
        "worker": hashlib.sha256(b"worker-1").hexdigest(),
        "group": None,
        "timestamp": now,
    }
    _write_private_json(state_dir / "router-slots.json", [slot])
    assert router_activity.active_3p(home=str(home)) == 1

    cfg_path = tmp_path / "pool-guard.json"
    _write_private_json(cfg_path, {"disabled_pools": ["codex-general"]})
    snap = home / ".local" / "state" / "fafo" / "snapshot.json"
    _write_private_json(
        snap,
        _fafo_snapshot(
            now,
            gemini_wk=50.0,
            gemini_resets_in_s=3.73 * DAY,
            sonnet_wk=30.0,
            sonnet_resets_in_s=1.0 * DAY,
            codex_wk=None,
        ),
    )

    # Confirm launch_3p would deny on concurrency limit
    assert router_activity.launch_3p(str(home), lambda: None) == "3p concurrency limit"

    # poolguard must agree: do NOT recommend implementer-sonnet, allow Gemini instead of deadlocking
    gemini_event = {
        "hook_event_name": "PreToolUse",
        "tool_name": "Agent",
        "tool_input": {"prompt": "work", "model": "inherit", "subagent_type": "self"},
    }
    code, _, err = _run_poolguard(home, cfg_path, gemini_event, now=now)
    assert code == 0, err
    assert "implementer-sonnet" not in err

    # Direct Sonnet launch is also denied with concurrency reason
    sonnet_bash = {
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "safo-agy-run --class implementer-sonnet"},
    }
    code, _, err = _run_poolguard(home, cfg_path, sonnet_bash, now=now)
    assert code == 2
    assert "3p concurrency limit" in err


def test_1395_pool3p_sonnet_denial_pure_unit() -> None:
    """Pure unit checks on pool3p.sonnet_denial without filesystem dependencies."""
    ctx_default = pool3p.default_context()
    # 50% >= 40% default cap
    assert pool3p.sonnet_denial({"weekly": 50.0, "resets_in_s": 1.0 * DAY}, ctx_default) == "3p weekly limit"
    # 20% with 6.5d remaining -> damped floor 100/7 (~14.29%) -> pace 1.4 >= 1.0
    assert (
        pool3p.sonnet_denial({"weekly": 20.0, "resets_in_s": 6.5 * DAY}, ctx_default)
        == "3p weekly pace unavailable or at limit"
    )
    # 20% with 2.0d remaining -> elapsed 71.4% -> pace 0.28 < 1.0, active=0 < 2 -> allowed
    assert pool3p.sonnet_denial({"weekly": 20.0, "resets_in_s": 2.0 * DAY}, ctx_default) == ""
    # Concurrency cap hit at >= 25% with active=1
    ctx_busy = pool3p.ThirdPartyContext(settings={"third_party_weekly_pct": 40, "max_concurrent_3p": 2}, active=1)
    assert pool3p.sonnet_denial({"weekly": 25.0, "resets_in_s": 1.0 * DAY}, ctx_busy) == "3p concurrency limit"
    # Custom cap 60% allows 50% when pace < 1.0 and active=0
    ctx_custom = pool3p.ThirdPartyContext(settings={"third_party_weekly_pct": 60, "max_concurrent_3p": 2}, active=0)
    assert pool3p.sonnet_denial({"weekly": 50.0, "resets_in_s": 1.0 * DAY}, ctx_custom) == ""
    # Matches router.third_party_denial directly
    reading = multipool.PoolReading(
        "agy-sonnet-3p",
        "antigravity",
        "anthropic",
        "normal",
        "ok",
        weekly=multipool.WindowUsage(50.0, None, 7 * DAY, 0.0),
        weekly_elapsed=(6.0 / 7.0) * 100.0,
        available=True,
    )
    assert router.third_party_denial(reading, 0, ctx_custom.settings) == ""
    # Undated Sonnet window (non-zero or 0%) fails closed so stale/unclamped undated 0% cannot bypass high-water
    assert pool3p.sonnet_denial({"weekly": 20.0}, ctx_default) == "3p weekly pace unavailable or at limit"
    assert pool3p.sonnet_denial({"weekly": 0.0}, ctx_default) == "3p weekly pace unavailable or at limit"


def test_1395_undated_nonzero_sonnet_snapshot_does_not_deadlock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fresh snapshot with non-zero Sonnet weekly but missing resets_in_s must fail closed in both gates."""
    monkeypatch.setattr(poolguard, "_runner_readiness", lambda home, pool: poolguard.READY)
    now = time.time()
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    state_dir = home / ".local" / "state" / "safo"
    state_dir.mkdir(parents=True, mode=0o700)
    monkeypatch.setattr(router_activity, "_folder", lambda: state_dir)

    cfg_path = tmp_path / "pool-guard.json"
    _write_private_json(cfg_path, {"disabled_pools": ["codex-general"]})
    snap = home / ".local" / "state" / "fafo" / "snapshot.json"
    doc = _fafo_snapshot(now, gemini_wk=50.0, gemini_resets_in_s=3.73 * DAY, sonnet_wk=20.0, codex_wk=None)
    doc["quota"]["antigravity"]["3p_weekly"]["resets_in_s"] = None
    doc["quota"]["antigravity"]["3p_weekly"]["reset_time"] = None
    _write_private_json(snap, doc)

    # launch_3p rejects because Sonnet reset is absent (unknown pace)
    assert router_activity.launch_3p(str(home), lambda: None) == "3p quota unavailable or locked"

    # poolguard agrees: does NOT recommend implementer-sonnet and allows Gemini instead of deadlocking
    gemini_event = {
        "hook_event_name": "PreToolUse",
        "tool_name": "Agent",
        "tool_input": {"prompt": "work", "model": "inherit", "subagent_type": "self"},
    }
    code, _, err = _run_poolguard(home, cfg_path, gemini_event, now=now)
    assert code == 0, err
    assert "implementer-sonnet" not in err


def test_1395_sonnet_as_primary_pool_still_enforces_3p_weekly_and_concurrency_caps() -> None:
    """Configuring agy-sonnet-3p as primary_pool must not bypass router.third_party_denial."""
    # Weekly cap exceeded (50% >= 40%)
    cfg_cap = poolguard.Config(primary_pool=poolguard.POOL_SONNET)
    usage_cap = {
        poolguard.POOL_SONNET: {"weekly": 50.0, "five_hour": 5.0, "resets_in_s": 1.0 * DAY},
        poolguard.POOL_GEMINI: {"weekly": 20.0, "five_hour": 5.0, "resets_in_s": 3.5 * DAY},
    }
    verdict = poolguard.judge_pool(cfg_cap, usage_cap, poolguard.POOL_SONNET)
    assert verdict.kind == "deny" and "3p weekly limit" in verdict.message
    assert poolguard.recommend(cfg_cap, usage_cap) != poolguard.POOL_SONNET

    # Concurrency cap exceeded (active=1 at weekly=25%)
    ctx_busy = pool3p.ThirdPartyContext(settings={"third_party_weekly_pct": 40, "max_concurrent_3p": 2}, active=1)
    cfg_busy = poolguard.Config(primary_pool=poolguard.POOL_SONNET, third_party=ctx_busy)
    usage_busy = {
        poolguard.POOL_SONNET: {"weekly": 25.0, "five_hour": 5.0, "resets_in_s": 1.0 * DAY},
        poolguard.POOL_GEMINI: {"weekly": 20.0, "five_hour": 5.0, "resets_in_s": 3.5 * DAY},
    }
    verdict_busy = poolguard.judge_pool(cfg_busy, usage_busy, poolguard.POOL_SONNET)
    assert verdict_busy.kind == "deny" and "3p concurrency limit" in verdict_busy.message
    assert poolguard.recommend(cfg_busy, usage_busy) != poolguard.POOL_SONNET


def test_1395_readonly_cache_with_stale_lower_bound_falls_back_to_fresh_fafo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Stale high-usage cache ('stale-lower-bound') in a read-only dir must still fall back to fresh FAFO."""
    now = time.time()
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    state_dir = home / ".local" / "state" / "safo"
    state_dir.mkdir(parents=True, mode=0o700)
    monkeypatch.setattr(router_activity, "_folder", lambda: state_dir)

    # Stale cache with 90% weekly produces reason='stale-lower-bound' (not 'stale').
    cache = home / ".cache" / "safo" / "antigravity-usage.json"
    _write_private_json(cache, _stale_agy_cache(now, age=7200.0, sonnet_wk=90.0), mtime=now - 7200.0)
    pre = multipool.read_antigravity_usage(cache, now=now)
    assert pre["agy-sonnet-3p"].reason == "stale-lower-bound"

    snap = home / ".local" / "state" / "fafo" / "snapshot.json"
    _write_private_json(snap, _fafo_snapshot(now, sonnet_wk=20.0, sonnet_resets_in_s=2.0 * DAY, age=20.0))

    cache.parent.chmod(0o500)
    try:
        recorded: list[bool] = []
        reason = router_activity.launch_3p(str(home), lambda: recorded.append(True))
        assert reason == ""
        assert recorded == [True]
    finally:
        cache.parent.chmod(0o700)


def test_1395_stale_full_five_hour_sonnet_enforces_lockdown_in_poolguard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Stale unexpired 100% 5h Sonnet bucket must enforce lockdown in poolguard, matching multipool."""
    monkeypatch.setattr(poolguard, "_runner_readiness", lambda home, pool: poolguard.READY)
    now = time.time()
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    state_dir = home / ".local" / "state" / "safo"
    state_dir.mkdir(parents=True, mode=0o700)
    monkeypatch.setattr(router_activity, "_folder", lambda: state_dir)

    cfg_path = tmp_path / "pool-guard.json"
    _write_private_json(cfg_path, {"disabled_pools": ["codex-general"]})
    snap = home / ".local" / "state" / "fafo" / "snapshot.json"
    doc = _fafo_snapshot(now, gemini_wk=50.0, gemini_resets_in_s=3.73 * DAY, sonnet_wk=20.0, codex_wk=None)
    # 3p_5h is stale (older than 1800s), unexpired (resets in the future), and 100% full.
    doc["quota"]["antigravity"]["3p_5h"] = {
        "used_pct": 100.0,
        "resets_at": now + 3600.0,
        "as_of": now - 3600.0,
        "stale": True,
    }
    _write_private_json(snap, doc)

    # Confirm launch_3p rejects on lockdown
    assert router_activity.launch_3p(str(home), lambda: None) == "3p quota unavailable or locked"

    # poolguard must NOT recommend implementer-sonnet and must allow Gemini instead of deadlocking
    gemini_event = {
        "hook_event_name": "PreToolUse",
        "tool_name": "Agent",
        "tool_input": {"prompt": "work", "model": "inherit", "subagent_type": "self"},
    }
    code, _, err = _run_poolguard(home, cfg_path, gemini_event, now=now)
    assert code == 0, err
    assert "implementer-sonnet" not in err

    # Direct Sonnet launch is denied in lockdown
    sonnet_bash = {
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "safo-agy-run --class implementer-sonnet"},
    }
    code, _, err = _run_poolguard(home, cfg_path, sonnet_bash, now=now)
    assert code == 2 and "lockdown" in err


def test_1395_conflicting_resets_in_s_and_reset_time_align_between_poolguard_and_launch_3p(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When both resets_in_s and reset_time exist, poolguard and launch_3p must prefer reset_time consistently."""
    monkeypatch.setattr(poolguard, "_runner_readiness", lambda home, pool: poolguard.READY)
    now = time.time()
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    state_dir = home / ".local" / "state" / "safo"
    state_dir.mkdir(parents=True, mode=0o700)
    monkeypatch.setattr(router_activity, "_folder", lambda: state_dir)

    cfg_path = tmp_path / "pool-guard.json"
    _write_private_json(cfg_path, {"disabled_pools": ["codex-general"]})
    snap = home / ".local" / "state" / "fafo" / "snapshot.json"
    doc = _fafo_snapshot(now, gemini_wk=50.0, gemini_resets_in_s=3.73 * DAY, sonnet_wk=20.0, codex_wk=None)
    # Conflicting reset fields: resets_in_s=2d (pace ~0.28x) vs reset_time=+6.5d (damped pace ~1.4x >= 1.0).
    doc["quota"]["antigravity"]["3p_weekly"]["resets_in_s"] = 2.0 * DAY
    doc["quota"]["antigravity"]["3p_weekly"]["reset_time"] = _iso(now + 6.5 * DAY)
    _write_private_json(snap, doc)

    # launch_3p prefers reset_time (+6.5d) -> rejects on weekly pace
    assert router_activity.launch_3p(str(home), lambda: None) == "3p weekly pace unavailable or at limit"

    # poolguard must also prefer reset_time -> never recommend implementer-sonnet, allow Gemini instead
    gemini_event = {
        "hook_event_name": "PreToolUse",
        "tool_name": "Agent",
        "tool_input": {"prompt": "work", "model": "inherit", "subagent_type": "self"},
    }
    code, _, err = _run_poolguard(home, cfg_path, gemini_event, now=now)
    assert code == 0, err
    assert "implementer-sonnet" not in err

    # Snapshot with resets_in_s but no capture timestamp (as_of/captured_at) is skipped by agy_quota -> fail closed
    assert pool3p.sonnet_reset_seconds({"resets_in_s": 2.0 * DAY}, now, captured_at=None) is None
    doc_no_ts = _fafo_snapshot(now, gemini_wk=50.0, gemini_resets_in_s=3.73 * DAY, sonnet_wk=20.0, codex_wk=None)
    doc_no_ts["quota"]["antigravity"]["3p_weekly"].pop("as_of", None)
    doc_no_ts["quota"]["antigravity"]["3p_weekly"]["reset_time"] = None
    doc_no_ts["quota"]["antigravity"]["3p_weekly"]["resets_in_s"] = 2.0 * DAY
    _write_private_json(snap, doc_no_ts)
    assert router_activity.launch_3p(str(home), lambda: None) == "3p quota unavailable or locked"
    code, _, err = _run_poolguard(home, cfg_path, gemini_event, now=now)
    assert code == 0, err
    assert "implementer-sonnet" not in err


def test_1395_huge_int_and_full_5h_without_weekly_stay_safe(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Huge ints (> float max) never raise OverflowError; full 5h cache without weekly preserves lockdown."""
    now = time.time()
    assert pool3p.stale_full_five_hour({"used_pct": 10**400, "as_of": now - 3600.0}, {}, now, 1800, None) is False
    assert pool3p.sonnet_denial({"weekly": 10**400}) == "3p quota unavailable or locked"

    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    state_dir = home / ".local" / "state" / "safo"
    state_dir.mkdir(parents=True, mode=0o700)
    monkeypatch.setattr(router_activity, "_folder", lambda: state_dir)

    # Fresh cache has 100% 3p-5h and NO 3p-weekly; older FAFO snapshot has low 3p-weekly and no 3p-5h.
    cache = home / ".cache" / "safo" / "antigravity-usage.json"
    cache_doc = {
        "status": "SUCCESS",
        "captured_at": now - 10.0,
        "command": {
            "name": "usage",
            "data": {
                "captured_at": now - 10.0,
                "groups": [
                    {
                        "buckets": [
                            {
                                "id": "3p-5h",
                                "remaining_fraction": 0.0,
                                "captured_at": now - 10.0,
                                "reset_time": _iso(now + 3600.0),
                            }
                        ]
                    }
                ],
            },
        },
    }
    _write_private_json(cache, cache_doc, mtime=now - 10.0)
    snap = home / ".local" / "state" / "fafo" / "snapshot.json"
    snap_doc = _fafo_snapshot(now, sonnet_wk=10.0, sonnet_resets_in_s=2.0 * DAY, age=60.0)
    snap_doc["quota"]["antigravity"].pop("3p_5h", None)
    _write_private_json(snap, snap_doc, mtime=now - 60.0)

    # Must stay locked down (never drop the cache's 100% 5h restriction)
    assert router_activity.launch_3p(str(home), lambda: None) == "3p quota unavailable or locked"


def test_1395_sync_preserves_unexpired_full_5h_bucket_when_snapshot_omits_5h(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Syncing a fresh snapshot without 3p_5h must not drop an unexpired 100% 3p-5h bucket from cache."""
    now = time.time()
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    state_dir = home / ".local" / "state" / "safo"
    state_dir.mkdir(parents=True, mode=0o700)
    monkeypatch.setattr(router_activity, "_folder", lambda: state_dir)

    cache = home / ".cache" / "safo" / "antigravity-usage.json"
    stale_doc = _stale_agy_cache(now, age=7200.0, sonnet_wk=15.0)
    stale_doc["command"]["data"]["groups"][0]["buckets"].append(
        {
            "id": "3p-5h",
            "remaining_fraction": 0.0,
            "captured_at": now - 7200.0,
            "reset_time": _iso(now + 3600.0),
        }
    )
    _write_private_json(cache, stale_doc, mtime=now - 7200.0)

    snap = home / ".local" / "state" / "fafo" / "snapshot.json"
    snap_doc = _fafo_snapshot(now, sonnet_wk=15.0, sonnet_resets_in_s=2.0 * DAY, age=20.0)
    snap_doc["quota"]["antigravity"].pop("3p_5h", None)
    _write_private_json(snap, snap_doc, mtime=now - 20.0)

    # Sync refreshes weekly from FAFO snapshot, but preserves the unexpired 100% 3p-5h lockdown.
    assert router_activity.launch_3p(str(home), lambda: None) == "3p quota unavailable or locked"


def test_1395_stale_full_5h_malformed_reset_does_not_fall_through() -> None:
    """Present-but-malformed resets_at or reset_time must not fall through to an expired resets_in_s."""
    now = time.time()
    bad_epoch = {"used_pct": 100.0, "as_of": now - 3600.0, "resets_at": "not-a-number", "resets_in_s": 60.0}
    assert pool3p.stale_full_five_hour(bad_epoch, {}, now, 1800, None) is True
    bad_iso = {"used_pct": 100.0, "as_of": now - 3600.0, "reset_time": "not-iso", "resets_in_s": 60.0}
    assert pool3p.stale_full_five_hour(bad_iso, {}, now, 1800, None) is True
    # Valid expired resets_at still clears lockdown
    expired = {"used_pct": 100.0, "as_of": now - 3600.0, "resets_at": now - 10.0}
    assert pool3p.stale_full_five_hour(expired, {}, now, 1800, None) is False


def test_1395_launch_3p_counts_active_slots_from_explicit_home(tmp_path: Path) -> None:
    """launch_3p must read router-slots.json and lock from the explicit home directory without monkeypatching."""
    now = time.time()
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    state_dir = home / ".local" / "state" / "safo"
    state_dir.mkdir(parents=True, mode=0o700)

    slot = {
        "id": uuid4().hex,
        "session": hashlib.sha256(b"explicit-home-sess").hexdigest(),
        "worker": hashlib.sha256(b"explicit-home-worker").hexdigest(),
        "group": None,
        "timestamp": now,
    }
    _write_private_json(state_dir / "router-slots.json", [slot])
    snap = home / ".local" / "state" / "fafo" / "snapshot.json"
    _write_private_json(snap, _fafo_snapshot(now, sonnet_wk=30.0, sonnet_resets_in_s=1.0 * DAY, age=20.0))

    recorded: list[bool] = []
    assert router_activity.launch_3p(str(home), lambda: recorded.append(True)) == "3p concurrency limit"
    assert recorded == []
