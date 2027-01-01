# SPDX-License-Identifier: Apache-2.0
"""Tests for proactive early-window-damped Antigravity load balancing and live root cause fixes (#1351)."""

from __future__ import annotations

import json
import os
import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from agentsdata import agents_dict
from safo import agy_quota, agyhook, multipool, pace, poolguard
from safo import hooks as safo_hooks
from safo.agentsfile import parse_agents
from safo.envelope_adapters import antigravity

RESETS = 1_800_000_000.0
WEEK = float(pace.WEEK_SECONDS)
HOUR = 3600.0
DAY = 86_400.0


def at_elapsed(elapsed_seconds: float, resets_at: float = RESETS) -> float:
    return resets_at - WEEK + elapsed_seconds


def iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=UTC).isoformat().replace("+00:00", "Z")


def make_reading(
    pool: str,
    *,
    weekly_used: float,
    five_used: float | None = 20.0,
    elapsed_s: float = 3 * DAY,
    resets_at: float | None = RESETS,
    five_resets_at: float | None = None,
    age: float = 10.0,
    mode: str | None = None,
    reason: str = "ok",
    available: bool = True,
) -> multipool.PoolReading:
    now = at_elapsed(elapsed_s, RESETS if resets_at is None else resets_at)
    captured = now - age
    five_win = (
        None
        if five_used is None
        else multipool.WindowUsage(
            used_percent=five_used,
            resets_at=(now + HOUR) if (five_resets_at is None and five_used > 0.0) else five_resets_at,
            window_seconds=multipool.FIVE_HOUR_SECONDS,
            captured_at=captured,
        )
    )
    weekly_win = multipool.WindowUsage(
        used_percent=weekly_used,
        resets_at=resets_at,
        window_seconds=pace.WEEK_SECONDS,
        captured_at=captured,
    )
    if mode is not None:
        return multipool.PoolReading(
            pool=pool,
            provider="antigravity",
            family=multipool.POOL_FAMILIES[pool],
            mode=mode,
            reason=reason,
            five_hour=five_win,
            weekly=weekly_win,
            weekly_pace=None,
            weekly_elapsed=None,
            age=age,
            available=available,
        )
    return multipool.evaluate_pool_reading(
        pool,
        "antigravity",
        five_hour=five_win,
        weekly=weekly_win,
        now=now,
        captured_at=captured,
    )


def fafo_snapshot_doc(
    *,
    now: float,
    gem_wk: float = 40.0,
    gem_5h: float = 20.0,
    gem_resets_at: float = RESETS,
    tp_wk: float = 0.0,
    tp_5h: float = 0.0,
    tp_resets_at: float | None = None,
    stale: bool = False,
    age: float = 5.0,
) -> dict[str, Any]:
    as_of = now - age
    tp_wk_row: dict[str, Any] = {
        "used_pct": tp_wk,
        "resets_in_s": None if tp_resets_at is None else max(1.0, tp_resets_at - as_of),
        "reset_time": None if tp_resets_at is None else iso(tp_resets_at),
        "as_of": as_of,
        "stale": stale,
    }
    tp_5h_row: dict[str, Any] = {
        "used_pct": tp_5h,
        "resets_in_s": None if tp_5h == 0.0 else 3600.0,
        "reset_time": None if tp_5h == 0.0 else iso(as_of + 3600.0),
        "as_of": as_of,
        "stale": stale,
    }
    return {
        "disk": [{"name": "should-never-be-copied", "bytes": 99999}],
        "quota": {
            "antigravity": {
                "gemini_weekly": {
                    "used_pct": gem_wk,
                    "resets_in_s": max(1.0, gem_resets_at - as_of),
                    "reset_time": iso(gem_resets_at),
                    "as_of": as_of,
                    "stale": stale,
                },
                "gemini_5h": {
                    "used_pct": gem_5h,
                    "resets_in_s": 1800.0,
                    "reset_time": iso(as_of + 1800.0),
                    "as_of": as_of,
                    "stale": stale,
                },
                "3p_weekly": tp_wk_row,
                "3p_5h": tp_5h_row,
            },
            "claude": {"weekly": {"used_pct": 39.0, "as_of": now - 900_000, "stale": True}},
        },
    }


def _agents_doc() -> Any:
    data = agents_dict()
    data["repos"] = {
        "owner/public": {"stage": "development", "data_class": "public"},
        "owner/private": {"stage": "development", "data_class": "private"},
    }
    return parse_agents(data)


# -- 1. Feeder, strict-0600 cache, monotonic history, idle 0% 3P bucket -----------------------------------------------


def test_sync_cache_from_fafo_snapshot_strict_0600_and_monotonic_history(tmp_path: Path) -> None:
    snap = tmp_path / "snapshot.json"
    cache = tmp_path / "cache" / "safo" / "antigravity-usage.json"
    t0 = at_elapsed(2 * DAY)

    # First sync with live-shaped idle 3P (0.0% and resets_at=None).
    snap.write_text(json.dumps(fafo_snapshot_doc(now=t0, gem_wk=30.0, gem_5h=20.0, tp_wk=0.0, tp_5h=0.0)))
    snap.chmod(0o600)
    doc1 = agy_quota.sync_cache(cache, source_path=snap, now=t0)
    assert doc1["source"] == "fafo-snapshot"
    assert "disk" not in json.dumps(doc1)
    assert stat.S_IMODE(cache.stat().st_mode) == 0o600
    assert stat.S_IMODE(cache.parent.stat().st_mode) == 0o700
    assert len(doc1["history"]["agy-gemini"]) == 1
    assert len(doc1["history"]["agy-sonnet-3p"]) == 1

    # Duplicate / older timestamp must NOT append a non-monotonic sample.
    doc_dup = agy_quota.sync_cache(cache, source_path=snap, now=t0 + 10)
    assert len(doc_dup["history"]["agy-gemini"]) == 1

    # Newer monotonic sample appends cleanly.
    t1 = t0 + 900.0
    snap.write_text(json.dumps(fafo_snapshot_doc(now=t1, gem_wk=32.5, gem_5h=25.0, tp_wk=0.0, tp_5h=0.0)))
    doc2 = agy_quota.sync_cache(cache, source_path=snap, now=t1)
    assert len(doc2["history"]["agy-gemini"]) == 2
    assert doc2["history"]["agy-gemini"][1]["weekly_used_pct"] == pytest.approx(32.5)

    # Cycle reset clears history for the new weekly cycle.
    new_reset = RESETS + WEEK
    t2 = at_elapsed(2 * HOUR, new_reset)
    snap.write_text(
        json.dumps(fafo_snapshot_doc(now=t2, gem_wk=2.0, gem_5h=4.0, gem_resets_at=new_reset, tp_wk=0.0, tp_5h=0.0))
    )
    doc3 = agy_quota.sync_cache(cache, source_path=snap, now=t2)
    assert len(doc3["history"]["agy-gemini"]) == 1
    assert doc3["history"]["agy-gemini"][0]["weekly_used_pct"] == pytest.approx(2.0)

    # Idle 3P at 0.0% with resets_at=None parses as normal + available=True + Tier 0 cool!
    readings = multipool.read_antigravity_usage(cache, now=t2)
    assert readings["agy-sonnet-3p"].mode == "normal"
    assert readings["agy-sonnet-3p"].available is True
    assert readings["agy-sonnet-3p"].weekly is not None and readings["agy-sonnet-3p"].weekly.used_percent == 0.0
    assert multipool._five_hour_tier(readings["agy-sonnet-3p"], 85.0) == 0


def test_idle_zero_antigravity_bucket_still_fails_closed_when_stale_or_nonzero_without_reset() -> None:
    now = at_elapsed(2 * DAY)
    # Stale 0.0% undated bucket MUST stay unknown (stale), never normal.
    stale_zero = multipool.evaluate_pool_reading(
        "agy-sonnet-3p",
        "antigravity",
        five_hour=multipool.WindowUsage(0.0, None, multipool.FIVE_HOUR_SECONDS, now - 4000),
        weekly=multipool.WindowUsage(0.0, None, pace.WEEK_SECONDS, now - 4000),
        now=now,
        captured_at=now - 4000,
    )
    assert (stale_zero.mode, stale_zero.reason, stale_zero.available) == ("unknown", "stale", False)

    # Non-zero bucket with missing resets_at MUST still fail closed as bad-field.
    nonzero_no_reset = multipool.evaluate_pool_reading(
        "agy-sonnet-3p",
        "antigravity",
        five_hour=None,
        weekly=multipool.WindowUsage(5.0, None, pace.WEEK_SECONDS, now - 10),
        now=now,
        captured_at=now - 10,
    )
    assert (nonzero_no_reset.mode, nonzero_no_reset.reason, nonzero_no_reset.available) == (
        "unknown",
        "bad-field",
        False,
    )


def test_sync_cache_parses_fafo_views_and_cli_sync(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    now = at_elapsed(3 * DAY)
    views = tmp_path / "views.json"
    views.write_text(
        json.dumps(
            {
                "generated": now - 10,
                "quota": [
                    {
                        "name": "agy gemini",
                        "stale": False,
                        "windows": [
                            {"name": "gemini_5h", "stale": False, "text": "42% resets 2h15m"},
                            {"name": "gemini_weekly", "stale": False, "text": "68% resets 4d00h"},
                        ],
                    },
                    {
                        "name": "agy 3p",
                        "stale": False,
                        "windows": [
                            {"name": "3p_5h", "stale": False, "text": "0%"},
                            {"name": "3p_weekly", "stale": False, "text": "0%"},
                        ],
                    },
                ],
            }
        )
    )
    views.chmod(0o600)
    cache = tmp_path / "safo" / "antigravity-usage.json"
    assert pace.run(["--sync-agy", "--agy-snapshot", str(views), "--agy-cache", str(cache), "--json"], now=now) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["synced"] is True
    assert out["source"] == "fafo-views"
    assert out["history_samples"] == {"agy-gemini": 1, "agy-sonnet-3p": 1}


def test_hostile_cache_and_source_rejected(tmp_path: Path) -> None:
    now = at_elapsed(2 * DAY)
    good_snap = tmp_path / "good-snap.json"
    good_snap.write_text(json.dumps(fafo_snapshot_doc(now=now)))
    good_snap.chmod(0o600)

    # 1. Symlink source refused.
    link_snap = tmp_path / "link-snap.json"
    link_snap.symlink_to(good_snap)
    with pytest.raises(agy_quota.AgyQuotaError) as err:
        agy_quota.sync_cache(tmp_path / "out.json", source_path=link_snap, now=now)
    assert err.value.reason == "untrusted-path"

    # 2. Symlink target refused (never overwritten).
    real_target = tmp_path / "real-target.json"
    real_target.write_text("{}")
    real_target.chmod(0o600)
    link_target = tmp_path / "priv" / "antigravity-usage.json"
    link_target.parent.mkdir(mode=0o700)
    link_target.symlink_to(real_target)
    with pytest.raises(agy_quota.AgyQuotaError) as err2:
        agy_quota.sync_cache(link_target, source_path=good_snap, now=now)
    assert err2.value.reason == "untrusted-path"

    # 3. Bad mode (0644) existing cache refused.
    bad_mode_cache = tmp_path / "priv2" / "antigravity-usage.json"
    bad_mode_cache.parent.mkdir(mode=0o700)
    bad_mode_cache.write_text("{}")
    bad_mode_cache.chmod(0o644)
    with pytest.raises(agy_quota.AgyQuotaError) as err3:
        agy_quota.sync_cache(bad_mode_cache, source_path=good_snap, now=now)
    assert err3.value.reason == "untrusted-path"

    # 4. FIFO source refused without hanging.
    fifo = tmp_path / "snap.fifo"
    os.mkfifo(fifo, 0o600)
    with pytest.raises(agy_quota.AgyQuotaError) as err4:
        agy_quota.sync_cache(tmp_path / "priv3" / "antigravity-usage.json", source_path=fifo, now=now)
    assert err4.value.reason == "untrusted-path"

    # 5. Stale source refused (never writes stale garbage).
    stale_snap = tmp_path / "stale-snap.json"
    stale_snap.write_text(json.dumps(fafo_snapshot_doc(now=now, stale=True)))
    stale_snap.chmod(0o600)
    with pytest.raises(agy_quota.AgyQuotaError) as err5:
        agy_quota.sync_cache(tmp_path / "priv4" / "antigravity-usage.json", source_path=stale_snap, now=now)
    assert err5.value.reason == "stale"

    # 6. Duplicate keys / NaN / oversize rejected.
    for bad_raw in (
        b'{"quota":{"antigravity":{"gemini_weekly":{"used_pct":10,"used_pct":90}}}}',
        b'{"quota":{"antigravity":{"gemini_weekly":{"used_pct":NaN,"as_of":1700000000}}}}',
        b" " * (agy_quota.SNAPSHOT_MAX_BYTES + 1),
    ):
        with pytest.raises(agy_quota.AgyQuotaError):
            agy_quota.parse_local_snapshot_bytes(bad_raw, now)

    # 7. Parent traversal (`..`) rejected on both source and cache paths.
    traversal = tmp_path / "sub" / ".." / "good-snap.json"
    with pytest.raises(agy_quota.AgyQuotaError) as err6:
        agy_quota.sync_cache(tmp_path / "priv5" / "antigravity-usage.json", source_path=traversal, now=now)
    assert err6.value.reason == "untrusted-path"

    # 8. Mixed fresh Gemini + stale-flagged 3P with recent as_of must NEVER make 3P look fresh after sync.
    mixed = fafo_snapshot_doc(now=now, gem_wk=40.0, gem_5h=20.0, tp_wk=0.0, tp_5h=0.0)
    mixed["quota"]["antigravity"]["3p_weekly"]["stale"] = True
    mixed["quota"]["antigravity"]["3p_5h"]["stale"] = True
    mixed_snap = tmp_path / "mixed-snap.json"
    mixed_snap.write_text(json.dumps(mixed))
    mixed_snap.chmod(0o600)
    mixed_cache = tmp_path / "priv6" / "antigravity-usage.json"
    agy_quota.sync_cache(mixed_cache, source_path=mixed_snap, now=now)
    parsed_mixed = multipool.read_antigravity_usage(mixed_cache, now=now)
    assert parsed_mixed["agy-gemini"].available is True
    assert parsed_mixed["agy-sonnet-3p"].mode == "unknown"
    assert parsed_mixed["agy-sonnet-3p"].reason == "stale"
    assert parsed_mixed["agy-sonnet-3p"].available is False


# -- 2. Proactive burn-rate + early-window damping + hysteresis simulations -------------------------------------------


def test_early_cycle_burst_is_damped_and_stays_gemini() -> None:
    """Fresh-cycle burst (4h elapsed, 8% weekly, steep 2.5%/hr spike) MUST be damped and stay on Gemini."""
    now = at_elapsed(4 * HOUR)
    readings = {
        "agy-gemini": make_reading("agy-gemini", weekly_used=8.0, five_used=25.0, elapsed_s=4 * HOUR),
        "agy-sonnet-3p": make_reading(
            "agy-sonnet-3p", weekly_used=0.0, five_used=0.0, elapsed_s=4 * HOUR, resets_at=None
        ),
    }
    history = {
        "agy-gemini": [
            agy_quota.HistorySample(ts=now - 3600, weekly_used_pct=5.5, weekly_resets_at=RESETS),
            agy_quota.HistorySample(ts=now - 1800, weekly_used_pct=6.8, weekly_resets_at=RESETS),
            agy_quota.HistorySample(ts=now - 60, weekly_used_pct=8.0, weekly_resets_at=RESETS),
        ]
    }
    decision, state = agy_quota.balance_antigravity(
        "implementer", readings, history=history, now=now, data_class="public"
    )
    assert decision.pool == "agy-gemini"
    assert decision.model == "gemini-4-hydrogen-medium"
    assert decision.damped is True
    assert decision.spillover_active is False
    assert decision.reason == "early-window-damped"
    assert state["spillover_active"] is False

    # Elapsed met (30h), weekly still below 15% floor (10%) -> STILL damped!
    now_low_wk = at_elapsed(30 * HOUR)
    readings_low_wk = {
        "agy-gemini": make_reading("agy-gemini", weekly_used=10.0, five_used=25.0, elapsed_s=30 * HOUR),
        "agy-sonnet-3p": make_reading(
            "agy-sonnet-3p", weekly_used=0.0, five_used=0.0, elapsed_s=30 * HOUR, resets_at=None
        ),
    }
    hist_low_wk = {
        "agy-gemini": [
            agy_quota.HistorySample(ts=now_low_wk - 3600, weekly_used_pct=7.0, weekly_resets_at=RESETS),
            agy_quota.HistorySample(ts=now_low_wk - 60, weekly_used_pct=10.0, weekly_resets_at=RESETS),
        ]
    }
    d_low_wk, _ = agy_quota.balance_antigravity(
        "implementer", readings_low_wk, history=hist_low_wk, now=now_low_wk, data_class="public"
    )
    assert (d_low_wk.pool, d_low_wk.damped, d_low_wk.reason) == ("agy-gemini", True, "early-window-damped")


def test_mid_cycle_sustained_burn_spike_triggers_proactive_spillover_before_exhaustion() -> None:
    """Mid-cycle Gemini at 35% weekly (0.82x static pace < 1.0x) burning 1.5%/hr proactively spills to 3P Sonnet."""
    now = at_elapsed(3 * DAY)  # 72h elapsed, 96h left -> static pace = 35 / (72/168*100) = 0.817x < 1.0x
    readings = {
        "agy-gemini": make_reading("agy-gemini", weekly_used=35.0, five_used=30.0, elapsed_s=3 * DAY),
        "agy-sonnet-3p": make_reading(
            "agy-sonnet-3p", weekly_used=0.0, five_used=0.0, elapsed_s=3 * DAY, resets_at=None
        ),
    }
    history = {
        "agy-gemini": [
            agy_quota.HistorySample(ts=now - 7200, weekly_used_pct=32.0, weekly_resets_at=RESETS),
            agy_quota.HistorySample(ts=now - 3600, weekly_used_pct=33.5, weekly_resets_at=RESETS),
            agy_quota.HistorySample(ts=now - 60, weekly_used_pct=35.0, weekly_resets_at=RESETS),
        ]
    }
    decision, state = agy_quota.balance_antigravity(
        "implementer", readings, history=history, now=now, data_class="public"
    )
    assert decision.pool == "agy-sonnet-3p"
    assert decision.model == "claude-sonnet-5-5-medium"
    assert decision.family == "anthropic"
    assert decision.spillover_active is True
    assert decision.damped is False
    assert decision.reason == "proactive-burn-spillover"
    assert state["spillover_active"] is True
    assert decision.diagnostics["gemini"]["damped_pace"] < 1.0
    assert decision.diagnostics["gemini"]["burn"]["burn_ratio"] > 1.15


def test_hysteresis_cooldown_and_post_reset_return_to_gemini() -> None:
    """Spillover holds through deadband and cooldown window, then returns to Gemini (or immediately on reset)."""
    t0 = at_elapsed(3 * DAY)
    # Step 1: Enter proactive spillover.
    hot_readings = {
        "agy-gemini": make_reading("agy-gemini", weekly_used=40.0, five_used=35.0, elapsed_s=3 * DAY),
        "agy-sonnet-3p": make_reading("agy-sonnet-3p", weekly_used=5.0, five_used=5.0, elapsed_s=3 * DAY),
    }
    hot_hist = {
        "agy-gemini": [
            agy_quota.HistorySample(ts=t0 - 3600, weekly_used_pct=38.0, weekly_resets_at=RESETS),
            agy_quota.HistorySample(ts=t0 - 60, weekly_used_pct=40.0, weekly_resets_at=RESETS),
        ]
    }
    d1, state = agy_quota.balance_antigravity(
        "implementer", hot_readings, history=hot_hist, now=t0, data_class="public"
    )
    assert d1.pool == "agy-sonnet-3p" and state["spillover_active"] is True

    # Step 2: Burn drops into deadband (pace = 0.90x in [0.85, 1.00), burn = 0.0) -> still holds spillover!
    t1 = t0 + 120.0
    deadband_readings = {
        "agy-gemini": make_reading("agy-gemini", weekly_used=39.0, five_used=20.0, elapsed_s=3 * DAY + 120.0),
        "agy-sonnet-3p": make_reading("agy-sonnet-3p", weekly_used=6.0, five_used=8.0, elapsed_s=3 * DAY + 120.0),
    }
    flat_hist = {
        "agy-gemini": [
            agy_quota.HistorySample(ts=t1 - 1800, weekly_used_pct=39.0, weekly_resets_at=RESETS),
            agy_quota.HistorySample(ts=t1 - 60, weekly_used_pct=39.0, weekly_resets_at=RESETS),
        ]
    }
    d2, state = agy_quota.balance_antigravity(
        "implementer", deadband_readings, history=flat_hist, now=t1, state=state, data_class="public"
    )
    assert d2.pool == "agy-sonnet-3p" and d2.reason == "hysteresis-hold-spillover"
    assert state["cool_since"] is None

    # Step 3: Pace eases below leave band (32% at day 3 -> 0.74x < 0.85x, 5h cool) -> starts cooldown timer.
    t2 = t1 + 120.0
    cool_readings = {
        "agy-gemini": make_reading("agy-gemini", weekly_used=32.0, five_used=20.0, elapsed_s=3 * DAY + 240.0),
        "agy-sonnet-3p": make_reading("agy-sonnet-3p", weekly_used=6.0, five_used=8.0, elapsed_s=3 * DAY + 240.0),
    }
    cool_hist = {
        "agy-gemini": [
            agy_quota.HistorySample(ts=t2 - 1800, weekly_used_pct=32.0, weekly_resets_at=RESETS),
            agy_quota.HistorySample(ts=t2 - 60, weekly_used_pct=32.0, weekly_resets_at=RESETS),
        ]
    }
    d3, state = agy_quota.balance_antigravity(
        "implementer", cool_readings, history=cool_hist, now=t2, state=state, data_class="public"
    )
    assert d3.pool == "agy-sonnet-3p" and d3.reason == "hysteresis-hold-spillover"
    assert state["cool_since"] == pytest.approx(t2)

    # Step 4: After cooldown_seconds (600s) elapses, returns cleanly to Gemini!
    t3 = t2 + 601.0
    cool_readings_later = {
        "agy-gemini": make_reading("agy-gemini", weekly_used=32.0, five_used=18.0, elapsed_s=3 * DAY + 841.0),
        "agy-sonnet-3p": make_reading("agy-sonnet-3p", weekly_used=8.0, five_used=10.0, elapsed_s=3 * DAY + 841.0),
    }
    d4, state = agy_quota.balance_antigravity(
        "implementer", cool_readings_later, history={}, now=t3, state=state, data_class="public"
    )
    assert (d4.pool, d4.model, d4.spillover_active, d4.reason) == (
        "agy-gemini",
        "gemini-4-hydrogen-medium",
        False,
        "cooldown-returned-gemini",
    )
    assert state["spillover_active"] is False

    # Step 5: Weekly cycle reset clears active spillover IMMEDIATELY without waiting for cooldown.
    active_state = {"spillover_active": True, "cool_since": None, "gemini_resets_at": RESETS, "updated_at": t0}
    next_reset = RESETS + WEEK
    t_reset = at_elapsed(HOUR, next_reset)
    post_reset_readings = {
        "agy-gemini": make_reading("agy-gemini", weekly_used=2.0, five_used=5.0, elapsed_s=HOUR, resets_at=next_reset),
        "agy-sonnet-3p": make_reading("agy-sonnet-3p", weekly_used=0.0, five_used=0.0, elapsed_s=HOUR, resets_at=None),
    }
    d5, state5 = agy_quota.balance_antigravity(
        "implementer", post_reset_readings, history={}, now=t_reset, state=active_state, data_class="public"
    )
    assert (d5.pool, d5.model, d5.spillover_active, d5.reason) == (
        "agy-gemini",
        "gemini-4-hydrogen-medium",
        False,
        "post-reset-primary-gemini",
    )
    assert state5["spillover_active"] is False


def test_lead_always_stays_gemini_and_reviewer_prefers_cross_family() -> None:
    now = at_elapsed(3 * DAY)
    hot_readings = {
        "agy-gemini": make_reading("agy-gemini", weekly_used=75.0, five_used=88.0, elapsed_s=3 * DAY),
        "agy-sonnet-3p": make_reading("agy-sonnet-3p", weekly_used=5.0, five_used=5.0, elapsed_s=3 * DAY),
    }
    lead, _ = agy_quota.balance_antigravity("lead", hot_readings, now=now, data_class="public")
    assert (lead.pool, lead.model, lead.spillover_active, lead.reason) == (
        "agy-gemini",
        "gemini-4-neon-medium",
        False,
        "lead-pinned-gemini",
    )

    # Cross-family reviewer prefers 3P Sonnet for Gemini-authored code when healthy.
    cool_readings = {
        "agy-gemini": make_reading("agy-gemini", weekly_used=20.0, five_used=10.0, elapsed_s=3 * DAY),
        "agy-sonnet-3p": make_reading("agy-sonnet-3p", weekly_used=10.0, five_used=5.0, elapsed_s=3 * DAY),
    }
    rev_g, _ = agy_quota.balance_antigravity(
        "reviewer", cool_readings, now=now, author_family="google", data_class="public"
    )
    assert (rev_g.pool, rev_g.model, rev_g.reason) == (
        "agy-sonnet-3p",
        "claude-sonnet-5-5-medium",
        "cross-family-reviewer",
    )

    rev_a, _ = agy_quota.balance_antigravity(
        "reviewer", cool_readings, now=now, author_family="anthropic", data_class="public"
    )
    assert (rev_a.pool, rev_a.model, rev_a.reason) == (
        "agy-gemini",
        "gemini-4-hydrogen-medium",
        "cross-family-reviewer",
    )


def test_3p_also_hot_and_missing_stale_telemetry_fail_visibly() -> None:
    now = at_elapsed(3 * DAY)
    # Both 5h hot -> both-pools-constrained with codex-general overflow hint.
    both_hot = {
        "agy-gemini": make_reading("agy-gemini", weekly_used=70.0, five_used=88.0, elapsed_s=3 * DAY),
        "agy-sonnet-3p": make_reading("agy-sonnet-3p", weekly_used=70.0, five_used=88.0, elapsed_s=3 * DAY),
    }
    d_both, _ = agy_quota.balance_antigravity("implementer", both_hot, now=now, data_class="public")
    assert (d_both.pool, d_both.model, d_both.reason) == (None, None, "both-pools-constrained")
    assert d_both.diagnostics["escalation"]["recommended_overflow"] == "codex-general"

    # Network class never recommends no-network codex-general.
    d_net, _ = agy_quota.balance_antigravity("implementer-network", both_hot, now=now, data_class="public")
    assert d_net.pool is None and d_net.diagnostics["escalation"]["recommended_overflow"] is None

    # Missing / stale telemetry NEVER fabricates healthy Gemini.
    missing = {
        "agy-gemini": multipool._unknown_reading("agy-gemini", "antigravity", "no-cache"),
        "agy-sonnet-3p": multipool._unknown_reading("agy-sonnet-3p", "antigravity", "no-cache"),
    }
    d_miss, _ = agy_quota.balance_antigravity("implementer", missing, now=now, data_class="public")
    assert (d_miss.pool, d_miss.model, d_miss.mode, d_miss.reason) == (
        None,
        None,
        "unknown",
        "telemetry-unavailable:no-cache",
    )

    # Private data never routes to cloud Antigravity pools.
    d_priv, _ = agy_quota.balance_antigravity("implementer", both_hot, now=now, data_class="private")
    assert (d_priv.pool, d_priv.reason) == (None, "local-only-unsupported")


def test_cli_client_antigravity_balance_end_to_end(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from safo import router_activity

    monkeypatch.setattr(router_activity, "active_3p", lambda: 0)
    monkeypatch.setattr(poolguard, "pool_readiness", lambda *args: {"codex-general": poolguard.DISABLED})
    snap = tmp_path / "snapshot.json"
    cache = tmp_path / "cache" / "safo" / "antigravity-usage.json"
    state = tmp_path / "state" / "agy-balancer-state.json"
    t0 = at_elapsed(3 * DAY)

    # Feed two monotonic snapshots 1 hour apart showing 2.0%/hr burn (proactive spillover despite 0.88x static pace).
    snap.write_text(json.dumps(fafo_snapshot_doc(now=t0 - 3600, gem_wk=36.0, gem_5h=20.0, tp_wk=0.0, tp_5h=0.0)))
    snap.chmod(0o600)
    agy_quota.sync_cache(cache, source_path=snap, now=t0 - 3600)

    snap.write_text(json.dumps(fafo_snapshot_doc(now=t0, gem_wk=38.0, gem_5h=30.0, tp_wk=0.0, tp_5h=0.0)))
    agy_quota.sync_cache(cache, source_path=snap, now=t0)

    assert (
        pace.run(
            [
                "--client",
                "antigravity",
                "--balance",
                "--task-class",
                "implementer",
                "--data-class",
                "public",
                "--agy-cache",
                str(cache),
                "--state",
                str(state),
                "--json",
            ],
            now=t0,
        )
        == 0
    )
    out = json.loads(capsys.readouterr().out)
    assert out["pool"] == "agy-sonnet-3p"
    assert out["model"] == "claude-sonnet-5-5-medium"
    assert out["tier"] == "T2_STANDARD"
    assert out["spillover_active"] is True
    assert out["reason"] == "proactive-burn-spillover"
    assert stat.S_IMODE(state.stat().st_mode) == 0o600


# -- 3. poolguard proactive burn-rate integration ---------------------------------------------------------------------


def test_poolguard_proactive_burn_rate_and_early_damping(tmp_path: Path) -> None:
    cfg = poolguard.Config()
    # Early window (10h elapsed, 8% weekly, high burn_ratio=2.5x) -> damped, stays Gemini!
    early_usage: poolguard.Usage = {
        "agy-gemini": {"weekly": 8.0, "five_hour": 20.0, "resets_in_s": WEEK - 10 * HOUR, "burn_ratio": 2.5},
        "agy-sonnet-3p": {"weekly": 0.0, "five_hour": 0.0},
    }
    assert poolguard.recommend(cfg, early_usage) == "agy-gemini"
    assert poolguard.judge_pool(cfg, early_usage, "agy-gemini") == poolguard.ALLOW

    # Mid-cycle (3d elapsed, 35% weekly -> static pace 0.82x < 1.0x, burn_ratio=2.2x >= 1.15x) -> spills to 3P Sonnet!
    mid_usage: poolguard.Usage = {
        "agy-gemini": {"weekly": 35.0, "five_hour": 25.0, "resets_in_s": 4 * DAY, "burn_ratio": 2.2},
        "agy-sonnet-3p": {"weekly": 0.0, "five_hour": 0.0, "resets_in_s": 4 * DAY},
    }
    assert poolguard.recommend(cfg, mid_usage) == "agy-sonnet-3p"
    verdict = poolguard.judge_pool(cfg, mid_usage, "agy-gemini")
    assert verdict.kind == "deny" and "proactive burn ratio 2.20x" in verdict.message
    assert poolguard.judge_pool(cfg, mid_usage, "agy-sonnet-3p") == poolguard.ALLOW

    # Config validation rejects bad proactive fields.
    for key, bad_val in (
        ("proactive_burn_ratio_limit", 0.1),
        ("proactive_burn_ratio_limit", float("nan")),
        ("proactive_min_elapsed_seconds", -1),
        ("proactive_min_weekly_pct", 101.0),
    ):
        with pytest.raises(poolguard.ConfigError):
            poolguard.parse_config({key: bad_val})

    # read_pool_usage reads ~/.cache/safo/antigravity-usage.json and attaches burn_ratio automatically.
    home = tmp_path / "home"
    home.mkdir()
    snap = tmp_path / "snap.json"
    cache = home / ".cache" / "safo" / "antigravity-usage.json"
    t0 = at_elapsed(3 * DAY)
    snap.write_text(json.dumps(fafo_snapshot_doc(now=t0 - 3600, gem_wk=34.0, gem_5h=20.0, tp_wk=0.0, tp_5h=0.0)))
    snap.chmod(0o600)
    agy_quota.sync_cache(cache, source_path=snap, now=t0 - 3600)
    snap.write_text(json.dumps(fafo_snapshot_doc(now=t0, gem_wk=36.0, gem_5h=25.0, tp_wk=0.0, tp_5h=0.0)))
    agy_quota.sync_cache(cache, source_path=snap, now=t0)

    loaded = poolguard.read_pool_usage(cfg, t0, str(home))
    assert loaded["agy-gemini"]["weekly"] == pytest.approx(36.0)
    assert loaded["agy-gemini"]["burn_ratio"] > 1.15
    assert loaded["agy-sonnet-3p"]["weekly"] == pytest.approx(0.0)


# -- 4. Live Root Cause #2: Antigravity 3P Claude vs retired Claude Code dispatch -------------------------------------


def test_antigravity_3p_sonnet_not_blocked_by_retired_claude_code_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    """Antigravity swarm add with claude-sonnet-5-5-high must NOT be blocked by retired Claude Code unknown mode."""
    doc = _agents_doc()
    monkeypatch.setattr(safo_hooks, "approval_policy", lambda: ("none", frozenset()))
    monkeypatch.setattr(safo_hooks, "_pace_mode", lambda: "unknown")

    brief = "issue: owner/public#1351\nlocal-llm: n/a - code and implementation work\nImplement feature."
    payload = {
        "hookEventName": "PreToolUse",
        "toolCall": {
            "name": "swarm",
            "args": {"action": "add", "name": "worker-1", "model": "claude-sonnet-5-5-high", "brief": brief},
        },
        "modelName": "gemini-4-neon-high",
    }
    event = agyhook.translate_payload("pre-tool", payload, {})
    assert event is not None and event["tool_name"] == "Agent"
    verdict = safo_hooks.check_dispatch(
        doc,
        event["tool_input"],
        reachable=True,
        client="antigravity-cli",
        data_class="public",
        pace_mode_override="unknown",
    )
    assert "pace-route" not in verdict.rules
    assert safo_hooks.decide(verdict, "block") == "allow"

    # Antigravity 3P Opus MUST STILL be hard-denied (never ungated!).
    opus_payload = {
        "hookEventName": "PreToolUse",
        "toolCall": {
            "name": "swarm",
            "args": {"action": "add", "name": "worker-2", "model": "claude-opus-5-5-high", "brief": brief},
        },
        "modelName": "gemini-4-neon-high",
    }
    opus_event = agyhook.translate_payload("pre-tool", opus_payload, {})
    assert opus_event is not None
    opus_verdict = safo_hooks.check_dispatch(
        doc,
        opus_event["tool_input"],
        reachable=True,
        client="antigravity-cli",
        data_class="public",
        pace_mode_override="unknown",
    )
    assert safo_hooks.decide(opus_verdict, "block") == "deny"
    assert safo_hooks.decide(opus_verdict, "warn") == "deny"

    # Legacy Claude Code client MUST STILL be governed by pace-route on unknown mode!
    legacy_verdict = safo_hooks.check_dispatch(
        doc,
        {"prompt": brief, "model": "claude-sonnet-5-5-high", "subagent_type": "implementer"},
        reachable=True,
        client="claude-code",
        data_class="public",
        pace_mode_override="unknown",
    )
    assert "pace-route" in legacy_verdict.rules
    assert safo_hooks.decide(legacy_verdict, "block") == "deny"


# -- 5. Live Root Cause #3: swarm action="model" mapping for Gemini and 3P Sonnet -------------------------------------


def test_swarm_action_model_maps_concrete_3p_sonnet_and_keeps_opus_denied(monkeypatch: pytest.MonkeyPatch) -> None:
    doc = _agents_doc()
    monkeypatch.setattr(safo_hooks, "approval_policy", lambda: ("none", frozenset()))

    for concrete_model in (
        "claude-sonnet-5-5-high",
        "claude-sonnet-5-5-medium",
        "claude-haiku-4-5",
        "gemini-4-neon-high",
    ):
        payload = {
            "hookEventName": "PreToolUse",
            "toolCall": {"name": "swarm", "args": {"action": "model", "name": "worker-1", "model": concrete_model}},
            "modelName": "gemini-4-neon-high",
        }
        act = antigravity.action(payload, "gemini-4-neon-high")
        assert (act.kind, act.dispatch_model) == ("model_switch", concrete_model)

        translated = agyhook.translate_payload("pre-tool", payload, {})
        assert translated is not None
        assert translated["tool_name"] == "SwarmModel"
        assert translated["tool_input"] == {"model": concrete_model}
        assert safo_hooks.antigravity_model_denial(doc, [concrete_model], ("none", frozenset())) is None

    # Bare symbolic aliases, padded whitespace, unallowlisted IDs, Opus, cyber-tier, and inherit MUST fail closed.
    for forbidden in (
        "sonnet",
        "haiku",
        " claude-sonnet-5-5-high ",
        "claude-sonnet-999-high",
        "opus",
        "claude-opus-5-5-high",
        "inherit",
        "flash",
        "pro",
        "daybreak",
        "fable",
    ):
        bad_payload = {
            "hookEventName": "PreToolUse",
            "toolCall": {"name": "swarm", "args": {"action": "model", "name": "worker-1", "model": forbidden}},
        }
        assert antigravity.action(bad_payload).kind == "unknown", forbidden
        assert safo_hooks.antigravity_model_denial(doc, [forbidden], ("none", frozenset())) is not None, forbidden

    # agents.yaml marking claude-sonnet approval_required=True MUST deny 3P Sonnet model switches.
    gated_agents = agents_dict()
    gated_agents["agents"]["claude-sonnet"]["approval_required"] = True
    gated_doc = parse_agents(gated_agents)
    assert safo_hooks.antigravity_model_denial(gated_doc, ["claude-sonnet-5-5-high"], ("none", frozenset())) is not None

    # Policy-gated 3P Sonnet MUST fail closed!
    monkeypatch.setattr(safo_hooks, "approval_policy", lambda: ("key", frozenset({"claude-sonnet-5-5-high"})))
    gated_payload = {
        "hookEventName": "PreToolUse",
        "toolCall": {
            "name": "swarm",
            "args": {"action": "model", "name": "worker-1", "model": "claude-sonnet-5-5-high"},
        },
    }
    assert antigravity.action(gated_payload).kind == "unknown"
    assert (
        safo_hooks.antigravity_model_denial(
            doc, ["claude-sonnet-5-5-high"], ("key", frozenset({"claude-sonnet-5-5-high"}))
        )
        is not None
    )


# -- 6. Round 1 review regression tests (all 5 findings) --------------------------------------------------------------


def test_r1_01_idle_zero_cannot_clear_active_highwater_lockdown(tmp_path: Path) -> None:
    """An undated 0.0% Antigravity reading must never clear an active unexpired weekly high-water lockdown."""
    from safo import highwater

    state_dir = tmp_path / "safo-state"
    state_dir.mkdir(mode=0o700)
    now = at_elapsed(3 * DAY)

    # Record a 100% weekly lockdown high-water mark for the active cycle ending at RESETS.
    assert highwater.clamp(state_dir, "agy-sonnet-3p", "weekly", 100.0, RESETS, now, captured_at=now - 5) == 100.0

    # Fresh undated 0.0% arrives before RESETS -> MUST stay clamped to 100% lockdown (available=False)!
    clamped = multipool.evaluate_pool_reading(
        "agy-sonnet-3p",
        "antigravity",
        five_hour=multipool.WindowUsage(0.0, None, multipool.FIVE_HOUR_SECONDS, now),
        weekly=multipool.WindowUsage(0.0, None, pace.WEEK_SECONDS, now),
        now=now + 10,
        captured_at=now,
        state_dir=state_dir,
    )
    assert clamped.mode == "lockdown"
    assert clamped.available is False
    assert clamped.weekly is not None and clamped.weekly.used_percent == 100.0

    # Once the previous weekly cycle has genuinely expired (after RESETS), undated 0.0% is accepted as normal.
    after_reset = RESETS + 120.0
    cleared = multipool.evaluate_pool_reading(
        "agy-sonnet-3p",
        "antigravity",
        five_hour=multipool.WindowUsage(0.0, None, multipool.FIVE_HOUR_SECONDS, after_reset),
        weekly=multipool.WindowUsage(0.0, None, pace.WEEK_SECONDS, after_reset),
        now=after_reset + 5,
        captured_at=after_reset,
        state_dir=state_dir,
    )
    assert (cleared.mode, cleared.available) == ("normal", True)

    # Corrupt usage-highwater.json with undated 0.0% MUST fail closed (never silently allow).
    hw_file = state_dir / "usage-highwater.json"
    hw_file.write_text("{corrupt", encoding="utf-8")
    hw_file.chmod(0o600)
    corrupt = multipool.evaluate_pool_reading(
        "agy-sonnet-3p",
        "antigravity",
        five_hour=multipool.WindowUsage(0.0, None, multipool.FIVE_HOUR_SECONDS, now),
        weekly=multipool.WindowUsage(0.0, None, pace.WEEK_SECONDS, now),
        now=now + 10,
        captured_at=now,
        state_dir=state_dir,
    )
    assert (corrupt.mode, corrupt.reason, corrupt.available) == ("unknown", "unreadable-highwater", False)


@pytest.mark.parametrize("cyber_cls", ["security-review", "adversarial-review"])
@pytest.mark.parametrize("author", ["openai", "google", "anthropic"])
def test_r1_02_cyber_tier_never_falls_through_to_non_cyber_antigravity_pool(cyber_cls: str, author: str) -> None:
    """balance_antigravity must refuse all cyber-tier tasks regardless of author_family (including openai)."""
    now = at_elapsed(3 * DAY)
    readings = {
        "agy-gemini": make_reading("agy-gemini", weekly_used=20.0, five_used=10.0, elapsed_s=3 * DAY),
        "agy-sonnet-3p": make_reading("agy-sonnet-3p", weekly_used=10.0, five_used=5.0, elapsed_s=3 * DAY),
    }
    decision, _ = agy_quota.balance_antigravity(cyber_cls, readings, now=now, author_family=author, data_class="public")
    assert (decision.pool, decision.model, decision.mode, decision.reason) == (
        None,
        None,
        "unknown",
        "cyber-tier-requires-cyber-pool",
    )


def test_r1_03_ensure_private_dir_never_fchmods_existing_shared_dir(tmp_path: Path) -> None:
    """An existing 0755 leaf directory must fail closed without mutating its permissions to 0700."""
    now = at_elapsed(2 * DAY)
    snap = tmp_path / "snap.json"
    snap.write_text(json.dumps(fafo_snapshot_doc(now=now)))
    snap.chmod(0o600)

    shared = tmp_path / "shared-home"
    shared.mkdir(mode=0o755)
    shared.chmod(0o755)

    with pytest.raises(agy_quota.AgyQuotaError) as err_cache:
        agy_quota.sync_cache(shared / "antigravity-usage.json", source_path=snap, now=now)
    assert err_cache.value.reason == "untrusted-path"
    assert stat.S_IMODE(shared.stat().st_mode) == 0o755

    with pytest.raises(agy_quota.AgyQuotaError) as err_state:
        agy_quota._save_balancer_state(shared / "agy-balancer-state.json", {"spillover_active": False})
    assert err_state.value.reason == "untrusted-path"
    assert stat.S_IMODE(shared.stat().st_mode) == 0o755


def test_r1_04_read_antigravity_usage_read_only_writes_zero_files(tmp_path: Path) -> None:
    """Read-only read_antigravity_usage probes (state_dir=None or default sync=False) must never touch disk."""
    now = at_elapsed(2 * DAY)
    home = tmp_path / "home"
    fafo_dir = home / ".local" / "state" / "fafo"
    fafo_dir.mkdir(parents=True)
    snap = fafo_dir / "snapshot.json"
    snap.write_text(json.dumps(fafo_snapshot_doc(now=now, gem_wk=35.0, gem_5h=20.0, tp_wk=0.0, tp_5h=0.0)))
    snap.chmod(0o600)
    env = {"HOME": str(home)}

    # state_dir=None -> strictly read-only, writes zero files.
    ro = multipool.read_antigravity_usage(now=now, env=env, state_dir=None)
    assert all(r.reason == "no-cache" for r in ro.values())
    assert not (home / ".cache").exists()
    assert not (home / ".local" / "state" / "safo").exists()

    # Default sync=False -> also writes zero cache/lock files.
    default_read = multipool.read_antigravity_usage(now=now, env=env)
    assert all(r.reason == "no-cache" for r in default_read.values())
    assert not (home / ".cache").exists()

    # Explicit opt-in sync=True refreshes cache from the trusted local FAFO snapshot.
    synced = multipool.read_antigravity_usage(now=now, env=env, sync=True)
    assert synced["agy-gemini"].available is True
    assert (home / ".cache" / "safo" / "antigravity-usage.json").is_file()


def test_r1_05_poolguard_respects_xdg_cache_home_for_antigravity_usage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """poolguard.read_pool_usage and _attach_proactive_burn_ratio must honor XDG_CACHE_HOME consistently."""
    home = tmp_path / "home"
    home.mkdir()
    xdg_cache = tmp_path / "custom-cache"
    snap = tmp_path / "snap.json"
    cache_path = xdg_cache / "safo" / "antigravity-usage.json"
    t0 = at_elapsed(3 * DAY)

    snap.write_text(json.dumps(fafo_snapshot_doc(now=t0 - 3600, gem_wk=34.0, gem_5h=20.0, tp_wk=0.0, tp_5h=0.0)))
    snap.chmod(0o600)
    agy_quota.sync_cache(cache_path, source_path=snap, now=t0 - 3600)
    snap.write_text(json.dumps(fafo_snapshot_doc(now=t0, gem_wk=36.0, gem_5h=25.0, tp_wk=0.0, tp_5h=0.0)))
    agy_quota.sync_cache(cache_path, source_path=snap, now=t0)

    cfg = poolguard.Config()
    # Explicit env with XDG_CACHE_HOME resolves custom cache and attaches burn_ratio.
    loaded_explicit = poolguard.read_pool_usage(cfg, t0, str(home), env={"XDG_CACHE_HOME": str(xdg_cache)})
    assert loaded_explicit["agy-gemini"]["weekly"] == pytest.approx(36.0)
    assert loaded_explicit["agy-gemini"]["burn_ratio"] > 1.15

    # Active process env matching HOME also honors XDG_CACHE_HOME.
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CACHE_HOME", str(xdg_cache))
    loaded_ambient = poolguard.read_pool_usage(cfg, t0, str(home))
    assert loaded_ambient["agy-gemini"]["weekly"] == pytest.approx(36.0)
    assert loaded_ambient["agy-gemini"]["burn_ratio"] > 1.15

    # Different home does NOT inherit ambient XDG_CACHE_HOME.
    other_home = tmp_path / "other-home"
    other_home.mkdir()
    assert poolguard.read_pool_usage(cfg, t0, str(other_home)) == {}


# -- 7. Round 2 review regression tests (both findings) ---------------------------------------------------------------


def test_r2_01_active_highwater_fails_closed_on_out_of_bounds_entry(tmp_path: Path) -> None:
    """Out-of-bounds resets_at in usage-highwater.json MUST fail closed rather than returning normal."""
    state_dir = tmp_path / "safo-state"
    state_dir.mkdir(mode=0o700)
    now = at_elapsed(3 * DAY)
    hw_file = state_dir / "usage-highwater.json"
    hw_file.write_text(
        json.dumps(
            {
                "agy-sonnet-3p:weekly": {
                    "used_pct": 100.0,
                    "resets_at": now + pace.WEEK_SECONDS + 60.0,
                    "updated_at": now - 5.0,
                }
            }
        ),
        encoding="utf-8",
    )
    hw_file.chmod(0o600)

    out_of_bounds = multipool.evaluate_pool_reading(
        "agy-sonnet-3p",
        "antigravity",
        five_hour=multipool.WindowUsage(0.0, None, multipool.FIVE_HOUR_SECONDS, now),
        weekly=multipool.WindowUsage(0.0, None, pace.WEEK_SECONDS, now),
        now=now + 10.0,
        captured_at=now,
        state_dir=state_dir,
    )
    assert (out_of_bounds.mode, out_of_bounds.reason, out_of_bounds.available) == (
        "unknown",
        "unreadable-highwater",
        False,
    )


def test_r2_02_default_read_antigravity_usage_with_existing_cache_does_not_write_highwater(tmp_path: Path) -> None:
    """Default read_antigravity_usage(sync=False) on an existing dated cache must create zero state files."""
    now = at_elapsed(2 * DAY)
    home = tmp_path / "home"
    cache = home / ".cache" / "safo" / "antigravity-usage.json"
    snap = tmp_path / "snap.json"
    snap.write_text(
        json.dumps(fafo_snapshot_doc(now=now, gem_wk=35.0, gem_5h=20.0, tp_wk=10.0, tp_5h=5.0, tp_resets_at=RESETS))
    )
    snap.chmod(0o600)
    agy_quota.sync_cache(cache, source_path=snap, now=now)

    state_root = home / ".local" / "state" / "safo"
    assert not state_root.exists()

    readings = multipool.read_antigravity_usage(now=now, env={"HOME": str(home)})
    assert readings["agy-gemini"].available is True
    assert readings["agy-gemini"].weekly is not None and readings["agy-gemini"].weekly.used_percent == pytest.approx(
        35.0
    )
    assert not state_root.exists()

    # Passing persist=True explicitly DOES persist usage-highwater.json.
    multipool.read_antigravity_usage(now=now, env={"HOME": str(home)}, persist=True)
    assert (state_root / "usage-highwater.json").is_file()


@pytest.mark.parametrize(("used", "elapsed", "active"), [(40, 5, 0), (30, 2, 0), (25, 5, 1)])
def test_direct_3p_admission(used: int, elapsed: int, active: int) -> None:
    readings = {
        "agy-gemini": make_reading("agy-gemini", weekly_used=90, five_used=96, elapsed_s=elapsed * DAY),
        "agy-sonnet-3p": make_reading("agy-sonnet-3p", weekly_used=used, elapsed_s=elapsed * DAY),
    }
    decision, _ = agy_quota.balance_antigravity(
        "implementer", readings, now=at_elapsed(elapsed * DAY), data_class="public", active_3p=active
    )
    assert decision.pool is None
    assert decision.diagnostics["sonnet_3p"]["healthy"] is False


def test_cli_ordinary_overflow_order(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    from safo import router_activity

    now = at_elapsed(3 * DAY)
    readings = {
        "agy-gemini": make_reading("agy-gemini", weekly_used=95, five_used=96),
        "agy-sonnet-3p": make_reading("agy-sonnet-3p", weekly_used=3),
    }
    workers = dict.fromkeys(poolguard.WORKER_POOLS, poolguard.READY)
    monkeypatch.setattr(router_activity, "active_3p", lambda: 0)
    monkeypatch.setattr(poolguard, "pool_readiness", lambda *args: workers)
    monkeypatch.setattr(multipool, "read_antigravity_usage", lambda *a, **kw: readings)
    monkeypatch.setattr(multipool, "read_codex_usage", lambda *a, **kw: make_reading("codex-general", weekly_used=10))
    monkeypatch.setattr(multipool, "read_kimi_usage", lambda *a, **kw: make_reading("kimi", weekly_used=10))
    monkeypatch.setattr(agy_quota, "read_cache_history", lambda path: {})
    args = ["--balance", "--task-class", "implementer", "--no-state", "--json", "--allow-kimi", "--data-class"]

    def choose(classification: str) -> dict[str, Any]:
        assert pace.run([*args, classification], now=now) == 0
        return dict(json.loads(capsys.readouterr().out))

    assert choose("public")["pool"] == "codex-general"
    workers["codex-general"] = poolguard.DISABLED
    kimi = choose("public")
    assert kimi["pool"] == "kimi" and kimi["lease_required"] is True
    assert choose("internal")["model"] == "claude-sonnet-5-5-medium"
    assert choose("private")["pool"] is None


@pytest.mark.parametrize(
    ("script", "expected", "slots"),
    [
        ("parallel([agent('a'), invoke_subagent('b')])", "", 2),
        ("agent('a'); invoke_subagent('b'); swarm('c')", "3p concurrency limit", 0),
        ("agent('a'); agent('b', model='gemini-2.5-flash')", "", 1),
        ("for item in items: agent(item)", "statically", 0),
        ("parallel([agent(item) for item in items])", "statically", 0),
        ("def run(): agent('a')\nrun(); run()", "statically", 0),
        ("parallel(jobs)", "statically", 0),
        ("parallel([agent('a')] * workers)", "statically", 0),
        ("agent('a', model='claude-sonnet-5-5-medium'); agent('b')", "", 2),
        ("swarm(n=workers)", "statically", 0),
    ],
)
def test_workflow_3p_reservations(
    script: str, expected: str, slots: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from safo import router, router_activity, router_guard, router_telemetry

    reading = make_reading("agy-sonnet-3p", weekly_used=3)
    monkeypatch.setattr(multipool, "read_antigravity_usage", lambda *_a, **_kw: {"agy-sonnet-3p": reading})
    monkeypatch.setattr(router, "settings", lambda: {"max_concurrent_3p": 2})
    monkeypatch.setattr(router_activity, "_folder", lambda: tmp_path)
    monkeypatch.setattr(router_telemetry, "record", lambda **kwargs: None)
    monkeypatch.setattr(safo_hooks, "approval_policy", lambda: ("none", frozenset()))
    payload = {
        "hookEventName": "PreToolUse",
        "modelName": "claude-sonnet-5-5-medium",
        "toolCall": {"name": "run_workflow", "args": {"Script": script, "Description": "Dispatch children"}},
    }
    denial = router_guard.admit(payload, {})
    assert expected in denial if expected else denial == ""
    assert router_activity.active_3p() == slots


def test_workflow_script_path_counts_implicit_children(monkeypatch: pytest.MonkeyPatch) -> None:
    from safo import router_guard

    sources = iter(["agent('a'); agent('b')"])
    monkeypatch.setattr(antigravity, "_read_script_path", lambda path: next(sources))
    monkeypatch.setattr(safo_hooks, "approval_policy", lambda: ("none", frozenset()))
    args = {"ScriptPath": "/workflow.py", "Description": "Dispatch children"}
    payload = {"hookEventName": "PreToolUse", "toolCall": {"name": "run_workflow", "args": args}}
    host = "claude-sonnet-5-5-medium"
    act = antigravity.action(payload, host)
    models = router_guard._models(act, args, host, workflow=True)
    assert models is not None and sum(map(router_guard.third_party, models)) == 2
