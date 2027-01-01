# SPDX-License-Identifier: Apache-2.0
"""Bridge between `poolguard` and `router.third_party_denial` for 3P Sonnet eligibility (#1395).

Zero network calls, zero subprocesses, and zero top-level process/network imports so `poolguard` keeps its
import-isolation and read-only guarantees.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

WEEK_SECONDS = 7 * 86_400
LOCKDOWN_PCT = 95.0
CAP_PCT = 100.0
MAX_SKEW_S = 300.0
_DEFAULT_SETTINGS: Mapping[str, Any] = {"third_party_weekly_pct": 40, "max_concurrent_3p": 2}
_FAIL_CLOSED_SETTINGS: Mapping[str, Any] = {"third_party_weekly_pct": 0, "max_concurrent_3p": 0}


def sonnet_reset_seconds(raw: Mapping[str, Any], now: float, *, captured_at: float | None = None) -> float | None:
    """Match agy_quota._extract_resets_at precedence (resets_at > reset_time > resets_in_s) for Sonnet."""
    from datetime import datetime

    from safo import bounded

    if raw.get("resets_at") is not None:
        ts = bounded.number(raw["resets_at"])
        return None if ts is None else ts - now
    if raw.get("reset_time") is not None:
        iso = raw["reset_time"]
        if isinstance(iso, str) and len(iso) <= 40:
            try:
                parsed = datetime.fromisoformat(iso)
                if parsed.tzinfo is not None:
                    return parsed.timestamp() - now
            except (ValueError, OverflowError, OSError):
                return None
        return None
    if raw.get("resets_in_s") is not None:
        if captured_at is None:
            return None
        delta = bounded.number(raw["resets_in_s"])
        if delta is None:
            return None
        return captured_at + delta - now
    return None


def stale_full_five_hour(
    raw: object, container: Mapping[str, Any], now: float, limit: int, mtime: float | None
) -> bool:
    """True when a stale unexpired 5h bucket is at 100%, matching multipool.evaluate_pool_reading's lower bound."""
    from datetime import datetime

    from safo import bounded, highwater

    if isinstance(raw, Mapping):
        pct: float | None = None
        for key in ("used_pct", "used_percent"):
            if key in raw:
                pct = _finite_pct(raw[key])
                break
        if pct is None and "remaining_fraction" in raw:
            rem = raw["remaining_fraction"]
            if not isinstance(rem, bool) and isinstance(rem, int | float) and math.isfinite(rem) and 0.0 <= rem <= 1.0:
                pct = round((1.0 - float(rem)) * 100.0, 2)
        as_of = highwater.first_timestamp(
            raw.get("captured_at"), container.get("captured_at"), raw.get("as_of"), container.get("as_of")
        )
        stale_flag = raw["stale"] if "stale" in raw else container.get("stale")
    else:
        pct = _finite_pct(raw)
        as_of = highwater.first_timestamp(container.get("captured_at"), container.get("as_of"))
        stale_flag = container.get("stale")

    if pct is None or pct < CAP_PCT:
        return False
    captured = bounded.number(as_of)
    stamp = mtime if as_of is None else captured
    if stamp is None or stamp > now + MAX_SKEW_S:
        return False
    if not (stale_flag or now - stamp > limit):
        return False
    if isinstance(raw, Mapping):
        resets_at = bounded.number(raw.get("resets_at"))
        if resets_at is None and isinstance(raw.get("reset_time"), str) and len(raw["reset_time"]) <= 40:
            try:
                parsed = datetime.fromisoformat(raw["reset_time"])
                if parsed.tzinfo is not None:
                    resets_at = parsed.timestamp()
            except (ValueError, OverflowError, OSError):
                resets_at = None
        if resets_at is None and raw.get("resets_in_s") is not None:
            delta = bounded.number(raw.get("resets_in_s"))
            if delta is not None:
                resets_at = stamp + delta
        if resets_at is not None and now >= resets_at:
            return False
    return True


@dataclass(frozen=True)
class ThirdPartyContext:
    settings: Mapping[str, Any]
    active: int


def default_context() -> ThirdPartyContext:
    """Built-in router defaults for pure unit tests without a home directory."""
    return ThirdPartyContext(settings=_DEFAULT_SETTINGS, active=0)


def load_context(home: str) -> ThirdPartyContext:
    """Load trusted router settings and active 3P worker count for `home`, failing closed on errors."""
    from safo import router, router_activity
    from safo.errors import ConfigError

    try:
        cfg = router.settings(home)
    except (ConfigError, KeyError, OSError, TypeError, ValueError, OverflowError):
        return ThirdPartyContext(settings=_FAIL_CLOSED_SETTINGS, active=-1)
    active = router_activity.active_3p(home=home)
    return ThirdPartyContext(settings=cfg, active=active)


def _finite_pct(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    val = float(value)
    return val if math.isfinite(val) and 0.0 <= val <= 100.0 else None


def sonnet_denial(window: Mapping[str, float] | None, ctx: ThirdPartyContext | None = None) -> str:
    """Return `router.third_party_denial` reason for `agy-sonnet-3p`, or `""` when eligible."""
    from safo import multipool, router

    resolved = default_context() if ctx is None else ctx
    used = None if window is None else _finite_pct(window.get("weekly"))
    if window is None or used is None:
        reading = multipool.PoolReading(
            pool="agy-sonnet-3p",
            provider="antigravity",
            family="anthropic",
            mode="unknown",
            reason="unavailable",
            available=False,
        )
        return router.third_party_denial(reading, resolved.active, resolved.settings)

    five_hour = _finite_pct(window.get("five_hour"))
    locked = used >= LOCKDOWN_PCT or (five_hour is not None and five_hour >= LOCKDOWN_PCT)
    weekly_elapsed: float | None = None
    weekly_pace: float | None = None
    if "resets_in_s" in window:
        raw_rem = window["resets_in_s"]
        if (
            not isinstance(raw_rem, bool)
            and isinstance(raw_rem, int | float)
            and math.isfinite(raw_rem)
            and 0.0 < raw_rem <= WEEK_SECONDS
        ):
            weekly_elapsed = min(max((WEEK_SECONDS - float(raw_rem)) / WEEK_SECONDS * 100.0, 0.0), 100.0)
    elif used == 0.0:
        # Match multipool.evaluate_pool_reading idle_antigravity_zero: undated 0% has 0.0 pace.
        weekly_pace = 0.0

    reading = multipool.PoolReading(
        pool="agy-sonnet-3p",
        provider="antigravity",
        family="anthropic",
        mode="lockdown" if locked else "normal",
        reason="lockdown" if locked else "ok",
        weekly=multipool.WindowUsage(used_percent=used, resets_at=None, window_seconds=WEEK_SECONDS, captured_at=0.0),
        five_hour=(
            None
            if five_hour is None
            else multipool.WindowUsage(used_percent=five_hour, resets_at=None, window_seconds=5 * 3600, captured_at=0.0)
        ),
        weekly_elapsed=weekly_elapsed,
        weekly_pace=weekly_pace,
        available=not locked,
    )
    return router.third_party_denial(reading, resolved.active, resolved.settings)
