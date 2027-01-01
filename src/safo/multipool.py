# SPDX-License-Identifier: Apache-2.0
"""Provider-qualified usage readers and multi-pool 5h/weekly quota balancer (#1105).

Reads local usage caches and bounded rollout tails without touching the network:

* Claude (`claude-code`, family `anthropic`): `~/.cache/safo/claude-usage.json`.
* Codex (`codex-general`, family `openai`): reads a dedicated prompt-free strict-0600
  quota cache JSON file (`--codex-cache`) when configured, avoiding rollout files
  entirely. Otherwise falls back to a bounded <= 64 KiB tail-read (`O_NOFOLLOW`,
  `O_NONBLOCK`, regular user-owned non-writable file) of the newest rollout JSONL under
  `codex_home/sessions`; bounded tail bytes are scanned in memory for allowlisted
  rate-limit keys and record timestamps only, buffers and parsed dicts are cleared and
  released promptly (standard Python release, not cryptographic zeroization), and no
  prompt text is ever extracted, stored, logged, or emitted.
* Antigravity (`agy-gemini` family `google`, and `agy-sonnet-3p` family `anthropic`):
  strict 0600 JSON cache file (`~/.cache/safo/antigravity-usage.json`) or pure JSON parser
  for `agy usage --json` output, producing two independent pools (`gemini_5h` /
  `gemini_weekly` and `3p_5h` / `3p_weekly`).

Never fabricates 0% usage on missing, corrupt, untrusted, oversize, rolled-over, or stale
input: reports `unknown` or `stale-lower-bound` with an explicit fixed reason word.
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import json
import math
import os
import re
import stat
import sys
import time
import weakref
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime
from functools import wraps
from pathlib import Path
from typing import Any

from safo import bounded, highwater, output, pace, poolguard, router, router_activity, trust
from safo.cyber_tier import may_use_cyber_tier
from safo.errors import ConfigError

# Re-export unified class marker helpers so callers can import from either pace or multipool.
VALID_CLASSES = pace.VALID_CLASSES
VALID_CLASSES_HINT = pace.VALID_CLASSES_HINT
ClassMarkerError = pace.ClassMarkerError
parse_class_marker = pace.parse_class_marker

FIVE_HOUR_SECONDS = 5 * 3600
FIVE_HOUR_HOT_PCT = 85.0
MAX_WINDOW_MINUTES = 60 * 24 * 366
MAX_RESET_HORIZON_S = 30 * 86400.0

CODEX_TAIL_BYTES = 64 * 1024
CODEX_MAX_LINE_BYTES = 64 * 1024
CODEX_MAX_JSON_DEPTH = 12
CODEX_MAX_WALK_ENTRIES = 20_000
CODEX_MAX_WALK_DEPTH = 5
CODEX_MAX_ROLLOUTS = 32

AGY_MAX_BYTES = 256 * 1024
AGY_MAX_JSON_DEPTH = 16
AGY_MAX_GROUPS = 16
AGY_MAX_BUCKETS = 32
_MAX_SAFE_INT = 10**20

_ROLLOUT_NAME = re.compile(r"rollout-[A-Za-z0-9._-]{1,200}\.jsonl")
_DIGITS_NAME = re.compile(r"[0-9]{1,6}")
_ISO_TS = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})"
)
_RATE_LIMITS_MARK = b'"rate_limits"'

_O_DIR = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_DIR_FLAGS = os.O_RDONLY | _O_DIR | _O_NOFOLLOW | _O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
_GROUP_OR_OTHER_WRITE = stat.S_IWGRP | stat.S_IWOTH


@dataclass(frozen=True)
class PoolSpec:
    name: str
    family: str
    allows_network: bool
    public_only: bool = False
    cyber_only: bool = False
    opt_in_only: bool = False


POOL_SPECS: Mapping[str, PoolSpec] = {
    "llm-local": PoolSpec("llm-local", "local", allows_network=False),
    "agy-gemini": PoolSpec("agy-gemini", "google", allows_network=True),
    "agy-sonnet-3p": PoolSpec("agy-sonnet-3p", "anthropic", allows_network=True),
    "codex-general": PoolSpec("codex-general", "openai", allows_network=False),
    "claude-code": PoolSpec("claude-code", "anthropic", allows_network=True),
    "kimi": PoolSpec("kimi", "moonshot", allows_network=False, public_only=True, opt_in_only=True),
    "codex-cyber": PoolSpec("codex-cyber", "openai", allows_network=False, cyber_only=True),
}
POOLS: tuple[str, ...] = tuple(POOL_SPECS)
POOL_FAMILIES: Mapping[str, str] = {name: spec.family for name, spec in POOL_SPECS.items()}
VALID_FAMILIES: frozenset[str] = frozenset(POOL_FAMILIES.values())
VALID_DATA_CLASSES: frozenset[str] = frozenset({"public", "private", "internal", "sensitive"})
NETWORK_CLASSES: frozenset[str] = frozenset({"implementer-network", "live-host", "web-read"})
_GENERAL_POOL_ORDER: tuple[str, ...] = (
    *poolguard.WORKER_POOLS,
    "kimi",
    "llm-local",
)


@dataclass(frozen=True)
class WindowUsage:
    used_percent: float
    resets_at: float | None
    window_seconds: int
    captured_at: float
    inferred_time: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "used_percent": self.used_percent,
            "resets_at": self.resets_at,
            "window_seconds": self.window_seconds,
            "captured_at": self.captured_at,
        }


@dataclass(frozen=True)
class PoolReading:
    pool: str
    provider: str
    family: str
    mode: str
    reason: str
    five_hour: WindowUsage | None = None
    weekly: WindowUsage | None = None
    weekly_pace: float | None = None
    weekly_elapsed: float | None = None
    age: float | None = None
    available: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "pool": self.pool,
            "provider": self.provider,
            "family": self.family,
            "mode": self.mode,
            "reason": self.reason,
            "five_hour": None if self.five_hour is None else self.five_hour.to_dict(),
            "weekly": None if self.weekly is None else self.weekly.to_dict(),
            "weekly_pace": self.weekly_pace,
            "weekly_elapsed": self.weekly_elapsed,
            "age": self.age,
            "available": self.available,
        }


_SUBQ_REASON = "subq-eligible-pending-approval"


@dataclass(frozen=True)
class BalanceDecision:
    pool: str | None
    family: str | None
    task_class: str
    reason: str
    mode: str
    candidates: tuple[str, ...] = ()
    skipped: tuple[tuple[str, str], ...] = ()

    @property
    def subq_eligible(self) -> bool:
        return verify_subq_decision(self)

    def to_dict(self) -> dict[str, Any]:
        return {
            "pool": self.pool,
            "family": self.family,
            "task_class": self.task_class,
            "reason": self.reason,
            "mode": self.mode,
            "candidates": list(self.candidates),
            "skipped": dict(self.skipped),
        }


class _StrictJsonError(ValueError):
    """Fixed-reason strict JSON parse failure."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class _FileReadError(OSError):
    """Fixed-reason local file read failure."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _euid() -> int:
    return os.geteuid()


def _close_fd(fd: int) -> None:
    with contextlib.suppress(OSError):
        os.close(fd)


def _exact_num(value: object) -> float | None:
    """Exact int or float (never bool, never subclass, never non-finite, never huge int)."""
    if type(value) is int and isinstance(value, int):
        return float(value) if -(2**53) < value < 2**53 else None
    if type(value) is float and isinstance(value, float):
        return value if math.isfinite(value) else None
    return None


def _too_deep(data: bytes, max_depth: int) -> bool:
    """Iterative JSON nesting check before parsing; ignores brackets inside strings."""
    depth = 0
    in_str = False
    esc = False
    for byte in data:
        if in_str:
            if esc:
                esc = False
            elif byte == 0x5C:
                esc = True
            elif byte == 0x22:
                in_str = False
        elif byte == 0x22:
            in_str = True
        elif byte in (0x5B, 0x7B):
            depth += 1
            if depth > max_depth:
                return True
        elif byte in (0x5D, 0x7D):
            depth -= 1
    return False


def _validate_json_numbers(root: object) -> None:
    """Reject non-finite floats (such as 1e400) and absurdly large integers anywhere in a parsed JSON tree."""
    stack: list[object] = [root]
    while stack:
        item = stack.pop()
        t = type(item)
        if t is float:
            if not math.isfinite(item):  # type: ignore[arg-type]
                raise ValueError("non-finite float")
        elif t is int:
            if abs(item) >= _MAX_SAFE_INT:  # type: ignore[arg-type]
                raise ValueError("integer exceeds digit limit")
        elif t is dict:
            stack.extend(item.values())  # type: ignore[attr-defined]
        elif t is list:
            stack.extend(item)  # type: ignore[arg-type]


def _parse_strict_json(data: bytes, *, max_bytes: int, max_depth: int) -> object:
    if len(data) > max_bytes:
        raise _StrictJsonError("too-large")
    if _too_deep(data, max_depth):
        raise _StrictJsonError("unreadable")
    try:
        doc = bounded.loads(data, limit=max_bytes)
        _validate_json_numbers(doc)
        return doc
    except (UnicodeError, ValueError, RecursionError):
        raise _StrictJsonError("unreadable") from None


def _parse_iso_timestamp(value: object) -> float | None:
    if type(value) is not str or len(value) > 40 or _ISO_TS.fullmatch(value) is None:
        return None
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    ts = dt.timestamp()
    return ts if math.isfinite(ts) and ts > 0.0 else None


def _unknown_reading(pool: str, provider: str, reason: str, *, age: float | None = None) -> PoolReading:
    return PoolReading(
        pool=pool,
        provider=provider,
        family=POOL_FAMILIES[pool],
        mode="unknown",
        reason=reason,
        age=age,
        available=False,
    )


def _active_highwater(directory: Path, pool: str, label: str, now: float) -> tuple[float, float] | None:
    """Return active unexpired (used_pct, resets_at) from usage-highwater.json, or None when absent/expired/zero.

    Raises ValueError on any present entry that is malformed or out of bounds so undated 0.0% readings fail closed.
    """
    with contextlib.ExitStack() as stack:
        try:
            parent = highwater._directory(stack, directory, False)
        except FileNotFoundError:
            return None
        data, _, _ = highwater._load(parent, now=now)
    key = f"{pool}:{label}"
    if key not in data:
        return None
    row = data[key]
    if not isinstance(row, Mapping):
        raise ValueError("invalid highwater entry")
    used = bounded.number(row.get("used_pct"))
    reset = bounded.number(row.get("resets_at"))
    max_span = pace.WEEK_SECONDS if label == "weekly" else FIVE_HOUR_SECONDS
    if used is None or reset is None or not 0.0 <= used <= 100.0 or reset - now > max_span:
        raise ValueError("invalid highwater entry")
    if reset <= now or used == 0.0:
        return None
    return used, reset


def _clamp_window(
    directory: Path, pool: str, label: str, window: WindowUsage, now: float, *, persist: bool = True
) -> WindowUsage:
    captured = None if window.inferred_time else window.captured_at
    if persist:
        used = highwater.clamp(directory, pool, label, window.used_percent, window.resets_at, now, captured_at=captured)
    else:
        used = highwater.clamp(
            directory, pool, label, window.used_percent, window.resets_at, now, persist=False, captured_at=captured
        )
    return replace(window, used_percent=used)


def evaluate_pool_reading(
    pool: str,
    provider: str,
    *,
    five_hour: WindowUsage | None,
    weekly: WindowUsage | None,
    now: float,
    captured_at: float | None = None,
    extra_full: bool = False,
    state_dir: Path | None = None,
    persist: bool = True,
) -> PoolReading:
    """Compute a PoolReading (mode, weekly pace, staleness) from validated 5h/weekly windows."""
    if not math.isfinite(now):
        return _unknown_reading(pool, provider, "bad-field")
    if weekly is None:
        return _unknown_reading(pool, provider, "no-weekly-row")

    stamp = weekly.captured_at if captured_at is None else captured_at
    if not math.isfinite(stamp):
        return _unknown_reading(pool, provider, "bad-field")
    age = now - stamp
    if age < -pace.FUTURE_SKEW_SECONDS:
        return _unknown_reading(pool, provider, "captured-in-future")

    if not 0.0 <= weekly.used_percent <= pace.CAP_PCT:
        return _unknown_reading(pool, provider, "used-out-of-range", age=max(age, 0.0))
    if five_hour is not None and not 0.0 <= five_hour.used_percent <= pace.CAP_PCT:
        return _unknown_reading(pool, provider, "used-out-of-range", age=max(age, 0.0))

    resets = weekly.resets_at
    idle_antigravity_zero = provider == "antigravity" and resets is None and weekly.used_percent == 0.0
    if not idle_antigravity_zero:
        if resets is None or not math.isfinite(resets):
            return _unknown_reading(pool, provider, "bad-field", age=max(age, 0.0))
        if now >= resets:
            return _unknown_reading(pool, provider, "rolled-over", age=max(age, 0.0))
        if resets - now > pace.WEEK_SECONDS:
            return _unknown_reading(pool, provider, "resets-too-far", age=max(age, 0.0))

    # Validate 5h window expiry and independent freshness. Drop expired, future, or stale 5h rows so they are never
    # treated as confirmed cool; a stale unexpired 100% 5h row still enforces lockdown via the lower-bound rule.
    active_5h = five_hour
    if active_5h is not None:
        if not math.isfinite(active_5h.captured_at):
            active_5h = None
        else:
            five_age = now - active_5h.captured_at
            five_expired = active_5h.resets_at is not None and now >= active_5h.resets_at
            if five_expired or five_age < -pace.FUTURE_SKEW_SECONDS:
                active_5h = None
            elif five_age > pace.STALE_SECONDS:
                if active_5h.used_percent >= pace.CAP_PCT:
                    extra_full = True
                active_5h = None

    clamped_age = max(age, 0.0)
    stale = age > pace.STALE_SECONDS
    # File readers opt in after validation. Pure parsers and stale snapshots never update history.
    if state_dir is not None and not stale:
        if resets is not None:
            weekly = _clamp_window(state_dir, pool, "weekly", weekly, now, persist=persist)
        elif idle_antigravity_zero:
            # An undated 0.0% reading carries no cycle-reset proof and must never clear an active high-water mark.
            try:
                hw = _active_highwater(state_dir, pool, "weekly", now)
            except (ConfigError, OSError, ValueError):
                return _unknown_reading(pool, provider, "unreadable-highwater", age=clamped_age)
            if hw is not None:
                hw_used, hw_reset = hw
                weekly = replace(weekly, used_percent=hw_used, resets_at=hw_reset)
                resets = hw_reset
        if active_5h is not None:
            if active_5h.resets_at is not None:
                active_5h = _clamp_window(state_dir, pool, "five_hour", active_5h, now, persist=persist)
            elif provider == "antigravity" and active_5h.used_percent == 0.0:
                try:
                    hw_5h = _active_highwater(state_dir, pool, "five_hour", now)
                except (ConfigError, OSError, ValueError):
                    return _unknown_reading(pool, provider, "unreadable-highwater", age=clamped_age)
                if hw_5h is not None:
                    active_5h = replace(active_5h, used_percent=hw_5h[0], resets_at=hw_5h[1])
    if resets is None:
        elapsed = 0.0
        weekly_pace = 0.0
    else:
        elapsed = min(max(100.0 * (now - (resets - pace.WEEK_SECONDS)) / pace.WEEK_SECONDS, 0.0), 100.0)
        weekly_pace = round(weekly.used_percent / max(elapsed, pace.ELAPSED_FLOOR_PCT), 9)
    any_full = (
        extra_full
        or weekly.used_percent >= pace.CAP_PCT
        or (active_5h is not None and active_5h.used_percent >= pace.CAP_PCT)
    )
    raw = pace._raw_mode(weekly_pace, weekly.used_percent, elapsed, any_full)

    if stale:
        if pace.LADDER.index(raw) >= pace.LADDER.index("shift"):
            # Keep stale-lower-bound mode/reason for diagnostics, but never assign new work to stale pools.
            return PoolReading(
                pool=pool,
                provider=provider,
                family=POOL_FAMILIES[pool],
                mode=raw,
                reason=pace.STALE_LOWER_BOUND,
                five_hour=active_5h,
                weekly=weekly,
                weekly_pace=weekly_pace,
                weekly_elapsed=elapsed,
                age=clamped_age,
                available=False,
            )
        return _unknown_reading(pool, provider, "stale", age=clamped_age)

    return PoolReading(
        pool=pool,
        provider=provider,
        family=POOL_FAMILIES[pool],
        mode=raw,
        reason="ok",
        five_hour=active_5h,
        weekly=weekly,
        weekly_pace=weekly_pace,
        weekly_elapsed=elapsed,
        age=clamped_age,
        available=(raw != "lockdown"),
    )


def pool_reading_to_decision(reading: PoolReading) -> pace.Decision:
    """Convert a PoolReading to a `pace.Decision`."""
    return pace.Decision(
        mode=reading.mode,
        reason=reading.reason,
        pace=reading.weekly_pace,
        used=None if reading.weekly is None else reading.weekly.used_percent,
        elapsed=reading.weekly_elapsed,
        age=reading.age,
    )


# -- Claude usage reader ----------------------------------------------------------------------------------------------


def _pick_claude_window(
    rows: Sequence[Mapping[str, Any]], labels: frozenset[str], doc_captured: float | None, window_seconds: int
) -> tuple[WindowUsage | None, bool]:
    """Return (newest valid WindowUsage for `labels`, saw_matching_label)."""
    matched: list[WindowUsage] = []
    saw = False
    for raw in rows:
        label = raw.get("label")
        if type(label) is not str or label not in labels:
            continue
        saw = True
        captured, evidence = highwater.window_times(raw.get("captured_at"), doc_captured)
        used = _exact_num(raw.get("used_percent"))
        resets = _exact_num(raw.get("resets_at"))
        if captured is None or used is None or resets is None:
            continue
        matched.append(
            WindowUsage(
                used_percent=used,
                resets_at=resets,
                window_seconds=window_seconds,
                captured_at=captured,
                inferred_time=evidence is None,
            )
        )
    if not matched:
        return None, saw
    return max(matched, key=lambda item: item.captured_at), saw


def _parse_windows_doc(
    data: object, now: float, *, pool: str, provider: str, state_dir: Path | None = None
) -> PoolReading:
    """Parse a `{captured_at, windows: [{label, used_percent, resets_at}]}` JSON object into a PoolReading."""
    if type(data) is not dict:
        return _unknown_reading(pool, provider, "no-weekly-row")
    raw_windows = data.get("windows")
    if type(raw_windows) is not list:
        return _unknown_reading(pool, provider, "no-weekly-row")
    rows = [w for w in raw_windows if type(w) is dict]
    doc_captured = bounded.number(data.get("captured_at"))

    weekly, saw_weekly = _pick_claude_window(rows, frozenset({"wk", "weekly"}), doc_captured, pace.WEEK_SECONDS)
    if weekly is None:
        return _unknown_reading(pool, provider, "bad-field" if saw_weekly else "no-weekly-row")
    five_hour, saw_5h = _pick_claude_window(
        rows, frozenset({"5h", "5hr", "five_hour"}), doc_captured, FIVE_HOUR_SECONDS
    )
    if saw_5h and five_hour is None:
        return _unknown_reading(pool, provider, "bad-field")

    # Preserve pace.py's rule that ANY other window at >= 100% triggers lockdown regardless of 5h row presence.
    # 5h rows are validated for expiry and freshness inside evaluate_pool_reading.
    five_labels = frozenset({"5h", "5hr", "five_hour"})
    extra_full = False
    for row in rows:
        used_other = _exact_num(row.get("used_percent"))
        if used_other is not None:
            if not 0.0 <= used_other <= pace.CAP_PCT:
                return _unknown_reading(pool, provider, "used-out-of-range")
            label = row.get("label")
            if used_other >= pace.CAP_PCT and (type(label) is not str or label not in five_labels):
                extra_full = True

    return evaluate_pool_reading(
        pool,
        provider,
        five_hour=five_hour,
        weekly=weekly,
        now=now,
        captured_at=weekly.captured_at,
        extra_full=extra_full,
        state_dir=state_dir,
    )


def parse_claude_usage(data: object, now: float) -> PoolReading:
    """Pure parser for `~/.cache/safo/claude-usage.json` into a `claude-code` PoolReading."""
    return _parse_windows_doc(data, now, pool="claude-code", provider="claude")


def read_claude_usage(
    cache: Path | None = None,
    *,
    now: float | None = None,
    env: Mapping[str, str] | None = None,
) -> PoolReading:
    """Read `~/.cache/safo/claude-usage.json` under the strict trust policy."""
    clock = time.time() if now is None else now
    target = cache if cache is not None else pace.default_cache_path(env)
    data, why = pace.read_json_reason(target)
    if why is not None:
        return _unknown_reading("claude-code", "claude", why)
    return _parse_windows_doc(
        data, clock, pool="claude-code", provider="claude", state_dir=pace.default_state_path(env).parent
    )


# -- Codex bounded rollout reader -------------------------------------------------------------------------------------


def default_codex_home(env: Mapping[str, str] | None = None) -> Path:
    values = os.environ if env is None else env
    given = values.get("CODEX_HOME", "")
    home = Path(values.get("HOME", str(Path.home())))
    return Path(given) if given and Path(given).is_absolute() else home / ".codex"


def _extract_codex_window(raw: object, fallback: object) -> tuple[str, WindowUsage] | None:
    if type(raw) is not dict:
        return None
    captured_at = _parse_record_timestamp(highwater.first_timestamp(raw.get("captured_at"), fallback))
    if captured_at is None:
        return None
    mins = raw.get("window_minutes")
    used = _exact_num(raw.get("used_percent"))
    resets = _exact_num(raw.get("resets_at"))
    if type(mins) is not int or not 0 < mins <= MAX_WINDOW_MINUTES or used is None:
        return None
    if mins == 300:
        key = "5h"
    elif mins == 10080:
        key = "weekly"
    else:
        return None
    return key, WindowUsage(
        used_percent=used,
        resets_at=resets,
        window_seconds=mins * 60,
        captured_at=captured_at,
    )


def _parse_record_timestamp(value: object) -> float | None:
    ts = _parse_iso_timestamp(value)
    if ts is not None:
        return ts
    num = _exact_num(value)
    return num if num is not None and num > 0.0 else None


def parse_codex_rollout_tail(
    data: bytes,
    now: float,
    *,
    partial_first: bool,
) -> tuple[WindowUsage | None, WindowUsage | None, float] | None:
    """Parse the newest usable rate-limit record from bounded rollout tail bytes.

    Walks lines from the end backwards. Only lines containing `"rate_limits"` under the
    size and depth caps are parsed; parsed dicts are cleared immediately after extracting
    allowlisted rate-limit fields. The most specific provider capture takes priority.
    Only undated observations use the record timestamp, never file mtime.
    """
    if len(data) > CODEX_TAIL_BYTES:
        return None
    lines = data.split(b"\n")
    if partial_first and lines:
        lines = lines[1:]
    for raw in reversed(lines):
        if _RATE_LIMITS_MARK not in raw or len(raw) > CODEX_MAX_LINE_BYTES:
            continue
        try:
            doc = _parse_strict_json(raw, max_bytes=CODEX_MAX_LINE_BYTES, max_depth=CODEX_MAX_JSON_DEPTH)
        except _StrictJsonError:
            continue
        if type(doc) is not dict:
            del doc
            continue
        try:
            payload = doc.get("payload")
            if type(payload) is not dict:
                continue
            limits = payload.get("rate_limits")
            if type(limits) is not dict:
                continue
            stamp = highwater.first_timestamp(
                limits.get("captured_at"), payload.get("captured_at"), doc.get("captured_at"), doc.get("timestamp")
            )
            five_hour: WindowUsage | None = None
            weekly: WindowUsage | None = None
            for slot in ("primary", "secondary"):
                parsed = _extract_codex_window(limits.get(slot), stamp)
                if parsed is None:
                    continue
                label, window = parsed
                if label == "5h":
                    five_hour = window
                elif label == "weekly":
                    weekly = window
            selected = weekly or five_hour
            if selected is not None:
                return five_hour, weekly, selected.captured_at
        finally:
            doc.clear()
            del doc
    return None


def _read_rollout_tail_fd(dir_fd: int, name: str) -> tuple[bytes, bool]:
    """Bounded <= 64 KiB tail-read of one regular user-owned non-writable file via `dir_fd`."""
    try:
        fd = os.open(name, _FILE_FLAGS, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            raise _FileReadError("no-cache") from None
        if exc.errno in (errno.ELOOP, errno.EACCES, errno.EPERM):
            raise _FileReadError("untrusted-path") from None
        raise _FileReadError("unreadable") from None
    buf: bytearray | None = None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != _euid() or (st.st_mode & _GROUP_OR_OTHER_WRITE):
            raise _FileReadError("untrusted-path")
        size = st.st_size
        start = max(0, size - CODEX_TAIL_BYTES)
        want = size - start
        buf = bytearray()
        while len(buf) < want:
            chunk = os.pread(fd, want - len(buf), start + len(buf))
            if not chunk:
                break
            buf += chunk
        if start == 0 or not buf:
            return bytes(buf), False
        # Byte 0 of the 64 KiB window acts as the lookbehind newline check, keeping total bytes read <= 64 KiB.
        return bytes(buf[1:]), buf[:1] != b"\n"
    except _FileReadError:
        raise
    except OSError:
        raise _FileReadError("unreadable") from None
    finally:
        if buf is not None:
            buf.clear()
            del buf
        _close_fd(fd)


def _open_rollout_directory(path: Path) -> int:
    """Open a rollout directory through trusted ancestors without following links."""
    if not path.is_absolute() or ".." in path.parts or "\x00" in str(path):
        raise _FileReadError("untrusted-path")
    fd = os.open(path.anchor, _DIR_FLAGS)
    try:
        for part in path.parts[1:]:
            if not trust.trusted_directory(os.fstat(fd)):
                raise _FileReadError("untrusted-path")
            child = os.open(part, _DIR_FLAGS, dir_fd=fd)
            _close_fd(fd)
            fd = child
        info = os.fstat(fd)
        if info.st_uid != _euid() or not trust.trusted_directory(info, allow_sticky_root=False):
            raise _FileReadError("untrusted-path")
        return fd
    except BaseException:
        _close_fd(fd)
        raise


def _open_dir_chain(root_fd: int, rel: tuple[str, ...]) -> int | None:
    cur = os.dup(root_fd)
    for part in rel:
        try:
            nxt = os.open(part, _DIR_FLAGS, dir_fd=cur)
        except OSError:
            _close_fd(cur)
            return None
        _close_fd(cur)
        cur = nxt
        info = os.fstat(cur)
        if info.st_uid != _euid() or not trust.trusted_directory(info, allow_sticky_root=False):
            _close_fd(cur)
            return None
    return cur


def _walk_newest_rollouts(
    root_fd: int, limit: int = CODEX_MAX_ROLLOUTS
) -> tuple[list[tuple[tuple[str, ...], str]], bool]:
    """Return (newest rollout candidates by lstat only, saw_untrusted_candidate)."""
    best: list[tuple[int, tuple[str, ...], str]] = []
    saw_untrusted = False
    budget = CODEX_MAX_WALK_ENTRIES
    stack: list[tuple[int, tuple[str, ...], bool]] = [(root_fd, (), False)]
    uid = _euid()
    try:
        while stack:
            fd, rel, owned = stack.pop()
            try:
                with os.scandir(fd) as entries:
                    for entry in entries:
                        budget -= 1
                        if budget < 0:
                            break
                        name = entry.name
                        try:
                            st = entry.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if stat.S_ISDIR(st.st_mode):
                            if len(rel) + 1 >= CODEX_MAX_WALK_DEPTH or _DIGITS_NAME.fullmatch(name) is None:
                                continue
                            try:
                                sub = os.open(name, _DIR_FLAGS, dir_fd=fd)
                            except OSError:
                                saw_untrusted = True
                                continue
                            sub_st = os.fstat(sub)
                            if sub_st.st_uid != uid or not trust.trusted_directory(sub_st, allow_sticky_root=False):
                                _close_fd(sub)
                                saw_untrusted = True
                                continue
                            stack.append((sub, (*rel, name), True))
                        elif _ROLLOUT_NAME.fullmatch(name) is not None:
                            if not stat.S_ISREG(st.st_mode) or st.st_uid != uid or (st.st_mode & _GROUP_OR_OTHER_WRITE):
                                saw_untrusted = True
                                continue
                            if len(best) < limit or st.st_mtime_ns > best[-1][0]:
                                best.append((st.st_mtime_ns, rel, name))
                                best.sort(key=lambda item: item[0], reverse=True)
                                del best[limit:]
            except OSError:
                pass
            finally:
                if owned:
                    _close_fd(fd)
            if budget < 0:
                break
    finally:
        for fd, _rel, owned in stack:
            if owned:
                _close_fd(fd)
    return [(rel, name) for _mt, rel, name in best], saw_untrusted


def read_codex_cache(
    cache: Path, *, now: float | None = None, pool: str = "codex-general", env: Mapping[str, str] | None = None
) -> PoolReading:
    """Read a dedicated prompt-free strict-0600 Codex quota cache JSON file."""
    clock = time.time() if now is None else now
    try:
        raw, _mtime = _read_strict_0600_file(cache, limit=AGY_MAX_BYTES)
    except _FileReadError as err:
        return _unknown_reading(pool, "codex", err.reason)
    try:
        doc = _parse_strict_json(raw, max_bytes=AGY_MAX_BYTES, max_depth=AGY_MAX_JSON_DEPTH)
    except _StrictJsonError as err:
        return _unknown_reading(pool, "codex", err.reason)
    return _parse_windows_doc(doc, clock, pool=pool, provider="codex", state_dir=pace.default_state_path(env).parent)


def read_kimi_usage(cache: Path | None = None, *, now: float | None = None) -> PoolReading:
    """Read a strict-0600 Kimi quota cache JSON file; fails closed with `no-cache` when unset."""
    if cache is None:
        return _unknown_reading("kimi", "kimi", "no-cache")
    clock = time.time() if now is None else now
    try:
        raw, _mtime = _read_strict_0600_file(cache, limit=AGY_MAX_BYTES)
    except _FileReadError as err:
        return _unknown_reading("kimi", "kimi", err.reason)
    try:
        doc = _parse_strict_json(raw, max_bytes=AGY_MAX_BYTES, max_depth=AGY_MAX_JSON_DEPTH)
    except _StrictJsonError as err:
        return _unknown_reading("kimi", "kimi", err.reason)
    return _parse_windows_doc(doc, clock, pool="kimi", provider="kimi")


def read_codex_rollout_file(path: Path, *, now: float | None = None) -> PoolReading:
    """Read one Codex rollout JSONL file safely (no-follow, non-block, <= 64 KiB tail)."""
    clock = time.time() if now is None else now
    name = path.name
    if name in ("", ".", ".."):
        return _unknown_reading("codex-general", "codex", "untrusted-path")
    dfd = -1
    try:
        try:
            dfd = _open_rollout_directory(path.parent.absolute())
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                return _unknown_reading("codex-general", "codex", "no-cache")
            return _unknown_reading("codex-general", "codex", "untrusted-path")
        tail, partial_first = _read_rollout_tail_fd(dfd, name)
    except _FileReadError as err:
        return _unknown_reading("codex-general", "codex", err.reason)
    finally:
        if dfd != -1:
            _close_fd(dfd)

    try:
        parsed = parse_codex_rollout_tail(tail, clock, partial_first=partial_first)
    finally:
        del tail
    if parsed is None:
        return _unknown_reading("codex-general", "codex", "no-weekly-row")
    five_hour, weekly, stamp = parsed
    return evaluate_pool_reading(
        "codex-general",
        "codex",
        five_hour=five_hour,
        weekly=weekly,
        now=clock,
        captured_at=stamp,
        state_dir=pace.default_state_path().parent,
    )


def read_codex_usage(
    codex_home: Path | None = None,
    *,
    codex_cache: Path | None = None,
    now: float | None = None,
    env: Mapping[str, str] | None = None,
) -> PoolReading:
    """Read Codex 5h and weekly rate limits from `codex_cache` if given, else newest rollout under `codex_home`."""
    clock = time.time() if now is None else now
    if codex_cache is not None:
        return read_codex_cache(codex_cache, now=clock, env=env)
    base = codex_home if codex_home is not None else default_codex_home(env)
    home_fd = -1
    sessions_fd = -1
    try:
        try:
            home_fd = _open_rollout_directory(base.absolute())
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                return _unknown_reading("codex-general", "codex", "no-cache")
            return _unknown_reading("codex-general", "codex", "untrusted-path")
        try:
            sessions_fd = os.open("sessions", _DIR_FLAGS, dir_fd=home_fd)
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                return _unknown_reading("codex-general", "codex", "no-cache")
            if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.EACCES, errno.EPERM):
                return _unknown_reading("codex-general", "codex", "untrusted-path")
            return _unknown_reading("codex-general", "codex", "unreadable")
        sess_st = os.fstat(sessions_fd)
        if sess_st.st_uid != _euid() or not trust.trusted_directory(sess_st, allow_sticky_root=False):
            return _unknown_reading("codex-general", "codex", "untrusted-path")

        candidates, saw_untrusted = _walk_newest_rollouts(sessions_fd)
        if not candidates:
            return _unknown_reading("codex-general", "codex", "untrusted-path" if saw_untrusted else "no-cache")

        last_reason = "no-weekly-row"
        for rel, name in candidates:
            dir_fd = _open_dir_chain(sessions_fd, rel)
            if dir_fd is None:
                saw_untrusted = True
                continue
            try:
                tail, partial_first = _read_rollout_tail_fd(dir_fd, name)
            except _FileReadError as err:
                last_reason = err.reason
                continue
            finally:
                _close_fd(dir_fd)
            try:
                parsed = parse_codex_rollout_tail(tail, clock, partial_first=partial_first)
            finally:
                del tail
            if parsed is None:
                continue
            five_hour, weekly, stamp = parsed
            return evaluate_pool_reading(
                "codex-general",
                "codex",
                five_hour=five_hour,
                weekly=weekly,
                now=clock,
                captured_at=stamp,
                state_dir=pace.default_state_path(env).parent,
            )
        return _unknown_reading("codex-general", "codex", "untrusted-path" if saw_untrusted else last_reason)
    finally:
        if sessions_fd != -1:
            _close_fd(sessions_fd)
        if home_fd != -1:
            _close_fd(home_fd)


# -- Antigravity dual-bucket reader -----------------------------------------------------------------------------------


def default_agy_cache_path(env: Mapping[str, str] | None = None) -> Path:
    values = os.environ if env is None else env
    given = values.get("XDG_CACHE_HOME", "")
    home = Path(values.get("HOME", str(Path.home())))
    base = Path(given) if given and Path(given).is_absolute() else home / ".cache"
    return base / "safo" / "antigravity-usage.json"


def _agy_unknown_pair(reason: str, *, age: float | None = None) -> dict[str, PoolReading]:
    return {
        "agy-gemini": _unknown_reading("agy-gemini", "antigravity", reason, age=age),
        "agy-sonnet-3p": _unknown_reading("agy-sonnet-3p", "antigravity", reason, age=age),
    }


def _read_strict_0600_file(path: Path, limit: int = AGY_MAX_BYTES) -> tuple[bytes, float]:
    """Read a regular user-owned mode-0600 file by component-wise O_NOFOLLOW traversal."""
    parts = Path(os.path.abspath(path)).parts
    if len(parts) < 2 or parts[-1] in ("", ".", ".."):
        raise _FileReadError("untrusted-path")
    dir_fd: int | None = None
    file_fd: int | None = None
    try:
        try:
            dir_fd = os.open(parts[0], _DIR_FLAGS)
            trust._check_directory(dir_fd, allow_private_group=True)
            for part in parts[1:-1]:
                nxt = os.open(part, _DIR_FLAGS, dir_fd=dir_fd)
                _close_fd(dir_fd)
                dir_fd = nxt
                trust._check_directory(dir_fd, allow_private_group=True)
            file_fd = os.open(parts[-1], _FILE_FLAGS, dir_fd=dir_fd)
        except ConfigError:
            raise _FileReadError("untrusted-path") from None
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                raise _FileReadError("no-cache") from None
            if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.EACCES, errno.EPERM):
                raise _FileReadError("untrusted-path") from None
            raise _FileReadError("unreadable") from None
        finally:
            if dir_fd is not None:
                _close_fd(dir_fd)
                dir_fd = None

        before = os.fstat(file_fd)
        if not stat.S_ISREG(before.st_mode) or before.st_uid != _euid() or stat.S_IMODE(before.st_mode) != 0o600:
            raise _FileReadError("untrusted-path")
        if before.st_size > limit:
            raise _FileReadError("too-large")

        chunks: list[bytes] = []
        total = 0
        try:
            while total <= limit:
                chunk = os.read(file_fd, min(65_536, limit + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
        except OSError:
            raise _FileReadError("unreadable") from None
        if total > limit:
            raise _FileReadError("too-large")
        after = os.fstat(file_fd)
        if trust._snapshot(before) != trust._snapshot(after) or total != before.st_size:
            raise _FileReadError("untrusted-path")
        return b"".join(chunks), float(before.st_mtime)
    finally:
        if file_fd is not None:
            _close_fd(file_fd)
        if dir_fd is not None:
            _close_fd(dir_fd)


def _agy_bucket_target(bucket_id: str) -> tuple[str, str] | None:
    """Map an Antigravity bucket id into `(pool_name, window_kind)` without hardcoding model-like literals."""
    prefix, sep, suffix = bucket_id.partition("-")
    if sep != "-":
        return None
    if prefix == "gemini" and suffix in ("5h", "weekly"):
        return ("agy-gemini", suffix)
    if prefix == "3p" and suffix in ("5h", "weekly"):
        return ("agy-sonnet-3p", suffix)
    return None


def _parse_agy_fraction(value: object) -> float | None:
    num = _exact_num(value)
    if num is None or not 0.0 <= num <= 1.0:
        return None
    return num


def parse_antigravity_usage(
    data: bytes,
    now: float,
    *,
    captured_at: float | None = None,
    state_dir: Path | None = None,
    file_mtime: float | None = None,
    persist: bool = True,
) -> dict[str, PoolReading]:
    """Parse independent Antigravity readings, tracking usage only when a state directory is supplied."""
    if not math.isfinite(now):
        return _agy_unknown_pair("bad-schema")
    try:
        doc = _parse_strict_json(data, max_bytes=AGY_MAX_BYTES, max_depth=AGY_MAX_JSON_DEPTH)
    except _StrictJsonError as err:
        return _agy_unknown_pair(err.reason)

    if type(doc) is not dict or doc.get("status") != "SUCCESS":
        return _agy_unknown_pair("bad-schema")
    command = doc.get("command")
    if type(command) is not dict or command.get("name") != "usage":
        return _agy_unknown_pair("bad-schema")
    payload = command.get("data")
    if type(payload) is not dict:
        return _agy_unknown_pair("bad-schema")
    groups = payload.get("groups")
    if type(groups) is not list or not 1 <= len(groups) <= AGY_MAX_GROUPS:
        return _agy_unknown_pair("bad-schema")

    raw_stamp = highwater.first_timestamp(
        payload.get("captured_at"), command.get("captured_at"), doc.get("captured_at"), doc.get("as_of"), captured_at
    )
    stamp = bounded.number(raw_stamp)
    if raw_stamp is not None and stamp is None:
        return _agy_unknown_pair("bad-schema")
    if stamp is None:
        stamp = now if file_mtime is None else file_mtime
    if not math.isfinite(stamp):
        return _agy_unknown_pair("bad-schema")

    buckets_by_pool: dict[str, dict[str, WindowUsage]] = {
        "agy-gemini": {},
        "agy-sonnet-3p": {},
    }
    pool_errors: dict[str, str] = {}
    seen_ids: set[str] = set()
    for group in groups:
        if type(group) is not dict:
            return _agy_unknown_pair("bad-schema")
        buckets = group.get("buckets")
        if type(buckets) is not list or len(buckets) > AGY_MAX_BUCKETS:
            return _agy_unknown_pair("bad-schema")
        for bucket in buckets:
            if type(bucket) is not dict:
                return _agy_unknown_pair("bad-schema")
            bid = bucket.get("id")
            if type(bid) is not str:
                return _agy_unknown_pair("bad-schema")
            target = _agy_bucket_target(bid)
            if target is None:
                continue
            pool_name, kind = target
            if bid in seen_ids:
                pool_errors[pool_name] = "bad-schema"
                continue
            seen_ids.add(bid)
            if pool_name in pool_errors:
                continue

            # A refreshed document may still contain an older bucket observation.
            raw_capture = highwater.first_timestamp(bucket.get("captured_at"), group.get("captured_at"))
            bucket_captured = bounded.number(raw_capture)
            if raw_capture is not None and bucket_captured is None:
                pool_errors[pool_name] = "bad-schema"
                continue
            rem = _parse_agy_fraction(bucket.get("remaining_fraction"))
            if rem is None:
                pool_errors[pool_name] = "bad-schema"
                continue
            reset_raw = bucket.get("resets_at", bucket.get("reset_time"))
            resets_at: float | None = None
            if reset_raw is not None:
                resets_at = _exact_num(reset_raw) if "resets_at" in bucket else _parse_iso_timestamp(reset_raw)
                if resets_at is None or resets_at > now + MAX_RESET_HORIZON_S:
                    pool_errors[pool_name] = "bad-schema"
                    continue

            used_pct = min(100.0, max(0.0, round((1.0 - rem) * 100.0, 2)))
            window_seconds = FIVE_HOUR_SECONDS if kind == "5h" else pace.WEEK_SECONDS
            buckets_by_pool[pool_name][kind] = WindowUsage(
                used_percent=used_pct,
                resets_at=resets_at,
                window_seconds=window_seconds,
                captured_at=stamp if bucket_captured is None else bucket_captured,
                inferred_time=bucket_captured is None and raw_stamp is None,
            )

    if not seen_ids:
        return _agy_unknown_pair("bad-schema")

    result: dict[str, PoolReading] = {}
    for pool_name in ("agy-gemini", "agy-sonnet-3p"):
        if pool_name in pool_errors:
            result[pool_name] = _unknown_reading(pool_name, "antigravity", pool_errors[pool_name])
            continue
        wins = buckets_by_pool[pool_name]
        five_hour = wins.get("5h")
        if (
            wins.get("weekly") is None
            and five_hour is not None
            and five_hour.used_percent >= pace.CAP_PCT
            and (five_hour.resets_at is None or now < five_hour.resets_at)
            and now - five_hour.captured_at >= -pace.FUTURE_SKEW_SECONDS
        ):
            result[pool_name] = replace(
                _unknown_reading(pool_name, "antigravity", "lockdown-no-weekly"),
                mode="lockdown",
                five_hour=five_hour,
            )
            continue
        result[pool_name] = evaluate_pool_reading(
            pool_name,
            "antigravity",
            five_hour=five_hour,
            weekly=wins.get("weekly"),
            now=now,
            state_dir=state_dir,
            persist=persist,
        )
    return result


class _UnsetType:
    pass


_UNSET = _UnsetType()


def read_antigravity_usage(
    cache: Path | None = None,
    *,
    now: float | None = None,
    env: Mapping[str, str] | None = None,
    sync: bool = False,
    persist: bool | None = None,
    state_dir: Path | _UnsetType | None = _UNSET,
) -> dict[str, PoolReading]:
    """Read a strict 0600 Antigravity JSON cache file into `agy-gemini` and `agy-sonnet-3p` readings.

    Strictly read-only by default (`sync=False`, `persist=False`): reads and clamps against any existing
    high-water file without creating directories, lock files, caches, or high-water state. Pass `sync=True`
    or `persist=True` to opt in to disk persistence.
    """
    clock = time.time() if now is None else now
    resolved_state_dir = pace.default_state_path(env).parent if isinstance(state_dir, _UnsetType) else state_dir
    should_persist = bool(sync) if persist is None else bool(persist)
    if cache is None and sync and resolved_state_dir is not None:
        from safo import agy_quota

        agy_quota.maybe_sync_default_cache(now=clock, env=env)
    target = cache if cache is not None else default_agy_cache_path(env)
    try:
        raw, mtime = _read_strict_0600_file(target, limit=AGY_MAX_BYTES)
    except _FileReadError as err:
        if cache is None and sync and err.reason == "no-cache":
            from safo import agy_quota

            snap = agy_quota.read_fafo_snapshot_cache_bytes(now=clock, env=env)
            if snap is not None:
                return parse_antigravity_usage(
                    snap[0], clock, file_mtime=snap[1], state_dir=resolved_state_dir, persist=False
                )
        return _agy_unknown_pair(err.reason)
    parsed = parse_antigravity_usage(raw, clock, file_mtime=mtime, state_dir=resolved_state_dir, persist=should_persist)
    fallback_reasons = ("stale", "stale-lower-bound", "no-weekly-row")
    if cache is None and sync and any(not r.available and r.reason in fallback_reasons for r in parsed.values()):
        from safo import agy_quota

        snap = agy_quota.read_fafo_snapshot_cache_bytes(now=clock, env=env)
        if snap is not None:
            fresh = parse_antigravity_usage(
                snap[0], clock, file_mtime=snap[1], state_dir=resolved_state_dir, persist=False
            )
            return {
                pool: (
                    fresh[pool]
                    if (
                        not r.available
                        and r.reason in fallback_reasons
                        and pool in fresh
                        and not (r.mode == "lockdown" and fresh[pool].five_hour is None)
                    )
                    else r
                )
                for pool, r in parsed.items()
            }
    return parsed


# -- Multi-pool collection and balancer -------------------------------------------------------------------------------


def collect_pool_readings(
    *,
    claude_cache: Path | None = None,
    codex_home: Path | None = None,
    codex_cache: Path | None = None,
    codex_cyber_cache: Path | None = None,
    codex_cyber_reading: PoolReading | None = None,
    agy_cache: Path | None = None,
    kimi_cache: Path | None = None,
    local_available: bool = False,
    kimi_reading: PoolReading | None = None,
    now: float | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, PoolReading]:
    """Collect current local usage readings for every configured pool without touching the network."""
    clock = time.time() if now is None else now
    codex_general = read_codex_usage(codex_home, codex_cache=codex_cache, now=clock, env=env)
    if codex_cyber_reading is not None:
        codex_cyber = codex_cyber_reading
    elif codex_cyber_cache is not None:
        codex_cyber = read_codex_cache(codex_cyber_cache, now=clock, pool="codex-cyber", env=env)
    else:
        # Codex Daybreak shares the Codex rate-limit envelope unless a separate cache is provided.
        codex_cyber = replace(codex_general, pool="codex-cyber")
    kimi = kimi_reading if kimi_reading is not None else read_kimi_usage(kimi_cache, now=clock)
    return {
        "claude-code": read_claude_usage(claude_cache, now=clock, env=env),
        "codex-general": codex_general,
        "codex-cyber": codex_cyber,
        **read_antigravity_usage(agy_cache, now=clock, env=env, persist=True),
        "kimi": kimi,
        "llm-local": PoolReading(
            pool="llm-local",
            provider="local",
            family="local",
            mode="normal" if local_available else "unknown",
            reason="ok" if local_available else "unavailable",
            available=bool(local_available),
        ),
    }


def _parse_valid_family(author_family: object) -> str | None:
    if type(author_family) is not str:
        return None
    norm = author_family.strip().lower()
    return norm if norm in VALID_FAMILIES else None


def _is_lockdown(reading: PoolReading) -> bool:
    if reading.mode == "lockdown":
        return True
    if reading.five_hour is not None and reading.five_hour.used_percent >= pace.CAP_PCT:
        return True
    return reading.weekly is not None and reading.weekly.used_percent >= pace.CAP_PCT


def _five_hour_tier(reading: PoolReading, hot_pct: float) -> int:
    """3-tier 5h headroom classification: 0 confirmed cool (with resets_at or idle 0% agy), 1 unknown, 2 hot."""
    if reading.five_hour is None:
        return 1
    if reading.five_hour.used_percent >= hot_pct:
        return 2
    if reading.five_hour.resets_at is None:
        if reading.provider == "antigravity" and reading.five_hour.used_percent == 0.0:
            return 0
        return 1
    return 0


def _is_5h_hot(reading: PoolReading, hot_pct: float) -> bool:
    return _five_hour_tier(reading, hot_pct) == 2


def _weekly_pace_score(reading: PoolReading) -> float:
    if reading.weekly_pace is not None:
        return reading.weekly_pace
    if reading.five_hour is not None:
        return reading.five_hour.used_percent / 100.0
    return 0.5


def _rank_key(
    pool: str, reading: PoolReading, order: Sequence[str], *, five_hour_hot_pct: float
) -> tuple[int, float, float, float, int]:
    """Rank by 5h tier (0 cool < 1 unknown < 2 hot), weekly pace, actual 5h (never 0%), weekly%, order."""
    tier = _five_hour_tier(reading, five_hour_hot_pct)
    pace_score = _weekly_pace_score(reading)
    five_tie = reading.five_hour.used_percent if (reading.five_hour is not None and tier != 1) else float("inf")
    week_pct = reading.weekly.used_percent if reading.weekly is not None else float("inf")
    pos = order.index(pool) if pool in order else len(order)
    return (tier, pace_score, five_tie, week_pct, pos)


def _pick_best_pool(
    candidate_pools: Sequence[str],
    readings: Mapping[str, PoolReading],
    skipped: dict[str, str],
    *,
    five_hour_hot_pct: float,
    prefer_overflow: bool = False,
) -> tuple[str | None, tuple[str, ...]]:
    """Apply 3-tier 5h-headroom filtering (confirmed cool > unknown > hot), then pick lowest weekly pace ratio."""
    usable: list[tuple[str, PoolReading]] = []
    for pool in candidate_pools:
        reading = readings.get(pool)
        if reading is None:
            skipped[pool] = "no-reading"
            continue
        if _is_lockdown(reading):
            skipped[pool] = "lockdown"
            continue
        if not reading.available or reading.mode == "unknown":
            skipped[pool] = reading.reason or "unavailable"
            continue
        usable.append((pool, reading))

    if not usable:
        return None, ()

    tier0 = [(pool, r) for pool, r in usable if _five_hour_tier(r, five_hour_hot_pct) == 0]
    tier1 = [(pool, r) for pool, r in usable if _five_hour_tier(r, five_hour_hot_pct) == 1]
    tier2 = [(pool, r) for pool, r in usable if _five_hour_tier(r, five_hour_hot_pct) == 2]

    if tier0:
        active = tier0
        for pool, _ in tier1:
            skipped[pool] = "five-hour-unknown"
        for pool, _ in tier2:
            skipped[pool] = "five-hour-hot"
    elif tier1:
        active = tier1
        for pool, _ in tier2:
            skipped[pool] = "five-hour-hot"
    else:
        active = tier2

    active.sort(key=lambda item: _rank_key(item[0], item[1], candidate_pools, five_hour_hot_pct=five_hour_hot_pct))
    gemini = readings.get("agy-gemini")
    if prefer_overflow and (
        gemini is None
        or not gemini.available
        or gemini.mode in ("unknown", "lean", "hard", "lockdown")
        or _is_5h_hot(gemini, 80.0)
        or (gemini.weekly is not None and gemini.weekly.used_percent >= 80)
    ):
        # Reorder only within the best available 5h tier, after eligibility and freshness checks.
        priorities = {"codex-general": 0, "kimi": 1, "agy-sonnet-3p": 2}
        active.sort(key=lambda item: priorities.get(item[0], 3))
    ranked_names = tuple(pool for pool, _ in active)
    return ranked_names[0], ranked_names


def _is_fresh_reading(reading: PoolReading) -> bool:
    return reading.age is None or (math.isfinite(reading.age) and 0.0 <= reading.age <= pace.STALE_SECONDS)


def _is_fresh_lockdown(reading: PoolReading) -> bool:
    return (
        reading.mode != "unknown"
        and _is_lockdown(reading)
        and reading.reason in ("ok", "lockdown")
        and _is_fresh_reading(reading)
    )


def _ordinary_pools_exhausted(
    eligible: Sequence[str],
    readings: Mapping[str, PoolReading],
    *,
    local_available: bool | None,
    local_reading: PoolReading | None,
    readiness: Mapping[str, poolguard.Readiness] | None = None,
) -> bool:
    """Require fresh positive exhaustion evidence on every eligible pool; missing, stale or unknown fail closed."""
    local_confirmed_out = local_available is False or (
        local_reading is not None
        and _is_fresh_reading(local_reading)
        and (
            _is_fresh_lockdown(local_reading) or (not local_reading.available and local_reading.reason == "unavailable")
        )
    )
    if not local_confirmed_out or not eligible:
        return False
    if readiness is not None and any(
        readiness.get(pool, poolguard.UNKNOWN).state == "unknown" for pool in poolguard.WORKER_POOLS
    ):
        return False
    for pool in eligible:
        reading = readings.get(pool)
        if reading is None or not _is_fresh_lockdown(reading):
            return False
    return True


def _select_pool(
    task_class: str,
    readings: Mapping[str, PoolReading],
    *,
    author_family: str | None = None,
    data_class: str = "private",
    allow_kimi: bool = False,
    allow_subq: bool = False,
    local_available: bool | None = None,
    five_hour_hot_pct: float = FIVE_HOUR_HOT_PCT,
    readiness: Mapping[str, poolguard.Readiness] | None = None,
    router_config: Mapping[str, Any] | None = None,
    active_3p: int = 0,
) -> BalanceDecision:
    """Select the best eligible pool for `task_class` honoring security, network, privacy, and 5h/weekly balance."""
    if type(task_class) is not str or task_class not in VALID_CLASSES:
        raise ValueError(f"unknown task class; {VALID_CLASSES_HINT}")
    if type(data_class) is not str or data_class not in VALID_DATA_CLASSES:
        raise ValueError(f"unknown data class: {data_class!r}")
    if not isinstance(five_hour_hot_pct, int | float) or isinstance(five_hour_hot_pct, bool):
        raise ValueError("five_hour_hot_pct must be a finite number")
    if not math.isfinite(five_hour_hot_pct) or not 0.0 < five_hour_hot_pct <= pace.CAP_PCT:
        raise ValueError("five_hour_hot_pct out of range")

    is_cyber = may_use_cyber_tier(task_class)
    is_review = is_cyber or task_class == "second-review"
    if is_review:
        norm_author = _parse_valid_family(author_family)
        if norm_author is None:
            return BalanceDecision(
                pool=None,
                family=None,
                task_class=task_class,
                reason="author-family-required",
                mode="unknown",
            )
    elif author_family is not None:
        norm_author = _parse_valid_family(author_family)
        if norm_author is None:
            raise ValueError("invalid author_family")
    else:
        norm_author = None

    skipped: dict[str, str] = {}

    if task_class == "merge-ci-wait":
        return BalanceDecision(
            pool=None,
            family=None,
            task_class=task_class,
            reason="script-only",
            mode="normal",
        )

    # Never downgrade a review, implementation, cyber or network task to a local text model,
    # and never route private or sensitive material to cloud or cyber pools.
    local_only = data_class in {"private", "sensitive"}
    if local_only and (is_cyber or task_class not in {"text-local", "public-copy", "design-judgment", "mechanical"}):
        return BalanceDecision(
            pool=None, family=None, task_class=task_class, reason="local-only-unsupported", mode="unknown"
        )

    def ready(pool: str) -> bool:
        if readiness is not None and pool in poolguard.WORKER_POOLS:
            worker = readiness.get(pool, poolguard.UNKNOWN)
            if worker.state != "ready":
                skipped[pool] = worker.reason
                return False
        if (
            pool == "agy-sonnet-3p"
            and pool in readings
            and readings[pool].available
            and not _is_lockdown(readings[pool])
        ):
            if not _is_fresh_reading(readings[pool]):
                skipped[pool] = "stale"
                return False
            denial = router.third_party_denial(readings[pool], active_3p, router_config or {})
            if denial:
                skipped[pool] = denial
                return False
        return True

    # Cyber tier: pinned to codex-cyber unless author_family == "openai" (cross-family adversarial independence).
    if is_cyber:
        if norm_author != "openai":
            cyber_reading = readings.get("codex-cyber")
            if cyber_reading is None:
                return BalanceDecision(
                    pool=None,
                    family=None,
                    task_class=task_class,
                    reason="cyber-pool-unavailable",
                    mode="unknown",
                    candidates=(),
                    skipped=(("codex-cyber", "no-reading"),),
                )
            if _is_lockdown(cyber_reading):
                return BalanceDecision(
                    pool=None,
                    family=None,
                    task_class=task_class,
                    reason="cyber-pool-lockdown",
                    mode="unknown",
                    candidates=(),
                    skipped=(("codex-cyber", "lockdown"),),
                )
            if not cyber_reading.available or cyber_reading.mode == "unknown":
                return BalanceDecision(
                    pool=None,
                    family=None,
                    task_class=task_class,
                    reason="cyber-pool-unavailable",
                    mode="unknown",
                    candidates=(),
                    skipped=(("codex-cyber", cyber_reading.reason or "unavailable"),),
                )
            return BalanceDecision(
                pool="codex-cyber",
                family=POOL_FAMILIES["codex-cyber"],
                task_class=task_class,
                reason="cyber-tier-pinned",
                mode=cyber_reading.mode,
                candidates=("codex-cyber",),
            )
        skipped["codex-cyber"] = "same-author-family"
        skipped["codex-general"] = "same-author-family"
        skipped["llm-local"] = "not-eligible-for-security-review"
        skipped["kimi"] = "not-eligible-for-security-review"
        skipped["agy-gemini"] = "cyber-tier-required"
        skipped["agy-sonnet-3p"] = "cyber-tier-required"
        return BalanceDecision(
            pool=None,
            family=None,
            task_class=task_class,
            reason="no-independent-cyber-reviewer",
            mode="unknown",
            skipped=tuple(sorted(skipped.items())),
        )

    # Non-security classes never touch codex-cyber.
    skipped["codex-cyber"] = "cyber-tier-only"

    # Determine llm-local availability.
    local_reading = readings.get("llm-local")
    if local_available is False:
        local_ok = False
    elif local_available is True:
        local_ok = local_reading is None or not _is_lockdown(local_reading)
    else:
        local_ok = local_reading is not None and local_reading.available and not _is_lockdown(local_reading)

    if local_only or task_class == "text-local":
        if local_ok:
            local_mode = (
                local_reading.mode if local_reading is not None and local_reading.mode != "unknown" else "normal"
            )
            return BalanceDecision(
                pool="llm-local",
                family="local",
                task_class=task_class,
                reason="local-preferred",
                mode=local_mode,
                candidates=("llm-local",),
                skipped=tuple(sorted(skipped.items())),
            )
        if local_reading is not None and _is_lockdown(local_reading):
            skipped["llm-local"] = "lockdown"
        elif local_reading is not None and local_reading.reason not in ("", "ok"):
            skipped["llm-local"] = local_reading.reason
        else:
            skipped["llm-local"] = "unavailable"
        return BalanceDecision(
            pool=None,
            family=None,
            task_class=task_class,
            reason="local-pool-unavailable",
            mode="unknown",
            candidates=(),
            skipped=tuple(sorted(skipped.items())),
        )

    requires_network = task_class in NETWORK_CLASSES
    eligible: list[str] = []
    for pool in _GENERAL_POOL_ORDER:
        spec = POOL_SPECS[pool]
        if pool == "llm-local":
            if task_class != "mechanical":
                if pool not in skipped:
                    skipped[pool] = "no-network" if requires_network else "not-eligible-for-class"
                continue
            if not local_ok:
                skipped[pool] = "unavailable"
                continue
            eligible.append(pool)
            continue
        if requires_network and not spec.allows_network:
            skipped[pool] = "no-network"
            continue
        if pool == "kimi":
            if not allow_kimi:
                skipped[pool] = "disabled"
                continue
            if data_class != "public":
                skipped[pool] = "public-data-only"
                continue
        if task_class == "second-review" and norm_author is not None and spec.family == norm_author:
            skipped[pool] = "same-author-family"
            continue
        if ready(pool):
            eligible.append(pool)

    # For `mechanical`, prefer any eligible cloud pool that is both non-hard and non-5h-hot;
    # spill over to `llm-local` only when no eligible cloud pool is both non-hard and non-5h-hot.
    if task_class == "mechanical" and "llm-local" in eligible:
        cloud_only = [p for p in eligible if p != "llm-local"]
        non_hard_cool: list[str] = []
        cloud_skipped: dict[str, str] = {}
        for pool in cloud_only:
            reading = readings.get(pool)
            if reading is None:
                cloud_skipped[pool] = "no-reading"
                continue
            if _is_lockdown(reading):
                cloud_skipped[pool] = "lockdown"
                continue
            if not reading.available or reading.mode == "unknown":
                cloud_skipped[pool] = reading.reason or "unavailable"
                continue
            if _is_5h_hot(reading, float(five_hour_hot_pct)):
                cloud_skipped[pool] = "five-hour-hot"
                continue
            if reading.mode == "hard":
                cloud_skipped[pool] = "hard-mode"
                continue
            non_hard_cool.append(pool)
        skipped.update(cloud_skipped)
        chosen_cloud, ranked_cloud = _pick_best_pool(
            non_hard_cool,
            readings,
            skipped,
            prefer_overflow=True,
            five_hour_hot_pct=float(five_hour_hot_pct),
        )
        if chosen_cloud is not None:
            return BalanceDecision(
                pool=chosen_cloud,
                family=POOL_FAMILIES[chosen_cloud],
                task_class=task_class,
                reason="balanced",
                mode=readings[chosen_cloud].mode,
                candidates=ranked_cloud,
                skipped=tuple(sorted(skipped.items())),
            )
        local_mode = local_reading.mode if local_reading is not None and local_reading.mode != "unknown" else "normal"
        return BalanceDecision(
            pool="llm-local",
            family="local",
            task_class=task_class,
            reason="local-spillover",
            mode=local_mode,
            candidates=("llm-local",),
            skipped=tuple(sorted(skipped.items())),
        )

    chosen, ranked = _pick_best_pool(
        eligible,
        readings,
        skipped,
        prefer_overflow=not is_review,
        five_hour_hot_pct=float(five_hour_hot_pct),
    )
    if chosen is None:
        fail_reason = "no-eligible-pool"
        if task_class == "second-review":
            fail_reason = "no-independent-reviewer"
        elif (
            allow_subq is True
            and task_class == "mechanical"
            and data_class == "public"
            and ("agy-sonnet-3p" in eligible or skipped.get("agy-sonnet-3p") == "disabled")
            and _ordinary_pools_exhausted(
                eligible,
                readings,
                local_available=local_available,
                local_reading=local_reading,
                readiness=readiness,
            )
        ):
            # Advisory only. Paid dispatch requires separate approval and never enters the ranking.
            fail_reason = _SUBQ_REASON
        return BalanceDecision(
            pool=None,
            family=None,
            task_class=task_class,
            reason=fail_reason,
            mode="unknown",
            candidates=(),
            skipped=tuple(sorted(skipped.items())),
        )
    return BalanceDecision(
        pool=chosen,
        family=POOL_FAMILIES[chosen],
        task_class=task_class,
        reason="balanced",
        mode=readings[chosen].mode,
        candidates=ranked,
        skipped=tuple(sorted(skipped.items())),
    )


def _with_subq_provenance[**P](
    select: Callable[P, BalanceDecision],
) -> tuple[Callable[P, BalanceDecision], Callable[[BalanceDecision], bool]]:
    # WeakSet and WeakKeyDictionary compare dataclass values, so an equal copy
    # could pass. Check identity and retain a snapshot only while the original lives.
    issued: dict[int, tuple[weakref.ReferenceType[BalanceDecision], BalanceDecision]] = {}

    @wraps(select)
    def select_pool(*args: P.args, **kwargs: P.kwargs) -> BalanceDecision:
        decision = select(*args, **kwargs)
        if decision.pool is None and decision.reason == _SUBQ_REASON:
            key = id(decision)

            def discard(ref: weakref.ReferenceType[BalanceDecision]) -> None:
                entry = issued.get(key)
                if entry is not None and entry[0] is ref:
                    del issued[key]

            issued[key] = (weakref.ref(decision, discard), replace(decision))
        return decision

    def verify(decision: BalanceDecision) -> bool:
        entry = issued.get(id(decision))
        return (
            entry is not None
            and entry[0]() is decision
            and decision.pool is None
            and decision.reason == _SUBQ_REASON
            and decision == entry[1]
        )

    return select_pool, verify


select_pool, verify_subq_decision = _with_subq_provenance(_select_pool)


# -- CLI formatting and entry points ----------------------------------------------------------------------------------


def _safe_json_dumps(payload: object) -> str:
    return json.dumps(payload, separators=(",", ":")).replace("::", ":\\u003a")


def format_pool_line(reading: PoolReading) -> str:
    def fmt(value: float | None, spec: str) -> str:
        return "-" if value is None else format(value, spec)

    used_5h = None if reading.five_hour is None else reading.five_hour.used_percent
    used_wk = None if reading.weekly is None else reading.weekly.used_percent
    line = (
        f"pool={reading.pool} provider={reading.provider} mode={reading.mode}"
        f" pace={fmt(reading.weekly_pace, '.2f')}{'' if reading.weekly_pace is None else 'x'}"
        f" used_5h={fmt(used_5h, '.0f')} used_wk={fmt(used_wk, '.0f')}"
        f" elapsed={fmt(reading.weekly_elapsed, '.1f')} age={fmt(reading.age, '.0f')}"
    )
    return line if reading.reason == "ok" else f"{line} reason={reading.reason}"


def format_balance_line(decision: BalanceDecision) -> str:
    pool = "-" if decision.pool is None else decision.pool
    family = "-" if decision.family is None else decision.family
    return f"pool={pool} family={family} task_class={decision.task_class} mode={decision.mode} reason={decision.reason}"


def run_client_cli(args: argparse.Namespace, *, now: float | None = None) -> int:
    clock = time.time() if now is None else now
    if args.client == "codex":
        reading = read_codex_usage(args.codex_home, codex_cache=getattr(args, "codex_cache", None), now=clock)
        if args.json:
            output.write(sys.stdout, _safe_json_dumps(reading.to_dict()))
        else:
            output.write(sys.stdout, format_pool_line(reading))
        return 0
    if args.client == "antigravity":
        readings = read_antigravity_usage(args.agy_cache, now=clock)
        if args.json:
            output.write(sys.stdout, _safe_json_dumps({k: v.to_dict() for k, v in readings.items()}))
        else:
            for pool_name in ("agy-gemini", "agy-sonnet-3p"):
                output.write(sys.stdout, format_pool_line(readings[pool_name]))
        return 0
    raise ValueError(f"unsupported client: {args.client!r}")


def score_cli(args: argparse.Namespace, config: Mapping[str, Any]) -> router.Route:
    from safo.envelope import positive_int

    return router.route_task(
        args.task_class,
        round_number=positive_int(os.environ.get("SAFO_ATTEMPT")) or 1,
        escalation_proof=os.environ.get("SAFO_ESCALATION_PROOF", ""),
        effort=getattr(args, "effort", ""),
        labels=getattr(args, "label", ()),
        file_count=getattr(args, "file_count", 0),
        diff_lines=getattr(args, "diff_lines", 0),
        target_paths=getattr(args, "target_path", ()),
        config=config,
    )


def run_balance_cli(args: argparse.Namespace, *, now: float | None = None) -> int:
    if not args.task_class:
        raise ValueError("--balance requires --task-class")
    clock = time.time() if now is None else now
    from safo import agy_quota

    if getattr(args, "client", None) == "antigravity" or args.task_class in agy_quota.ERGONOMIC_TASK_CLASSES:
        return agy_quota.run_antigravity_balance_cli(args, now=clock)
    readings = collect_pool_readings(
        claude_cache=args.cache,
        codex_home=args.codex_home,
        codex_cache=getattr(args, "codex_cache", None),
        codex_cyber_cache=getattr(args, "codex_cyber_cache", None),
        agy_cache=args.agy_cache,
        kimi_cache=getattr(args, "kimi_cache", None),
        local_available=bool(args.local_available),
        now=clock,
    )
    readiness = None
    pinned = may_use_cyber_tier(args.task_class)
    if not pinned and args.task_class not in ("merge-ci-wait", "text-local"):
        readiness = poolguard.pool_readiness(poolguard.account_home(), clock)
    config = router.settings()
    decision = select_pool(
        args.task_class,
        readings,
        router_config=config,
        active_3p=router_activity.active_3p(),
        readiness=readiness,
        author_family=args.author_family,
        data_class=args.data_class,
        allow_kimi=bool(args.allow_kimi),
        allow_subq=getattr(args, "allow_subq", False),
        local_available=bool(args.local_available),
    )
    payload = decision.to_dict()
    line = format_balance_line(decision)
    if decision.pool and decision.pool != "llm-local":
        from safo import codexrun

        route = score_cli(args, config)
        model = None
        if decision.pool == "codex-general":
            model = codexrun.GENERAL_MODEL
        elif decision.pool == "kimi":
            payload["lease_required"] = True
            line += " lease_required=true"
        elif decision.pool == "codex-cyber" or (decision.pool == "agy-gemini" and route.pool == "gemini"):
            model = route.model
        elif decision.pool == "agy-sonnet-3p" and route.pool == "gemini":
            model = router.sonnet_model(route.tier)
        payload.update(tier=route.tier, model=model, effort=route.effort, escalated=route.escalated)
        line += f" tier={route.tier} model={model or '-'}"
    output.write(sys.stdout, _safe_json_dumps(payload) if args.json else line)
    return 0
