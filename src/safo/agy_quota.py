# SPDX-License-Identifier: Apache-2.0
"""Live prompt-free Antigravity quota cache feeder and proactive burn-rate load balancer (#1351).

Reads documented local Antigravity quota snapshots (FAFO snapshot.json, raw `agy usage --json`, or FAFO
views.json) with zero network access, zero subprocesses, zero undocumented host probing, and zero prompt or
secret storage. Writes `~/.cache/safo/antigravity-usage.json` atomically with strict 0600 permissions inside a
0700 directory, retaining a bounded monotonic history ring buffer for rolling EMA burn-rate projection.

Proactive load balancing prefers Antigravity Gemini (`agy-gemini`) as primary (and always keeps the lead on
Antigravity Gemini) while shifting new worker dispatches proactively to 3P Sonnet (`agy-sonnet-3p`) when
Gemini's projected burn exceeds its remaining sustainable budget, guarded by dual early-window spike damping
(minimum elapsed window AND minimum weekly consumption floor) and a cool-down hysteresis return band.
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import fcntl
import json
import math
import os
import pwd
import re
import secrets
import stat
import sys
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from safo import agyrun, bounded, highwater, output, pace, router, trust
from safo.cyber_tier import may_use_cyber_tier
from safo.errors import ConfigError

if TYPE_CHECKING:
    from safo.multipool import PoolReading

POOL_GEMINI = "agy-gemini"
POOL_SONNET = "agy-sonnet-3p"
AGY_POOLS = (POOL_GEMINI, POOL_SONNET)

DEFAULT_PRIMARY_MODEL = agyrun.HYDROGEN_MEDIUM
DEFAULT_SPILLOVER_MODEL = "claude-sonnet-5-5-medium"

WEEK_SECONDS = pace.WEEK_SECONDS
FIVE_HOUR_SECONDS = 5 * 3600
STALE_SECONDS = pace.STALE_SECONDS
FUTURE_SKEW_SECONDS = pace.FUTURE_SKEW_SECONDS
MAX_RESET_HORIZON_S = 30 * 86_400.0

CACHE_MAX_BYTES = 256 * 1024
SNAPSHOT_MAX_BYTES = 524_288
STATE_MAX_BYTES = 16 * 1024
MAX_JSON_DEPTH = 16
MAX_HISTORY_SAMPLES = 96
MAX_SAFE_INT = 10**20
LOCK_WAIT_SECONDS = 0.25
CYCLE_RESET_JITTER_S = 60.0

VALID_SOURCES = frozenset({"fafo-snapshot", "agy-usage-json", "fafo-views", "cli-update"})
ERGONOMIC_TASK_CLASSES = frozenset({"lead", "implementer", "reviewer", "research"})
VALID_AGY_TASK_CLASSES = pace.VALID_CLASSES | ERGONOMIC_TASK_CLASSES
VALID_DATA_CLASSES = frozenset({"public", "private", "internal", "sensitive"})
VALID_FAMILIES = frozenset({"local", "google", "anthropic", "openai", "moonshot"})
LOCAL_ALLOWED_CLASSES = frozenset({"text-local", "public-copy", "design-judgment", "mechanical"})
NETWORK_CLASSES = frozenset({"implementer-network", "live-host", "web-read"})

_O_DIR = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
_O_RO = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_ISO_TS = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})"
)
_VIEWS_PCT = re.compile(r"(?<!\d)([0-9]{1,3}(?:\.[0-9]+)?)%")
_VIEWS_RESETS = re.compile(r"\bresets\s+(?:([0-9]+)d)?(?:([0-9]+)h)?(?:([0-9]+)m)?\b")

_GEM = "gemini"
_GEM_5H = f"{_GEM}-5h"
_GEM_WEEKLY = f"{_GEM}-weekly"
_SNAPSHOT_BUCKETS: Mapping[str, tuple[str, str, str]] = {
    f"{_GEM}_weekly": (_GEM_WEEKLY, POOL_GEMINI, "weekly"),
    _GEM_WEEKLY: (_GEM_WEEKLY, POOL_GEMINI, "weekly"),
    f"{_GEM}_5h": (_GEM_5H, POOL_GEMINI, "5h"),
    _GEM_5H: (_GEM_5H, POOL_GEMINI, "5h"),
    "3p_weekly": ("3p-weekly", POOL_SONNET, "weekly"),
    "3p-weekly": ("3p-weekly", POOL_SONNET, "weekly"),
    "3p_5h": ("3p-5h", POOL_SONNET, "5h"),
    "3p-5h": ("3p-5h", POOL_SONNET, "5h"),
}


class AgyQuotaError(ValueError):
    """Typed fixed-reason error for local Antigravity quota reads, writes, and parses."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class BucketSnapshot:
    bucket_id: str
    pool: str
    window: str  # "5h" or "weekly"
    used_pct: float
    resets_at: float | None
    captured_at: float
    stale: bool = False

    def remaining_fraction(self) -> float:
        return round(max(0.0, min(1.0, 1.0 - self.used_pct / 100.0)), 6)


@dataclass(frozen=True)
class NormalizedQuota:
    captured_at: float
    source: str
    buckets: Mapping[str, BucketSnapshot]


@dataclass(frozen=True)
class HistorySample:
    ts: float
    weekly_used_pct: float
    five_hour_used_pct: float | None = None
    weekly_resets_at: float | None = None

    def to_dict(self) -> dict[str, Any]:
        row: dict[str, Any] = {
            "ts": round(self.ts, 3),
            "weekly_used_pct": round(self.weekly_used_pct, 4),
        }
        if self.five_hour_used_pct is not None:
            row["five_hour_used_pct"] = round(self.five_hour_used_pct, 4)
        if self.weekly_resets_at is not None:
            row["weekly_resets_at"] = round(self.weekly_resets_at, 3)
        return row


@dataclass(frozen=True)
class LoadBalancerConfig:
    primary_pool: str = POOL_GEMINI
    spillover_pool: str = POOL_SONNET
    primary_model: str = DEFAULT_PRIMARY_MODEL
    spillover_model: str = DEFAULT_SPILLOVER_MODEL
    min_elapsed_seconds: float = 86_400.0
    min_weekly_used_pct: float = 15.0
    pace_enter: float = 1.00
    pace_leave: float = 0.85
    burn_ratio_enter: float = 1.15
    burn_ratio_leave: float = 0.90
    projected_exhaustion_pct: float = 95.0
    weekly_high_enter: float = 80.0
    weekly_high_leave: float = 75.0
    five_hour_hot_pct: float = 80.0
    five_hour_cool_pct: float = 65.0
    lockdown_pct: float = 95.0
    sonnet_max_weekly_pct: float = 85.0
    sonnet_max_five_hour_pct: float = 80.0
    cooldown_seconds: float = 600.0
    ema_half_life_seconds: float = 3600.0
    burn_lookback_seconds: float = 6 * 3600.0
    min_sample_dt_seconds: float = 60.0
    min_slope_span_seconds: float = 300.0

    def __post_init__(self) -> None:
        if self.primary_pool not in AGY_POOLS or self.spillover_pool not in AGY_POOLS:
            raise ValueError("invalid Antigravity pool name")
        if self.primary_pool == self.spillover_pool:
            raise ValueError("primary_pool and spillover_pool must differ")
        if not isinstance(self.primary_model, str) or not self.primary_model.strip():
            raise ValueError("primary_model must be non-empty")
        if not isinstance(self.spillover_model, str) or not self.spillover_model.strip():
            raise ValueError("spillover_model must be non-empty")
        for name in (
            "min_elapsed_seconds",
            "min_weekly_used_pct",
            "pace_enter",
            "pace_leave",
            "burn_ratio_enter",
            "burn_ratio_leave",
            "projected_exhaustion_pct",
            "weekly_high_enter",
            "weekly_high_leave",
            "five_hour_hot_pct",
            "five_hour_cool_pct",
            "lockdown_pct",
            "sonnet_max_weekly_pct",
            "sonnet_max_five_hour_pct",
            "cooldown_seconds",
            "ema_half_life_seconds",
            "burn_lookback_seconds",
            "min_sample_dt_seconds",
            "min_slope_span_seconds",
        ):
            val = getattr(self, name)
            if isinstance(val, bool) or not isinstance(val, int | float) or not math.isfinite(val):
                raise ValueError(f"{name} must be finite")
        if not 0.0 <= self.min_elapsed_seconds <= WEEK_SECONDS:
            raise ValueError("min_elapsed_seconds out of range")
        if not 0.0 <= self.min_weekly_used_pct <= 100.0:
            raise ValueError("min_weekly_used_pct out of range")
        if not 0.0 < self.pace_leave <= self.pace_enter <= 5.0:
            raise ValueError("invalid pace hysteresis band")
        if not 0.0 < self.burn_ratio_leave <= self.burn_ratio_enter <= 10.0:
            raise ValueError("invalid burn ratio hysteresis band")
        if not 0.0 < self.projected_exhaustion_pct <= 100.0:
            raise ValueError("projected_exhaustion_pct out of range")
        if not 0.0 <= self.weekly_high_leave <= self.weekly_high_enter <= 100.0:
            raise ValueError("invalid weekly high hysteresis band")
        if not 0.0 <= self.five_hour_cool_pct <= self.five_hour_hot_pct <= 100.0:
            raise ValueError("invalid 5h hysteresis band")
        if not 0.0 < self.lockdown_pct <= 100.0:
            raise ValueError("lockdown_pct out of range")
        if not 0.0 < self.sonnet_max_weekly_pct <= 100.0 or not 0.0 < self.sonnet_max_five_hour_pct <= 100.0:
            raise ValueError("sonnet headroom limits out of range")
        if self.cooldown_seconds < 0.0 or self.ema_half_life_seconds <= 0.0 or self.burn_lookback_seconds <= 0.0:
            raise ValueError("timing windows must be positive")
        if self.min_sample_dt_seconds <= 0.0 or self.min_slope_span_seconds <= 0.0:
            raise ValueError("sample intervals must be positive")


DEFAULT_CONFIG = LoadBalancerConfig()


@dataclass(frozen=True)
class BurnMetrics:
    burn_rate_pct_per_hour: float | None = None
    sustainable_rate_pct_per_hour: float | None = None
    burn_ratio: float | None = None
    time_to_exhaustion_hours: float | None = None
    hours_to_reset: float | None = None
    projected_end_used_pct: float | None = None
    sample_count: int = 0
    span_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        def r(val: float | None, digits: int = 3) -> float | None:
            return None if val is None or not math.isfinite(val) else round(val, digits)

        return {
            "burn_rate_pct_per_hour": r(self.burn_rate_pct_per_hour, 4),
            "sustainable_rate_pct_per_hour": r(self.sustainable_rate_pct_per_hour, 4),
            "burn_ratio": r(self.burn_ratio, 3),
            "time_to_exhaustion_hours": r(self.time_to_exhaustion_hours, 2),
            "hours_to_reset": r(self.hours_to_reset, 2),
            "projected_end_used_pct": r(self.projected_end_used_pct, 2),
            "sample_count": self.sample_count,
            "span_seconds": round(self.span_seconds, 1),
        }


@dataclass(frozen=True)
class AgyBalanceDecision:
    pool: str | None
    model: str | None
    family: str | None
    task_class: str
    mode: str
    reason: str
    spillover_active: bool
    damped: bool
    diagnostics: Mapping[str, Any]
    skipped: tuple[tuple[str, str], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "pool": self.pool,
            "model": self.model,
            "family": self.family,
            "task_class": self.task_class,
            "mode": self.mode,
            "reason": self.reason,
            "spillover_active": self.spillover_active,
            "damped": self.damped,
            "diagnostics": dict(self.diagnostics),
            "skipped": dict(self.skipped),
        }


# -- safe numeric & JSON helpers --------------------------------------------------------------------------------------


def _close_fd(fd: int) -> None:
    with contextlib.suppress(OSError):
        os.close(fd)


def _exact_num(value: object) -> float | None:
    if type(value) is int and isinstance(value, int):
        return float(value) if -(2**53) < value < 2**53 else None
    if type(value) is float and isinstance(value, float):
        return value if math.isfinite(value) else None
    return None


def _pct_num(value: object) -> float | None:
    num = _exact_num(value)
    return num if num is not None and 0.0 <= num <= 100.0 else None


def _pos_num(value: object) -> float | None:
    num = _exact_num(value)
    return num if num is not None and num > 0.0 else None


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


def _iso_utc(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=UTC).isoformat().replace("+00:00", "Z")


def _too_deep(data: bytes, max_depth: int) -> bool:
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
    stack: list[object] = [root]
    while stack:
        item = stack.pop()
        if isinstance(item, bool):
            continue
        if isinstance(item, float):
            if not math.isfinite(item):
                raise AgyQuotaError("unreadable")
        elif isinstance(item, int):
            if abs(item) >= MAX_SAFE_INT:
                raise AgyQuotaError("unreadable")
        elif isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)


def _parse_strict_json(raw: bytes, *, limit: int, max_depth: int = MAX_JSON_DEPTH) -> dict[str, Any]:
    if len(raw) > limit:
        raise AgyQuotaError("too-large")
    if _too_deep(raw, max_depth):
        raise AgyQuotaError("unreadable")
    try:
        doc = bounded.loads(raw, limit=limit)
    except (UnicodeError, ValueError, RecursionError):
        raise AgyQuotaError("unreadable") from None
    _validate_json_numbers(doc)
    if type(doc) is not dict:
        raise AgyQuotaError("bad-schema")
    return doc


def _safe_json_dumps(payload: object) -> str:
    return json.dumps(payload, separators=(",", ":"), allow_nan=False).replace("::", ":\\u003a")


# -- safe local file operations ---------------------------------------------------------------------------------------


def account_home() -> str:
    return pwd.getpwuid(os.getuid()).pw_dir


def default_cache_path(env: Mapping[str, str] | None = None) -> Path:
    values = os.environ if env is None else env
    given = values.get("XDG_CACHE_HOME", "")
    home = Path(values.get("HOME", str(Path.home())))
    base = Path(given) if given and Path(given).is_absolute() else home / ".cache"
    return base / "safo" / "antigravity-usage.json"


def default_balancer_state_path(env: Mapping[str, str] | None = None) -> Path:
    return highwater.default_path(env).with_name("agy-balancer-state.json")


def default_fafo_snapshot_paths(env: Mapping[str, str] | None = None) -> tuple[Path, ...]:
    """Trusted local FAFO snapshot paths; runtime dir is only consulted for the account's real home."""
    values = os.environ if env is None else env
    home_str = values.get("HOME") or str(Path.home())
    state_path = Path(home_str) / ".local" / "state" / "fafo" / "snapshot.json"
    try:
        real_home = account_home()
    except (KeyError, OSError):
        return (state_path,)
    if os.path.normpath(home_str) == os.path.normpath(real_home):
        return (Path(f"/run/user/{os.getuid()}/fafo/snapshot.json"), state_path)
    return (state_path,)


def _read_trusted_file(path: Path, *, limit: int, strict_0600: bool) -> tuple[bytes, float]:
    """Component-wise O_NOFOLLOW + O_NONBLOCK read with fstat regular-file and permission checks."""
    raw_path = os.fspath(path)
    if "\x00" in raw_path or ".." in Path(raw_path).parts:
        raise AgyQuotaError("untrusted-path")
    parts = Path(os.path.abspath(raw_path)).parts
    if len(parts) < 2 or parts[-1] in ("", ".", ".."):
        raise AgyQuotaError("untrusted-path")
    dir_fd: int | None = None
    file_fd: int | None = None
    uid = os.geteuid()
    try:
        try:
            dir_fd = os.open(parts[0], _O_DIR)
            trust._check_directory(dir_fd, allow_private_group=True)
            for part in parts[1:-1]:
                nxt = os.open(part, _O_DIR, dir_fd=dir_fd)
                _close_fd(dir_fd)
                dir_fd = nxt
                trust._check_directory(dir_fd, allow_private_group=True)
            file_fd = os.open(parts[-1], _O_RO, dir_fd=dir_fd)
        except ConfigError:
            raise AgyQuotaError("untrusted-path") from None
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                raise AgyQuotaError("no-cache") from None
            if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.EACCES, errno.EPERM):
                raise AgyQuotaError("untrusted-path") from None
            raise AgyQuotaError("unreadable") from None
        finally:
            if dir_fd is not None:
                _close_fd(dir_fd)
                dir_fd = None

        before = os.fstat(file_fd)
        if not stat.S_ISREG(before.st_mode) or before.st_uid != uid:
            raise AgyQuotaError("untrusted-path")
        if strict_0600:
            if stat.S_IMODE(before.st_mode) != 0o600:
                raise AgyQuotaError("untrusted-path")
        elif before.st_mode & 0o022:
            raise AgyQuotaError("untrusted-path")
        if before.st_size > limit:
            raise AgyQuotaError("too-large")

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
            raise AgyQuotaError("unreadable") from None
        if total > limit:
            raise AgyQuotaError("too-large")
        after = os.fstat(file_fd)
        if trust._snapshot(before) != trust._snapshot(after) or total != before.st_size:
            raise AgyQuotaError("untrusted-path")
        return b"".join(chunks), float(before.st_mtime)
    finally:
        if file_fd is not None:
            _close_fd(file_fd)
        if dir_fd is not None:
            _close_fd(dir_fd)


def _ensure_private_dir(directory: Path) -> int:
    """Walk/create directory component-wise with O_NOFOLLOW; leaf must be owner-only 0700."""
    raw_dir = os.fspath(directory)
    if "\x00" in raw_dir or ".." in Path(raw_dir).parts:
        raise AgyQuotaError("untrusted-path")
    parts = Path(os.path.abspath(raw_dir)).parts
    if len(parts) < 2:
        raise AgyQuotaError("untrusted-path")
    uid = os.geteuid()
    dir_fd: int | None = None
    try:
        dir_fd = os.open(parts[0], _O_DIR)
        trust._check_directory(dir_fd, allow_private_group=True)
        for index, part in enumerate(parts[1:], start=1):
            is_leaf = index == len(parts) - 1
            try:
                nxt = os.open(part, _O_DIR, dir_fd=dir_fd)
            except FileNotFoundError:
                with contextlib.suppress(FileExistsError):
                    os.mkdir(part, 0o700, dir_fd=dir_fd)
                nxt = os.open(part, _O_DIR, dir_fd=dir_fd)
            _close_fd(dir_fd)
            dir_fd = nxt
            trust._check_directory(dir_fd, allow_private_group=not is_leaf)
            if is_leaf:
                st = os.fstat(dir_fd)
                if st.st_uid != uid or (st.st_mode & 0o077):
                    # Fail closed without mutating permissions on any directory with group/other bits.
                    raise AgyQuotaError("untrusted-path")
        return dir_fd
    except AgyQuotaError:
        if dir_fd is not None:
            _close_fd(dir_fd)
        raise
    except (ConfigError, OSError):
        if dir_fd is not None:
            _close_fd(dir_fd)
        raise AgyQuotaError("untrusted-path") from None


def _acquire_lock(dir_fd: int, lock_name: str, timeout: float = LOCK_WAIT_SECONDS) -> int:
    uid = os.geteuid()
    try:
        fd = os.open(
            lock_name,
            os.O_RDWR | os.O_CREAT | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
            0o600,
            dir_fd=dir_fd,
        )
    except OSError:
        raise AgyQuotaError("untrusted-path") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o600:
            raise AgyQuotaError("untrusted-path")
        deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return fd
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise AgyQuotaError("lock-busy") from None
                time.sleep(0.01)
    except BaseException:
        _close_fd(fd)
        raise


def _check_existing_target_0600(dir_fd: int, name: str) -> bytes | None:
    """If `name` exists inside `dir_fd`, verify it is a regular user-owned 0600 file and return its bytes."""
    uid = os.geteuid()
    try:
        fd = os.open(name, _O_RO, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    except OSError:
        raise AgyQuotaError("untrusted-path") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != uid or stat.S_IMODE(st.st_mode) != 0o600:
            raise AgyQuotaError("untrusted-path")
        if st.st_size > CACHE_MAX_BYTES:
            return None
        chunks: list[bytes] = []
        total = 0
        while total <= CACHE_MAX_BYTES:
            chunk = os.read(fd, min(65_536, CACHE_MAX_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        return None if total > CACHE_MAX_BYTES else b"".join(chunks)
    except OSError:
        return None
    finally:
        _close_fd(fd)


def _atomic_write_0600(dir_fd: int, name: str, payload: bytes) -> None:
    if len(payload) > CACHE_MAX_BYTES:
        raise AgyQuotaError("too-large")
    tmp = f".{name}.{secrets.token_hex(12)}.tmp"
    fd = os.open(
        tmp,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
        0o600,
        dir_fd=dir_fd,
    )
    try:
        try:
            os.fchmod(fd, 0o600)
            view = memoryview(payload)
            written = 0
            while written < len(payload):
                count = os.write(fd, view[written:])
                if count <= 0:
                    raise OSError("short write")
                written += count
            os.fsync(fd)
        finally:
            _close_fd(fd)
        os.replace(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        os.fsync(dir_fd)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp, dir_fd=dir_fd)
        raise


# -- documented local snapshot parsers --------------------------------------------------------------------------------


def _extract_used_pct(row: Mapping[str, Any]) -> float | None:
    for key in ("used_pct", "used_percent"):
        if key in row:
            return _pct_num(row[key])
    if "remaining_fraction" in row:
        rem = _exact_num(row["remaining_fraction"])
        if rem is None or not 0.0 <= rem <= 1.0:
            return None
        return round(min(100.0, max(0.0, (1.0 - rem) * 100.0)), 4)
    return None


def _extract_resets_at(row: Mapping[str, Any], captured_at: float, now: float) -> float | None:
    if row.get("resets_at") is not None:
        ts = _pos_num(row["resets_at"])
        if ts is None or ts > now + MAX_RESET_HORIZON_S:
            raise AgyQuotaError("bad-schema")
        return ts
    if row.get("reset_time") is not None:
        ts = _parse_iso_timestamp(row["reset_time"])
        if ts is None or ts > now + MAX_RESET_HORIZON_S:
            raise AgyQuotaError("bad-schema")
        return ts
    if row.get("resets_in_s") is not None:
        delta = _pos_num(row["resets_in_s"])
        if delta is None or delta > MAX_RESET_HORIZON_S:
            raise AgyQuotaError("bad-schema")
        return captured_at + delta
    return None


def parse_fafo_snapshot(doc: Mapping[str, Any], now: float) -> NormalizedQuota:
    """Parse Antigravity buckets from a documented FAFO snapshot.json document."""
    quota = doc.get("quota") if isinstance(doc.get("quota"), Mapping) else doc
    if not isinstance(quota, Mapping):
        raise AgyQuotaError("bad-schema")
    agy = quota.get("antigravity")
    if not isinstance(agy, Mapping) or not agy:
        raise AgyQuotaError("bad-schema")

    doc_stamp = _pos_num(highwater.first_timestamp(agy.get("captured_at"), agy.get("as_of"), doc.get("captured_at")))
    buckets: dict[str, BucketSnapshot] = {}
    newest_stamp: float | None = doc_stamp

    for raw_key, raw_val in agy.items():
        if not isinstance(raw_key, str) or raw_key not in _SNAPSHOT_BUCKETS:
            continue
        if not isinstance(raw_val, Mapping):
            continue
        bucket_id, pool, window = _SNAPSHOT_BUCKETS[raw_key]
        if bucket_id in buckets:
            continue
        used_pct = _extract_used_pct(raw_val)
        if used_pct is None:
            continue
        raw_ts = highwater.first_timestamp(raw_val.get("captured_at"), raw_val.get("as_of"), doc_stamp)
        captured_at = _pos_num(raw_ts)
        if captured_at is None:
            continue
        try:
            resets_at = _extract_resets_at(raw_val, captured_at, now)
        except AgyQuotaError:
            continue
        is_stale = bool(raw_val.get("stale", False)) or (now - captured_at > STALE_SECONDS)
        if captured_at > now + FUTURE_SKEW_SECONDS:
            continue
        buckets[bucket_id] = BucketSnapshot(
            bucket_id=bucket_id,
            pool=pool,
            window=window,
            used_pct=used_pct,
            resets_at=resets_at,
            captured_at=captured_at,
            stale=is_stale,
        )
        if newest_stamp is None or captured_at > newest_stamp:
            newest_stamp = captured_at

    if not buckets or newest_stamp is None:
        raise AgyQuotaError("bad-schema")
    return NormalizedQuota(captured_at=newest_stamp, source="fafo-snapshot", buckets=buckets)


def parse_agy_usage_json(doc: Mapping[str, Any], now: float, *, file_mtime: float | None = None) -> NormalizedQuota:
    """Parse raw `agy usage --json` output into normalized Antigravity buckets."""
    if doc.get("status") != "SUCCESS":
        raise AgyQuotaError("bad-schema")
    command = doc.get("command")
    if not isinstance(command, Mapping) or command.get("name") != "usage":
        raise AgyQuotaError("bad-schema")
    data = command.get("data")
    if not isinstance(data, Mapping):
        raise AgyQuotaError("bad-schema")
    groups = data.get("groups")
    if not isinstance(groups, list) or not 1 <= len(groups) <= 16:
        raise AgyQuotaError("bad-schema")

    raw_doc_stamp = highwater.first_timestamp(
        data.get("captured_at"), command.get("captured_at"), doc.get("captured_at"), doc.get("as_of")
    )
    doc_stamp = (
        _pos_num(raw_doc_stamp) if raw_doc_stamp is not None else (file_mtime if file_mtime is not None else now)
    )
    if doc_stamp is None or not math.isfinite(doc_stamp):
        raise AgyQuotaError("bad-schema")

    buckets: dict[str, BucketSnapshot] = {}
    newest_stamp = doc_stamp
    for group in groups:
        if not isinstance(group, Mapping):
            raise AgyQuotaError("bad-schema")
        raw_buckets = group.get("buckets")
        if not isinstance(raw_buckets, list) or len(raw_buckets) > 32:
            raise AgyQuotaError("bad-schema")
        for bucket in raw_buckets:
            if not isinstance(bucket, Mapping):
                raise AgyQuotaError("bad-schema")
            bid = bucket.get("id")
            if not isinstance(bid, str) or bid not in _SNAPSHOT_BUCKETS:
                continue
            bucket_id, pool, window = _SNAPSHOT_BUCKETS[bid]
            if bucket_id in buckets:
                raise AgyQuotaError("bad-schema")
            used_pct = _extract_used_pct(bucket)
            if used_pct is None:
                continue
            raw_b_ts = highwater.first_timestamp(bucket.get("captured_at"), group.get("captured_at"))
            if raw_b_ts is not None:
                captured_at = _pos_num(raw_b_ts)
                if captured_at is None:
                    continue
            else:
                captured_at = doc_stamp
            if captured_at > now + FUTURE_SKEW_SECONDS:
                continue
            try:
                resets_at = _extract_resets_at(bucket, captured_at, now)
            except AgyQuotaError:
                continue
            is_stale = bool(bucket.get("stale", False)) or (now - captured_at > STALE_SECONDS)
            buckets[bucket_id] = BucketSnapshot(
                bucket_id=bucket_id,
                pool=pool,
                window=window,
                used_pct=used_pct,
                resets_at=resets_at,
                captured_at=captured_at,
                stale=is_stale,
            )
            if captured_at > newest_stamp:
                newest_stamp = captured_at

    if not buckets:
        raise AgyQuotaError("bad-schema")
    return NormalizedQuota(captured_at=newest_stamp, source="agy-usage-json", buckets=buckets)


def parse_fafo_views(doc: Mapping[str, Any], now: float) -> NormalizedQuota:
    """Parse Antigravity rows from a documented FAFO prepared views.json document."""
    generated = _pos_num(doc.get("generated"))
    quota_list = doc.get("quota")
    if generated is None or not isinstance(quota_list, list) or generated > now + FUTURE_SKEW_SECONDS:
        raise AgyQuotaError("bad-schema")

    buckets: dict[str, BucketSnapshot] = {}
    for entry in quota_list[:32]:
        if not isinstance(entry, Mapping):
            continue
        name = entry.get("name")
        if name not in ("agy gemini", "agy 3p"):
            continue
        entry_stale = bool(entry.get("stale", False))
        windows = entry.get("windows")
        if not isinstance(windows, list):
            continue
        for win in windows[:16]:
            if not isinstance(win, Mapping):
                continue
            wname = win.get("name")
            if not isinstance(wname, str) or wname not in _SNAPSHOT_BUCKETS:
                continue
            text = win.get("text")
            if not isinstance(text, str):
                continue
            pct_match = _VIEWS_PCT.search(text)
            if pct_match is None:
                continue
            used_pct = _pct_num(float(pct_match.group(1)))
            if used_pct is None:
                continue
            resets_at: float | None = None
            res_match = _VIEWS_RESETS.search(text)
            if res_match is not None:
                days = int(res_match.group(1) or 0)
                hours = int(res_match.group(2) or 0)
                mins = int(res_match.group(3) or 0)
                delta = float(days * 86_400 + hours * 3600 + mins * 60)
                if 0.0 < delta <= MAX_RESET_HORIZON_S:
                    resets_at = generated + delta
            bucket_id, pool, window = _SNAPSHOT_BUCKETS[wname]
            is_stale = entry_stale or bool(win.get("stale", False)) or (now - generated > STALE_SECONDS)
            buckets[bucket_id] = BucketSnapshot(
                bucket_id=bucket_id,
                pool=pool,
                window=window,
                used_pct=used_pct,
                resets_at=resets_at,
                captured_at=generated,
                stale=is_stale,
            )

    if not buckets:
        raise AgyQuotaError("bad-schema")
    return NormalizedQuota(captured_at=generated, source="fafo-views", buckets=buckets)


def parse_local_snapshot_bytes(raw: bytes, now: float, *, file_mtime: float | None = None) -> NormalizedQuota:
    """Parse any supported documented local Antigravity quota JSON snapshot."""
    if not math.isfinite(now):
        raise AgyQuotaError("bad-schema")
    doc = _parse_strict_json(raw, limit=SNAPSHOT_MAX_BYTES)
    if doc.get("status") == "SUCCESS" and isinstance(doc.get("command"), Mapping):
        return parse_agy_usage_json(doc, now, file_mtime=file_mtime)
    if isinstance(doc.get("quota"), list) and "generated" in doc:
        return parse_fafo_views(doc, now)
    return parse_fafo_snapshot(doc, now)


# -- monotonic history ring buffer & cache sync -----------------------------------------------------------------------


def _parse_history_map(raw_history: object) -> dict[str, list[HistorySample]]:
    out: dict[str, list[HistorySample]] = {POOL_GEMINI: [], POOL_SONNET: []}
    if not isinstance(raw_history, Mapping):
        return out
    for pool in AGY_POOLS:
        rows = raw_history.get(pool)
        if not isinstance(rows, list):
            continue
        parsed: list[HistorySample] = []
        last_ts = -1.0
        for item in rows[-MAX_HISTORY_SAMPLES:]:
            if not isinstance(item, Mapping):
                continue
            ts = _pos_num(item.get("ts"))
            wk = _pct_num(item.get("weekly_used_pct"))
            fh_raw = item.get("five_hour_used_pct")
            fh = None if fh_raw is None else _pct_num(fh_raw)
            res_raw = item.get("weekly_resets_at")
            res = None if res_raw is None else _pos_num(res_raw)
            if ts is None or wk is None or (fh_raw is not None and fh is None) or (res_raw is not None and res is None):
                continue
            if ts <= last_ts:
                continue
            parsed.append(HistorySample(ts=ts, weekly_used_pct=wk, five_hour_used_pct=fh, weekly_resets_at=res))
            last_ts = ts
        out[pool] = parsed
    return out


def _update_history(
    existing: dict[str, list[HistorySample]],
    normalized: NormalizedQuota,
) -> dict[str, list[HistorySample]]:
    updated: dict[str, list[HistorySample]] = {p: list(existing.get(p, ())) for p in AGY_POOLS}
    by_pool: dict[str, dict[str, BucketSnapshot]] = {POOL_GEMINI: {}, POOL_SONNET: {}}
    for snap in normalized.buckets.values():
        by_pool[snap.pool][snap.window] = snap

    for pool in AGY_POOLS:
        wk = by_pool[pool].get("weekly")
        if wk is None or wk.stale:
            continue
        fh = by_pool[pool].get("5h")
        fh_pct = None if (fh is None or fh.stale) else fh.used_pct
        samples = updated[pool]
        if samples:
            prev = samples[-1]
            if (
                wk.resets_at is not None
                and prev.weekly_resets_at is not None
                and wk.resets_at - prev.weekly_resets_at > CYCLE_RESET_JITTER_S
            ):
                # New weekly reset cycle: start a clean burn-rate history series.
                samples = []
            elif wk.captured_at <= prev.ts:
                updated[pool] = samples[-MAX_HISTORY_SAMPLES:]
                continue
        samples.append(
            HistorySample(
                ts=wk.captured_at,
                weekly_used_pct=wk.used_pct,
                five_hour_used_pct=fh_pct,
                weekly_resets_at=wk.resets_at,
            )
        )
        updated[pool] = samples[-MAX_HISTORY_SAMPLES:]
    return updated


def _build_cache_doc(
    normalized: NormalizedQuota,
    history: Mapping[str, Sequence[HistorySample]],
    now: float,
) -> dict[str, Any]:
    def bucket_row(snap: BucketSnapshot) -> dict[str, Any]:
        # Preserve staleness explicitly: a stale-flagged bucket with a recent as_of must never look fresh on read.
        effective_ts = min(snap.captured_at, now - STALE_SECONDS - 1.0) if snap.stale else snap.captured_at
        row: dict[str, Any] = {
            "id": snap.bucket_id,
            "remaining_fraction": snap.remaining_fraction(),
            "used_percent": round(snap.used_pct, 4),
            "captured_at": round(effective_ts, 3),
        }
        if snap.resets_at is not None:
            row["resets_at"] = round(snap.resets_at, 3)
            row["reset_time"] = _iso_utc(snap.resets_at)
        return row

    gem_buckets = [bucket_row(normalized.buckets[k]) for k in (_GEM_5H, _GEM_WEEKLY) if k in normalized.buckets]
    tp_buckets = [bucket_row(normalized.buckets[k]) for k in ("3p-5h", "3p-weekly") if k in normalized.buckets]
    groups: list[dict[str, Any]] = []
    if gem_buckets:
        groups.append({"buckets": gem_buckets})
    if tp_buckets:
        groups.append({"buckets": tp_buckets})

    return {
        "status": "SUCCESS",
        "source": normalized.source if normalized.source in VALID_SOURCES else "cli-update",
        "captured_at": round(normalized.captured_at, 3),
        "updated_at": round(now, 3),
        "command": {
            "name": "usage",
            "data": {
                "captured_at": round(normalized.captured_at, 3),
                "groups": groups,
            },
        },
        "history": {pool: [s.to_dict() for s in history.get(pool, ())[-MAX_HISTORY_SAMPLES:]] for pool in AGY_POOLS},
    }


def _discover_source(env: Mapping[str, str] | None = None) -> tuple[bytes, float]:
    for path in default_fafo_snapshot_paths(env):
        try:
            return _read_trusted_file(path, limit=SNAPSHOT_MAX_BYTES, strict_0600=False)
        except AgyQuotaError as err:
            if err.reason == "no-cache":
                continue
            raise
    raise AgyQuotaError("no-cache")


def sync_cache(
    cache_path: Path | None = None,
    *,
    source_path: Path | None = None,
    raw_source: bytes | None = None,
    now: float | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Ingest a documented local quota snapshot and atomically write strict-0600 antigravity-usage.json."""
    clock = time.time() if now is None else now
    if not math.isfinite(clock):
        raise AgyQuotaError("bad-schema")

    if raw_source is not None:
        raw, mtime = raw_source, None
    elif source_path is not None:
        raw, mtime = _read_trusted_file(source_path, limit=SNAPSHOT_MAX_BYTES, strict_0600=False)
    else:
        raw, mtime = _discover_source(env)

    normalized = parse_local_snapshot_bytes(raw, clock, file_mtime=mtime)
    if not any(not b.stale for b in normalized.buckets.values()):
        raise AgyQuotaError("stale")

    target = cache_path if cache_path is not None else default_cache_path(env)
    if target.name in ("", ".", ".."):
        raise AgyQuotaError("untrusted-path")

    dir_fd = _ensure_private_dir(target.parent)
    lock_fd: int | None = None
    try:
        lock_fd = _acquire_lock(dir_fd, f"{target.name}.lock")
        existing_raw = _check_existing_target_0600(dir_fd, target.name)
        existing_history: dict[str, list[HistorySample]] = {POOL_GEMINI: [], POOL_SONNET: []}
        if existing_raw is not None:
            with contextlib.suppress(AgyQuotaError):
                prev_doc = _parse_strict_json(existing_raw, limit=CACHE_MAX_BYTES)
                existing_history = _parse_history_map(prev_doc.get("history"))
                prev_norm = parse_agy_usage_json(prev_doc, clock)
                merged_buckets = dict(normalized.buckets)
                for bid, prev_b in prev_norm.buckets.items():
                    if (
                        prev_b.window == "5h"
                        and prev_b.used_pct >= 100.0
                        and (prev_b.resets_at is None or clock < prev_b.resets_at)
                    ):
                        cur_b = merged_buckets.get(bid)
                        if cur_b is None or cur_b.stale or cur_b.used_pct < 100.0:
                            merged_buckets[bid] = prev_b
                if merged_buckets != dict(normalized.buckets):
                    normalized = replace(normalized, buckets=merged_buckets)

        history = _update_history(existing_history, normalized)
        doc = _build_cache_doc(normalized, history, clock)
        payload = (_safe_json_dumps(doc) + "\n").encode("utf-8")
        _atomic_write_0600(dir_fd, target.name, payload)
        return doc
    finally:
        if lock_fd is not None:
            _close_fd(lock_fd)
        _close_fd(dir_fd)


def maybe_sync_default_cache(*, now: float, env: Mapping[str, str] | None = None) -> bool:
    """Refresh `~/.cache/safo/antigravity-usage.json` from a trusted local FAFO snapshot if newer or absent.

    Never masks an unsafe existing cache file (symlink/bad-mode), never fabricates data when absent/stale.
    """
    target = default_cache_path(env)
    snap_path: Path | None = None
    snap_mtime: float | None = None
    for candidate in default_fafo_snapshot_paths(env):
        try:
            st = os.lstat(candidate)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and not (st.st_mode & 0o022):
            snap_path = candidate
            snap_mtime = float(st.st_mtime)
        break
    if snap_path is None or snap_mtime is None:
        return False

    try:
        cache_st = os.lstat(target)
    except FileNotFoundError:
        cache_st = None
    except OSError:
        return False

    if cache_st is not None:
        if (
            not stat.S_ISREG(cache_st.st_mode)
            or cache_st.st_uid != os.geteuid()
            or stat.S_IMODE(cache_st.st_mode) != 0o600
        ):
            # Leave unsafe cache untouched so the reader reports untrusted-path fail-closed.
            return False
        if cache_st.st_mtime >= snap_mtime and (now - cache_st.st_mtime) <= STALE_SECONDS / 2:
            return False

    try:
        sync_cache(target, source_path=snap_path, now=now, env=env)
        return True
    except (AgyQuotaError, OSError):
        return False


def read_fafo_snapshot_cache_bytes(*, now: float, env: Mapping[str, str] | None = None) -> tuple[bytes, float] | None:
    """Read a fresh trusted local FAFO snapshot into normalized cache JSON bytes without mutating disk."""
    if not math.isfinite(now):
        return None
    try:
        raw, mtime = _discover_source(env)
        normalized = parse_local_snapshot_bytes(raw, now, file_mtime=mtime)
    except AgyQuotaError:
        return None
    if not any(not b.stale for b in normalized.buckets.values()):
        return None
    doc = _build_cache_doc(normalized, {}, now)
    return (_safe_json_dumps(doc) + "\n").encode("utf-8"), mtime


def read_cache_history(cache_path: Path) -> dict[str, tuple[HistorySample, ...]]:
    """Read validated monotonic history samples from a strict-0600 antigravity-usage.json cache."""
    try:
        raw, _ = _read_trusted_file(cache_path, limit=CACHE_MAX_BYTES, strict_0600=True)
        doc = _parse_strict_json(raw, limit=CACHE_MAX_BYTES)
    except AgyQuotaError:
        return {POOL_GEMINI: (), POOL_SONNET: ()}
    parsed = _parse_history_map(doc.get("history"))
    return {pool: tuple(parsed[pool]) for pool in AGY_POOLS}


# -- proactive burn-rate projection & hysteresis state ----------------------------------------------------------------


def compute_burn_metrics(
    samples: Sequence[HistorySample],
    *,
    weekly_used_pct: float,
    resets_at: float | None,
    now: float,
    cfg: LoadBalancerConfig = DEFAULT_CONFIG,
) -> BurnMetrics:
    """Compute time-weighted EMA burn-rate slope and exhaustion projection from monotonic samples."""
    if not math.isfinite(now) or not math.isfinite(weekly_used_pct) or not 0.0 <= weekly_used_pct <= 100.0:
        return BurnMetrics()
    hours_to_reset: float | None = None
    sustainable_rate: float | None = None
    remaining_pct = max(0.0, 100.0 - weekly_used_pct)
    if resets_at is not None and math.isfinite(resets_at) and now < resets_at <= now + WEEK_SECONDS:
        hours_to_reset = (resets_at - now) / 3600.0
        if hours_to_reset > 0.0:
            sustainable_rate = remaining_pct / hours_to_reset

    cutoff = now - cfg.burn_lookback_seconds
    points: list[tuple[float, float]] = []
    for sample in samples:
        if not (math.isfinite(sample.ts) and math.isfinite(sample.weekly_used_pct)):
            continue
        if sample.ts < cutoff or sample.ts > now:
            continue
        if (
            resets_at is not None
            and sample.weekly_resets_at is not None
            and abs(sample.weekly_resets_at - resets_at) > CYCLE_RESET_JITTER_S
        ):
            continue
        if points and sample.ts <= points[-1][0]:
            continue
        points.append((sample.ts, sample.weekly_used_pct))

    if not points or now > points[-1][0]:
        points.append((now, weekly_used_pct))

    if len(points) < 2:
        return BurnMetrics(
            sustainable_rate_pct_per_hour=sustainable_rate,
            hours_to_reset=hours_to_reset,
            sample_count=len(points),
            span_seconds=0.0,
        )

    ema: float | None = None
    valid_intervals = 0
    first_used_ts: float | None = None
    last_used_ts: float | None = None
    prev_ts, prev_used = points[0]
    for cur_ts, cur_used in points[1:]:
        dt = cur_ts - prev_ts
        if dt < cfg.min_sample_dt_seconds:
            continue
        du = max(0.0, cur_used - prev_used)
        rate = du / (dt / 3600.0)
        if not math.isfinite(rate):
            prev_ts, prev_used = cur_ts, cur_used
            continue
        if ema is None:
            ema = rate
            first_used_ts = prev_ts
        else:
            alpha = 1.0 - math.exp(-math.log(2.0) * dt / cfg.ema_half_life_seconds)
            ema = alpha * rate + (1.0 - alpha) * ema
        last_used_ts = cur_ts
        valid_intervals += 1
        prev_ts, prev_used = cur_ts, cur_used

    span = 0.0 if (first_used_ts is None or last_used_ts is None) else max(0.0, last_used_ts - first_used_ts)
    if ema is None or valid_intervals == 0 or span < cfg.min_slope_span_seconds:
        return BurnMetrics(
            sustainable_rate_pct_per_hour=sustainable_rate,
            hours_to_reset=hours_to_reset,
            sample_count=len(points),
            span_seconds=span,
        )

    tte_hours: float | None = None
    projected_end: float | None = None
    burn_ratio: float | None = None
    if ema > 0.0:
        tte_hours = remaining_pct / ema
        if hours_to_reset is not None and hours_to_reset > 0.0:
            projected_end = min(200.0, weekly_used_pct + ema * hours_to_reset)
            if sustainable_rate is not None and sustainable_rate > 0.0:
                burn_ratio = ema / sustainable_rate
            elif remaining_pct <= 0.0:
                burn_ratio = 99.9
    elif hours_to_reset is not None:
        projected_end = weekly_used_pct
        burn_ratio = 0.0

    return BurnMetrics(
        burn_rate_pct_per_hour=ema,
        sustainable_rate_pct_per_hour=sustainable_rate,
        burn_ratio=burn_ratio,
        time_to_exhaustion_hours=tte_hours,
        hours_to_reset=hours_to_reset,
        projected_end_used_pct=projected_end,
        sample_count=len(points),
        span_seconds=span,
    )


def _read_balancer_state(path: Path) -> dict[str, Any]:
    try:
        raw, _ = _read_trusted_file(path, limit=STATE_MAX_BYTES, strict_0600=True)
        doc = _parse_strict_json(raw, limit=STATE_MAX_BYTES)
    except AgyQuotaError:
        return {}
    if not isinstance(doc.get("spillover_active"), bool):
        return {}
    return doc


def _save_balancer_state(path: Path, state: Mapping[str, Any]) -> None:
    dir_fd = _ensure_private_dir(path.parent)
    lock_fd: int | None = None
    try:
        lock_fd = _acquire_lock(dir_fd, f"{path.name}.lock")
        payload = (_safe_json_dumps(dict(state)) + "\n").encode("utf-8")
        _atomic_write_0600(dir_fd, path.name, payload)
    finally:
        if lock_fd is not None:
            _close_fd(lock_fd)
        _close_fd(dir_fd)


def _sonnet_health(reading: PoolReading | None, cfg: LoadBalancerConfig) -> tuple[bool, str]:
    if reading is None:
        return False, "no-reading"
    if not reading.available or reading.mode == "unknown":
        return False, reading.reason or "unavailable"
    if reading.mode == "lockdown":
        return False, "lockdown"
    if reading.weekly is not None and reading.weekly.used_percent >= cfg.lockdown_pct:
        return False, "lockdown"
    if reading.five_hour is not None and reading.five_hour.used_percent >= cfg.lockdown_pct:
        return False, "lockdown"
    if reading.five_hour is not None and reading.five_hour.used_percent >= cfg.sonnet_max_five_hour_pct:
        return False, "five-hour-hot"
    if reading.weekly is not None and reading.weekly.used_percent >= cfg.sonnet_max_weekly_pct:
        return False, "weekly-hot"
    return True, "ok"


def _damped_weekly_pace(
    used_pct: float, resets_at: float | None, now: float, min_elapsed_s: float
) -> tuple[float | None, float | None]:
    if resets_at is None or not math.isfinite(resets_at):
        return (0.0, 0.0) if used_pct == 0.0 else (None, None)
    remaining_s = resets_at - now
    if not 0.0 < remaining_s <= WEEK_SECONDS:
        return None, None
    elapsed_s = max(0.0, WEEK_SECONDS - remaining_s)
    effective_elapsed_s = max(elapsed_s, min_elapsed_s)
    if effective_elapsed_s <= 0.0:
        return (0.0 if used_pct == 0.0 else 99.9), elapsed_s
    return round((used_pct * WEEK_SECONDS) / (100.0 * effective_elapsed_s), 6), elapsed_s


def _is_locked(reading: PoolReading, cfg: LoadBalancerConfig) -> bool:
    if reading.mode == "lockdown":
        return True
    if reading.weekly is not None and reading.weekly.used_percent >= cfg.lockdown_pct:
        return True
    return reading.five_hour is not None and reading.five_hour.used_percent >= cfg.lockdown_pct


def _is_5h_hot(reading: PoolReading, cfg: LoadBalancerConfig) -> bool:
    return reading.five_hour is not None and reading.five_hour.used_percent >= cfg.five_hour_hot_pct


def balance_antigravity(
    task_class: str,
    readings: Mapping[str, PoolReading],
    *,
    history: Mapping[str, Sequence[HistorySample]] | None = None,
    now: float,
    state: Mapping[str, Any] | None = None,
    author_family: str | None = None,
    data_class: str = "private",
    local_available: bool = False,
    cfg: LoadBalancerConfig = DEFAULT_CONFIG,
    router_config: Mapping[str, Any] | None = None,
    active_3p: int = 0,
) -> tuple[AgyBalanceDecision, dict[str, Any]]:
    """Pure proactive, early-window-damped Antigravity multi-pool balancer with hysteresis."""
    if type(task_class) is not str or task_class not in VALID_AGY_TASK_CLASSES:
        raise ValueError(f"unknown task class: {task_class!r}")
    if type(data_class) is not str or data_class not in VALID_DATA_CLASSES:
        raise ValueError(f"unknown data class: {data_class!r}")
    if not math.isfinite(now):
        raise ValueError("now must be finite")

    prev_state = dict(state or {})
    norm_author: str | None = None
    if author_family is not None:
        if type(author_family) is not str or author_family.strip().lower() not in VALID_FAMILIES:
            if task_class in ("second-review", "reviewer") or may_use_cyber_tier(task_class):
                return (
                    AgyBalanceDecision(
                        pool=None,
                        model=None,
                        family=None,
                        task_class=task_class,
                        mode="unknown",
                        reason="author-family-required",
                        spillover_active=False,
                        damped=False,
                        diagnostics={},
                    ),
                    prev_state,
                )
            raise ValueError("invalid author_family")
        norm_author = author_family.strip().lower()

    if task_class == "merge-ci-wait":
        return (
            AgyBalanceDecision(
                pool=None,
                model=None,
                family=None,
                task_class=task_class,
                mode="normal",
                reason="script-only",
                spillover_active=False,
                damped=False,
                diagnostics={},
            ),
            prev_state,
        )

    # Privacy boundary: private/sensitive material never leaves local inference.
    if data_class in ("private", "sensitive") or task_class == "text-local":
        if task_class in LOCAL_ALLOWED_CLASSES:
            if local_available:
                return (
                    AgyBalanceDecision(
                        pool="llm-local",
                        model=None,
                        family="local",
                        task_class=task_class,
                        mode="normal",
                        reason="local-preferred",
                        spillover_active=False,
                        damped=False,
                        diagnostics={"data_class": data_class},
                    ),
                    prev_state,
                )
            return (
                AgyBalanceDecision(
                    pool=None,
                    model=None,
                    family=None,
                    task_class=task_class,
                    mode="unknown",
                    reason="local-pool-unavailable",
                    spillover_active=False,
                    damped=False,
                    diagnostics={"data_class": data_class},
                    skipped=(("llm-local", "unavailable"),),
                ),
                prev_state,
            )
        return (
            AgyBalanceDecision(
                pool=None,
                model=None,
                family=None,
                task_class=task_class,
                mode="unknown",
                reason="local-only-unsupported",
                spillover_active=False,
                damped=False,
                diagnostics={"data_class": data_class},
            ),
            prev_state,
        )

    gem = readings.get(cfg.primary_pool)
    sonnet = readings.get(cfg.spillover_pool)
    sonnet_ok, sonnet_reason = _sonnet_health(sonnet, cfg)
    if sonnet_ok and sonnet is not None:
        denial = router.third_party_denial(sonnet, active_3p, router_config or {})
        if denial:
            sonnet_ok, sonnet_reason = False, denial
    gem_samples = (history or {}).get(cfg.primary_pool, ())

    # Build diagnostics for both pools without fabricating healthy data on missing/stale readings.
    gem_weekly = None if (gem is None or gem.weekly is None) else gem.weekly.used_percent
    gem_5h = None if (gem is None or gem.five_hour is None) else gem.five_hour.used_percent
    gem_resets = None if (gem is None or gem.weekly is None) else gem.weekly.resets_at
    damped_pace: float | None = None
    elapsed_s: float | None = None
    burn = BurnMetrics()
    if gem is not None and gem.mode != "unknown" and gem_weekly is not None:
        damped_pace, elapsed_s = _damped_weekly_pace(gem_weekly, gem_resets, now, cfg.min_elapsed_seconds)
        burn = compute_burn_metrics(gem_samples, weekly_used_pct=gem_weekly, resets_at=gem_resets, now=now, cfg=cfg)

    base_diag: dict[str, Any] = {
        "gemini": {
            "pool": cfg.primary_pool,
            "mode": "unknown" if gem is None else gem.mode,
            "reason": "no-reading" if gem is None else gem.reason,
            "available": False if gem is None else gem.available,
            "weekly_used_pct": gem_weekly,
            "five_hour_used_pct": gem_5h,
            "damped_pace": damped_pace,
            "elapsed_seconds": None if elapsed_s is None else round(elapsed_s, 1),
            "age": None if gem is None else gem.age,
            "burn": burn.to_dict(),
        },
        "sonnet_3p": {
            "pool": cfg.spillover_pool,
            "mode": "unknown" if sonnet is None else sonnet.mode,
            "reason": "no-reading" if sonnet is None else sonnet.reason,
            "available": False if sonnet is None else sonnet.available,
            "healthy": sonnet_ok,
            "health_reason": sonnet_reason,
            "weekly_used_pct": None if (sonnet is None or sonnet.weekly is None) else sonnet.weekly.used_percent,
            "five_hour_used_pct": None
            if (sonnet is None or sonnet.five_hour is None)
            else sonnet.five_hour.used_percent,
            "age": None if sonnet is None else sonnet.age,
        },
    }

    # Cyber-tier classes must never be downgraded to a non-cyber Antigravity pool regardless of author_family.
    if may_use_cyber_tier(task_class):
        if norm_author is None:
            return (
                AgyBalanceDecision(
                    pool=None,
                    model=None,
                    family=None,
                    task_class=task_class,
                    mode="unknown",
                    reason="author-family-required",
                    spillover_active=False,
                    damped=False,
                    diagnostics=base_diag,
                ),
                prev_state,
            )
        return (
            AgyBalanceDecision(
                pool=None,
                model=None,
                family=None,
                task_class=task_class,
                mode="unknown",
                reason="cyber-tier-requires-cyber-pool",
                spillover_active=False,
                damped=False,
                diagnostics=base_diag,
            ),
            prev_state,
        )

    # Lead ALWAYS stays Antigravity Gemini; never shifts to 3P Sonnet.
    if task_class == "lead":
        lead_model = (router_config or {}).get("lead_model", agyrun.NEON_MEDIUM)
        if gem is None or gem.mode == "unknown" or not gem.available:
            gem_mode = "unknown" if gem is None else gem.mode
            gem_why = "no-reading" if gem is None else gem.reason
            reason = (
                "lead-pinned-gemini-lockdown"
                if (gem is not None and _is_locked(gem, cfg))
                else f"lead-pinned-gemini-telemetry-{gem_why}"
            )
            return (
                AgyBalanceDecision(
                    pool=cfg.primary_pool,
                    model=lead_model,
                    family="google",
                    task_class=task_class,
                    mode=gem_mode,
                    reason=reason,
                    spillover_active=False,
                    damped=False,
                    diagnostics=base_diag,
                ),
                prev_state,
            )
        return (
            AgyBalanceDecision(
                pool=cfg.primary_pool,
                model=lead_model,
                family="google",
                task_class=task_class,
                mode=gem.mode,
                reason="lead-pinned-gemini",
                spillover_active=False,
                damped=False,
                diagnostics=base_diag,
            ),
            prev_state,
        )

    # Cross-family reviewer preference when healthy.
    if task_class in ("reviewer", "second-review"):
        if task_class == "second-review" and norm_author is None:
            return (
                AgyBalanceDecision(
                    pool=None,
                    model=None,
                    family=None,
                    task_class=task_class,
                    mode="unknown",
                    reason="author-family-required",
                    spillover_active=False,
                    damped=False,
                    diagnostics=base_diag,
                ),
                prev_state,
            )
        effective_author = norm_author or "google"
        skipped_rev: dict[str, str] = {}
        if effective_author == "google":
            skipped_rev[cfg.primary_pool] = "same-author-family"
            if sonnet_ok and sonnet is not None:
                return (
                    AgyBalanceDecision(
                        pool=cfg.spillover_pool,
                        model=cfg.spillover_model,
                        family="anthropic",
                        task_class=task_class,
                        mode=sonnet.mode,
                        reason="cross-family-reviewer",
                        spillover_active=False,
                        damped=False,
                        diagnostics=base_diag,
                        skipped=tuple(sorted(skipped_rev.items())),
                    ),
                    prev_state,
                )
            skipped_rev[cfg.spillover_pool] = sonnet_reason
            return (
                AgyBalanceDecision(
                    pool=None,
                    model=None,
                    family=None,
                    task_class=task_class,
                    mode="unknown",
                    reason="no-independent-reviewer",
                    spillover_active=False,
                    damped=False,
                    diagnostics={**base_diag, "escalation": {"recommended_overflow": "codex-general"}},
                    skipped=tuple(sorted(skipped_rev.items())),
                ),
                prev_state,
            )
        if effective_author == "anthropic":
            skipped_rev[cfg.spillover_pool] = "same-author-family"
            if gem is not None and gem.available and gem.mode != "unknown" and not _is_locked(gem, cfg):
                return (
                    AgyBalanceDecision(
                        pool=cfg.primary_pool,
                        model=cfg.primary_model,
                        family="google",
                        task_class=task_class,
                        mode=gem.mode,
                        reason="cross-family-reviewer",
                        spillover_active=False,
                        damped=False,
                        diagnostics=base_diag,
                        skipped=tuple(sorted(skipped_rev.items())),
                    ),
                    prev_state,
                )
            skipped_rev[cfg.primary_pool] = "no-reading" if gem is None else (gem.reason or "unavailable")
            return (
                AgyBalanceDecision(
                    pool=None,
                    model=None,
                    family=None,
                    task_class=task_class,
                    mode="unknown",
                    reason="no-independent-reviewer",
                    spillover_active=False,
                    damped=False,
                    diagnostics={**base_diag, "escalation": {"recommended_overflow": "codex-general"}},
                    skipped=tuple(sorted(skipped_rev.items())),
                ),
                prev_state,
            )
        # Other author families (e.g. openai, local): fall through to normal proactive Antigravity balancing.

    # Fail visibly if primary Gemini telemetry is missing or stale (never fabricate healthy Gemini).
    if gem is None or gem.mode == "unknown" or (not gem.available and not _is_locked(gem, cfg)):
        gem_why = "no-reading" if gem is None else gem.reason
        skipped_u: dict[str, str] = {cfg.primary_pool: gem_why}
        if not sonnet_ok:
            skipped_u[cfg.spillover_pool] = sonnet_reason
        return (
            AgyBalanceDecision(
                pool=None,
                model=None,
                family=None,
                task_class=task_class,
                mode="unknown",
                reason=f"telemetry-unavailable:{gem_why}",
                spillover_active=False,
                damped=False,
                diagnostics=base_diag,
                skipped=tuple(sorted(skipped_u.items())),
            ),
            prev_state,
        )

    # Check cycle reset -> clear prior spillover hysteresis immediately.
    prev_active = bool(prev_state.get("spillover_active", False))
    prev_cool_since = _exact_num(prev_state.get("cool_since"))
    prev_resets = _pos_num(prev_state.get("gemini_resets_at"))
    cycle_reset = gem_resets is not None and prev_resets is not None and gem_resets - prev_resets > CYCLE_RESET_JITTER_S
    if cycle_reset:
        prev_active = False
        prev_cool_since = None

    # Evaluate unconditional and damped spillover triggers.
    locked = _is_locked(gem, cfg)
    five_hot = _is_5h_hot(gem, cfg)

    pace_hot = damped_pace is not None and damped_pace >= cfg.pace_enter
    burn_hot = (
        burn.burn_rate_pct_per_hour is not None
        and burn.burn_rate_pct_per_hour > 0.0
        and (
            (burn.burn_ratio is not None and burn.burn_ratio >= cfg.burn_ratio_enter)
            or (burn.projected_end_used_pct is not None and burn.projected_end_used_pct >= cfg.projected_exhaustion_pct)
        )
    )
    weekly_high = gem_weekly is not None and gem_weekly >= cfg.weekly_high_enter

    elapsed_met = elapsed_s is not None and elapsed_s >= cfg.min_elapsed_seconds
    weekly_floor_met = gem_weekly is not None and gem_weekly >= cfg.min_weekly_used_pct
    floors_met = elapsed_met and weekly_floor_met

    damping_diag = {
        "elapsed_met": elapsed_met,
        "weekly_floor_met": weekly_floor_met,
        "min_elapsed_seconds": cfg.min_elapsed_seconds,
        "min_weekly_used_pct": cfg.min_weekly_used_pct,
    }

    trigger_reason: str | None = None
    damped = False
    if locked:
        trigger_reason = "lockdown-spillover"
    elif five_hot:
        trigger_reason = "five-hour-hot-spillover"
    elif pace_hot or burn_hot or weekly_high:
        if floors_met:
            if burn_hot and not pace_hot:
                trigger_reason = "proactive-burn-spillover"
            elif pace_hot:
                trigger_reason = "pace-spillover"
            else:
                trigger_reason = "weekly-high-spillover"
        else:
            damped = True

    # Hysteresis cool-down band when spillover was already active.
    want_spillover = trigger_reason is not None
    returned_from_cooldown = False
    cool_since: float | None = None
    cooldown_remaining_s: float | None = None

    if want_spillover:
        new_active = True
        cool_since = None
    elif prev_active:
        five_cool = gem_5h is None or gem_5h < cfg.five_hour_cool_pct
        pace_cool = damped_pace is None or damped_pace < cfg.pace_leave
        burn_cool = burn.burn_ratio is None or burn.burn_ratio < cfg.burn_ratio_leave
        weekly_cool = gem_weekly is None or gem_weekly < cfg.weekly_high_leave
        if five_cool and pace_cool and burn_cool and weekly_cool:
            if prev_cool_since is None or now < prev_cool_since:
                cool_since = now
                cooldown_remaining_s = cfg.cooldown_seconds
                want_spillover = True
                trigger_reason = "hysteresis-hold-spillover"
                new_active = True
            elif now - prev_cool_since >= cfg.cooldown_seconds:
                cool_since = None
                cooldown_remaining_s = 0.0
                want_spillover = False
                returned_from_cooldown = True
                new_active = False
            else:
                cool_since = prev_cool_since
                cooldown_remaining_s = max(0.0, cfg.cooldown_seconds - (now - prev_cool_since))
                want_spillover = True
                trigger_reason = "hysteresis-hold-spillover"
                new_active = True
        else:
            cool_since = None
            want_spillover = True
            trigger_reason = "hysteresis-hold-spillover"
            new_active = True
    else:
        new_active = False

    new_state: dict[str, Any] = {
        "spillover_active": new_active,
        "cool_since": cool_since,
        "gemini_resets_at": gem_resets,
        "updated_at": round(now, 3),
    }
    full_diag = {
        **base_diag,
        "damping": damping_diag,
        "hysteresis": {
            "previous_active": prev_active,
            "cycle_reset": cycle_reset,
            "cool_since": cool_since,
            "cooldown_seconds": cfg.cooldown_seconds,
            "cooldown_remaining_s": None if cooldown_remaining_s is None else round(cooldown_remaining_s, 1),
        },
    }

    if want_spillover:
        if sonnet_ok and sonnet is not None:
            return (
                AgyBalanceDecision(
                    pool=cfg.spillover_pool,
                    model=cfg.spillover_model,
                    family="anthropic",
                    task_class=task_class,
                    mode=sonnet.mode,
                    reason=trigger_reason or "proactive-burn-spillover",
                    spillover_active=True,
                    damped=False,
                    diagnostics=full_diag,
                    skipped=((cfg.primary_pool, trigger_reason or "spillover"),),
                ),
                new_state,
            )
        # 3P Sonnet is also hot, locked down, or unavailable.
        overflow = None if task_class in NETWORK_CLASSES else "codex-general"
        esc_diag = {**full_diag, "escalation": {"recommended_overflow": overflow}}
        if locked or five_hot:
            return (
                AgyBalanceDecision(
                    pool=None,
                    model=None,
                    family=None,
                    task_class=task_class,
                    mode=gem.mode,
                    reason="both-pools-constrained",
                    spillover_active=False,
                    damped=False,
                    diagnostics=esc_diag,
                    skipped=(
                        (cfg.primary_pool, "lockdown" if locked else "five-hour-hot"),
                        (cfg.spillover_pool, sonnet_reason),
                    ),
                ),
                new_state,
            )
        stay_reason = (
            "spillover-3p-hot" if sonnet_reason in ("five-hour-hot", "weekly-hot") else "spillover-3p-unavailable"
        )
        return (
            AgyBalanceDecision(
                pool=cfg.primary_pool,
                model=cfg.primary_model,
                family="google",
                task_class=task_class,
                mode=gem.mode,
                reason=stay_reason,
                spillover_active=False,
                damped=False,
                diagnostics=esc_diag,
                skipped=((cfg.spillover_pool, sonnet_reason),),
            ),
            new_state,
        )

    if damped:
        reason = "early-window-damped"
    elif cycle_reset:
        reason = "post-reset-primary-gemini"
    elif returned_from_cooldown:
        reason = "cooldown-returned-gemini"
    else:
        reason = "primary-gemini"

    return (
        AgyBalanceDecision(
            pool=cfg.primary_pool,
            model=cfg.primary_model,
            family="google",
            task_class=task_class,
            mode=gem.mode,
            reason=reason,
            spillover_active=False,
            damped=damped,
            diagnostics=full_diag,
        ),
        new_state,
    )


# -- CLI entry points -------------------------------------------------------------------------------------------------


def format_balance_line(decision: AgyBalanceDecision) -> str:
    pool = "-" if decision.pool is None else decision.pool
    model = "-" if decision.model is None else decision.model
    family = "-" if decision.family is None else decision.family
    return (
        f"pool={pool} model={model} family={family} task_class={decision.task_class}"
        f" mode={decision.mode} spillover={str(decision.spillover_active).lower()}"
        f" damped={str(decision.damped).lower()} reason={decision.reason}"
    )


def _overflow_cli(decision: AgyBalanceDecision, args: argparse.Namespace, now: float) -> AgyBalanceDecision:
    """Consult overflow workers only for a positive Gemini pressure signal on ordinary offline work."""
    from safo import codexrun, multipool, poolguard

    if getattr(args, "data_class", "private") not in {"public", "internal"}:
        return decision
    if decision.task_class in NETWORK_CLASSES | {"lead", "reviewer", "second-review", "research"}:
        return decision
    if not (
        decision.spillover_active
        or decision.reason in {"both-pools-constrained", "spillover-3p-hot", "spillover-3p-unavailable"}
    ):
        return decision
    workers = poolguard.pool_readiness(poolguard.account_home(), now)
    if workers.get("codex-general", poolguard.UNKNOWN).state == "ready":
        codex = multipool.read_codex_usage(
            getattr(args, "codex_home", None), codex_cache=getattr(args, "codex_cache", None), now=now
        )
        if (
            codex.available
            and codex.mode not in {"unknown", "hard", "lockdown"}
            and not multipool._is_5h_hot(codex, multipool.FIVE_HOUR_HOT_PCT)
        ):
            return replace(
                decision,
                pool="codex-general",
                model=codexrun.GENERAL_MODEL,
                family="openai",
                mode=codex.mode,
                reason="codex-implementer-overflow",
                spillover_active=True,
            )
    if getattr(args, "allow_kimi", False) and args.data_class == "public":
        kimi = multipool.read_kimi_usage(getattr(args, "kimi_cache", None), now=now)
        if (
            kimi.available
            and kimi.mode not in {"unknown", "hard", "lockdown"}
            and not multipool._is_5h_hot(kimi, multipool.FIVE_HOUR_HOT_PCT)
        ):
            return replace(
                decision,
                pool="kimi",
                model=None,
                family="moonshot",
                mode=kimi.mode,
                reason="kimi-lease-required",
                spillover_active=True,
            )
    return decision


def run_antigravity_balance_cli(args: argparse.Namespace, *, now: float | None = None) -> int:
    """Handle `safo-pace --client antigravity --balance --task-class <CLASS> ...`."""
    from safo import multipool, router_activity

    if not args.task_class:
        raise ValueError("--balance requires --task-class")
    clock = time.time() if now is None else now
    no_state = bool(getattr(args, "no_state", False))
    cache_path = args.agy_cache if args.agy_cache is not None else default_cache_path()
    if no_state:
        readings = multipool.read_antigravity_usage(
            args.agy_cache, now=clock, sync=False, persist=False, state_dir=None
        )
    else:
        readings = multipool.read_antigravity_usage(
            args.agy_cache, now=clock, sync=(args.agy_cache is None), persist=True
        )
    history = read_cache_history(cache_path)

    state_path: Path | None = None
    prev_state: dict[str, Any] = {}
    if not no_state:
        raw_state = getattr(args, "state", None)
        state_path = raw_state if isinstance(raw_state, Path) else default_balancer_state_path()
        prev_state = _read_balancer_state(state_path)

    config = router.settings()
    route = multipool.score_cli(args, config)
    cfg = DEFAULT_CONFIG
    if route.pool == "gemini":
        cfg = replace(
            cfg,
            primary_model=route.model,
            spillover_model=router.sonnet_model(route.tier),
        )

    decision, new_state = balance_antigravity(
        args.task_class,
        readings,
        history=history,
        cfg=cfg,
        router_config=config,
        active_3p=router_activity.active_3p(),
        now=clock,
        state=prev_state,
        author_family=getattr(args, "author_family", None),
        data_class=getattr(args, "data_class", "private"),
        local_available=bool(getattr(args, "local_available", False)),
    )
    if state_path is not None and new_state != prev_state:
        with contextlib.suppress(AgyQuotaError, OSError):
            _save_balancer_state(state_path, new_state)

    decision = _overflow_cli(decision, args, clock)
    if args.json:
        payload = decision.to_dict()
        payload.update(tier=route.tier, effort=route.effort, escalated=route.escalated)
        if decision.pool == "kimi":
            payload["lease_required"] = True
        output.write(sys.stdout, _safe_json_dumps(payload))
    else:
        output.write(sys.stdout, format_balance_line(decision) + f" tier={route.tier}")
    return 0


def run_sync_cli(args: argparse.Namespace, *, now: float | None = None) -> int:
    """Handle `safo-pace --sync-agy [--agy-snapshot PATH] [--agy-cache PATH] [--json]`."""
    clock = time.time() if now is None else now
    source_path = getattr(args, "agy_snapshot", None)
    cache_path = getattr(args, "agy_cache", None)
    try:
        doc = sync_cache(cache_path, source_path=source_path, now=clock)
    except AgyQuotaError as err:
        payload = {"synced": False, "reason": err.reason}
        output.write(sys.stdout, _safe_json_dumps(payload) if args.json else f"synced=false reason={err.reason}")
        return 1
    if getattr(args, "balance", False):
        return 0
    history_counts = {p: len(doc.get("history", {}).get(p, [])) for p in AGY_POOLS}
    result = {
        "synced": True,
        "source": doc.get("source"),
        "captured_at": doc.get("captured_at"),
        "updated_at": doc.get("updated_at"),
        "history_samples": history_counts,
    }
    if args.json:
        output.write(sys.stdout, _safe_json_dumps(result))
    else:
        output.write(
            sys.stdout,
            f"synced=true source={result['source']} gemini_samples={history_counts[POOL_GEMINI]}"
            f" sonnet_samples={history_counts[POOL_SONNET]}",
        )
    return 0


def main(argv: Sequence[str] | None = None, *, now: float | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="safo-agy-quota",
        description="Sync local Antigravity quota snapshots into ~/.cache/safo/antigravity-usage.json (strict 0600).",
    )
    parser.add_argument("--agy-snapshot", "--snapshot", dest="agy_snapshot", type=Path, default=None)
    parser.add_argument("--agy-cache", "--cache", dest="agy_cache", type=Path, default=None)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    return run_sync_cli(args, now=now)


if __name__ == "__main__":
    raise SystemExit(main())
