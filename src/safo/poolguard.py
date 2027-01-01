# SPDX-License-Identifier: Apache-2.0
"""`safo-pool-guard`: a hard, mechanical PreToolUse pool-balance gate (#1129).

Workers default to Gemini while its weekly use is below pace, then spill over to Sonnet or Codex.
The hook reads local quota telemetry and names the replacement command when it denies a launch.

Standard Claude-protocol PreToolUse hook: one bounded JSON event on stdin; exit 0 and no output to allow, exit 2 and
one sanitized line on stderr to deny. Run under Antigravity through `safo-agy-hook --silent-allow`, which turns the
deny into a protojson `{"decision": "deny", ...}`. It makes no network call and starts no subprocess.

WHAT IS JUDGED
- Agent, swarm and workflow launches use the client's pool for Claude models. Only Gemini-only subagents can
  use the research or image-generator exemption, and Gemini lockdown still applies.
- `Bash` / `run_command`: launches of `safo-agy-run`, `safo-claude-run` and `safo-codex-run` (by program name or
  `python -m safo.agyrun|clauderun|codexrun`, also inside `bash -c` and behind wrappers such as `env`, `nice`,
  `timeout`). Every command is shell-parsed; an unparseable one naming a launcher, and a launcher given `--class`
  more than once, are denied. Anything else is allowed.
- `safo-codex-run --class security*` is ALWAYS allowed: adversarial security review is never blocked by balance.
- Every other tool is allowed unread.

CONFIG: `~/.config/safo/pool-guard.json` (the account home, not `$HOME`), or `--config PATH` (absolute) on the hook
command line. There is deliberately no environment override. An absent file means built-in defaults. A present file
must be a regular file, owned by the user, mode with no group or other bits, at most 32 KiB, strict JSON and only the
allowed keys. Private policy and health paths require trusted parents even for missing files.
Invalid policy fails closed (exit 2) in every mode.
In block mode, disabled workers cannot launch or be recommended. Replacements must pass local runner checks.
Gemini, third-party Sonnet and Codex are active workers. Legacy Claude Code readings remain visible.
Optional private `~/.local/state/safo/pool-health.json` (4096 bytes max) maps worker names to
{"status": "healthy" | "failed" | "degraded", "as_of": UNIX_SECONDS}. Unknown or stale entries cannot qualify.

TELEMETRY is never invented: a missing, stale (older than `stale_seconds`), future-dated or flagged-stale reading is
treated as unknown. With a ready worker, missing telemetry allows a launch unless `fail_closed_on_missing`.
In block mode a balance-checked launch requires at least one verified ready worker.
"""

from __future__ import annotations

import ast
import io
import json
import math
import os
import pwd
import re
import selectors
import shlex
import stat
import sys
import time
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, replace
from datetime import datetime
from fractions import Fraction
from functools import cache
from pathlib import PurePosixPath
from typing import IO, Any, Literal

from safo import bounded, highwater, trust
from safo.errors import ConfigError as TrustError

POOL_GEMINI = "agy-gemini"
POOL_SONNET = "agy-sonnet-3p"
POOL_CLAUDE = "claude-code"
POOL_CODEX = "codex-general"
WORKER_POOLS = (POOL_GEMINI, POOL_SONNET, POOL_CODEX)
ALL_POOLS = (POOL_GEMINI, POOL_SONNET, POOL_CLAUDE, POOL_CODEX)
WEEK_SECONDS = 7 * 86400

REPLACEMENT = {
    POOL_GEMINI: "safo-agy-run --class implementer-gemini",
    POOL_SONNET: "safo-agy-run --class implementer-sonnet",
    POOL_CODEX: "safo-codex-run --class implementer",
}

CONFIG_MAX_BYTES = 32 * 1024
SNAPSHOT_MAX_BYTES = 524_288  # live FAFO snapshots are 15-60 KiB; a larger cap only slows the hook
CACHE_MAX_BYTES = 256 * 1024
LEDGER_TAIL_BYTES = 64 * 1024
LEDGER_LINE_MAX_BYTES = 4096
EXIT60_CODE = 60
EXIT60_TRIP_THRESHOLD = 2
EXIT60_WINDOW_SECONDS = 15 * 60
EVENT_MAX_BYTES = bounded.MAX_BYTES
STDIN_TIMEOUT_S = 5.0
MAX_WORKFLOW_BYTES = 65536
MAX_WORKFLOW_AST_NODES = 2000
MAX_SKEW_S = 300.0
LOCKDOWN_PCT = 95.0
TIE_PP = 1.0
COOL_WEEKLY_FOR_HIGH = 60.0
COOL_WEEKLY_CEILING_FOR_FIVE_HOUR = 90.0
MAX_REASON_CHARS = 400
MAX_SHELL_DEPTH = 3
UNPARSEABLE = "unparseable"
SUBSTITUTION = "substitution"
DYNAMIC = "dynamic"
MAX_SUBST_DEPTH = 16
WARN_PREFIX = "WARN (mode=warn, not blocked) "
_DYN = "\ue000"  # stands in for every active `$` or backtick (outside single quotes, not escaped)

CONFIG_KEYS = frozenset(
    {
        "mode",
        "spread_pct",
        "five_hour_hot_pct",
        "five_hour_cool_pct",
        "weekly_high_pct",
        "stale_seconds",
        "snapshot_path",
        "fail_closed_on_missing",
        "exempt_subagents",
        "worker_pools",
        "disabled_pools",
        "primary_pool",
        "primary_pace_limit",
        "primary_pace_min_elapsed_seconds",
        "primary_pace_min_weekly_pct",
        "proactive_burn_ratio_limit",
        "proactive_min_elapsed_seconds",
        "proactive_min_weekly_pct",
    }
)
MODES = ("block", "warn", "off")

_O_RO = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
_O_DIR = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)


class ConfigError(Exception):
    """The config file is present but unusable. The message is a fixed reason word, never file content."""


class _Absent(Exception):
    pass


class _Unsafe(Exception):
    pass


@dataclass(frozen=True)
class Readiness:
    state: Literal["ready", "unavailable", "unknown"]
    reason: Literal[
        "ok",
        "unverified",
        "disabled",
        "excluded",
        "invalid-runner",
        "invalid-health",
        "stale-health",
        "failed",
        "degraded",
    ]


READY = Readiness("ready", "ok")
UNKNOWN = Readiness("unknown", "unverified")
DISABLED = Readiness("unavailable", "disabled")


@dataclass(frozen=True)
class Config:
    mode: str = "block"
    spread_pct: float = 8.0
    five_hour_hot_pct: float = 80.0
    five_hour_cool_pct: float = 50.0
    weekly_high_pct: float = 70.0
    stale_seconds: int = 1800
    snapshot_path: str | None = None
    fail_closed_on_missing: bool = False
    exempt_subagents: tuple[str, ...] = ("research", "image-generator")
    worker_pools: tuple[str, ...] = WORKER_POOLS
    primary_pool: str | None = POOL_GEMINI
    primary_pace_limit: float = 1.0
    primary_pace_min_elapsed_seconds: int = 86_400
    primary_pace_min_weekly_pct: float = 0.0
    proactive_burn_ratio_limit: float = 1.15
    proactive_min_elapsed_seconds: int = 86_400
    proactive_min_weekly_pct: float = 15.0

    disabled_pools: tuple[str, ...] = ()
    readiness: Mapping[str, Readiness] | None = None
    tripped_pools: Mapping[str, int] | None = None
    third_party: Any = None

    def worker(self, pool: str) -> Readiness:
        if pool in self.disabled_pools:
            return DISABLED
        return READY if self.readiness is None else self.readiness.get(pool, UNKNOWN)

    def tripped_count(self, pool: str) -> int:
        if not self.tripped_pools:
            return 0
        return self.tripped_pools.get(pool, 0)

    def is_tripped(self, pool: str) -> bool:
        return self.tripped_count(pool) >= EXIT60_TRIP_THRESHOLD

    @property
    def ready_workers(self) -> tuple[str, ...]:
        return tuple(p for p in self.worker_pools if p in WORKER_POOLS and self.worker(p).state == "ready")

    @property
    def redirectable_workers(self) -> tuple[str, ...]:
        return tuple(p for p in self.ready_workers if not self.is_tripped(p))


Usage = dict[str, dict[str, float]]  # pool -> {"weekly": pct, "five_hour": pct}; only fresh, valid readings
Inputs = Callable[[], tuple[Config, Usage]]


@dataclass(frozen=True)
class Verdict:
    kind: str  # "allow", "deny" or "notice"
    message: str = ""


ALLOW = Verdict("allow")


# -- safe file reading -------------------------------------------------------------------------------------------------


def _open_no_symlinks(path: str, *, private: bool) -> int:
    """Open an absolute path walking from `/`, refusing a symlink in ANY component (ancestors included)."""
    parts = path.split("/")
    if not path.startswith("/") or "\0" in path or any(p == ".." for p in parts):
        raise _Unsafe
    names = [p for p in parts if p and p != "."]
    if not names:
        raise _Unsafe
    current = os.open("/", _O_DIR)
    try:
        for index, name in enumerate(names):
            last = index == len(names) - 1
            try:
                # Validate the open parent before even a missing child can select defaults.
                if private:
                    trust._check_directory(current, allow_private_group=True)
                nxt = os.open(name, _O_RO if last else _O_DIR, dir_fd=current)
            except FileNotFoundError:
                raise _Absent from None
            except (TrustError, OSError):
                raise _Unsafe from None
            os.close(current)
            current = nxt
        return current
    except BaseException:
        os.close(current)
        raise


def _read_file(path: str, limit: int, *, private: bool) -> tuple[bytes, float]:
    """Bytes and mtime of a regular file owned by us, judged on the open descriptor. Raises _Absent or _Unsafe."""
    try:
        fd = _open_no_symlinks(path, private=private)
    except OSError:
        raise _Unsafe from None
    try:
        st = os.fstat(fd)
        bad_bits = 0o077 if private else 0o022
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & bad_bits or st.st_size > limit:
            raise _Unsafe
        data = b""
        while len(data) <= limit:
            chunk = os.read(fd, limit + 1 - len(data))
            if not chunk:
                break
            data += chunk
        if len(data) > limit:
            raise _Unsafe
        return data, float(st.st_mtime)
    except OSError:
        raise _Unsafe from None
    finally:
        os.close(fd)


def _read_tail(path: str, limit: int, *, private: bool) -> bytes:
    """Read at most the trailing `limit` bytes of a regular private file without following symlinks."""
    try:
        fd = _open_no_symlinks(path, private=private)
    except OSError:
        raise _Unsafe from None
    try:
        st = os.fstat(fd)
        bad_bits = 0o077 if private else 0o022
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & bad_bits:
            raise _Unsafe
        truncated = st.st_size > limit
        if truncated:
            os.lseek(fd, st.st_size - limit, os.SEEK_SET)
        data = bytearray()
        while len(data) < limit:
            chunk = os.read(fd, limit - len(data))
            if not chunk:
                break
            data.extend(chunk)
        raw = bytes(data)
        if truncated:
            _, sep, rest = raw.partition(b"\n")
            return rest if sep else b""
        return raw
    except OSError:
        raise _Unsafe from None
    finally:
        os.close(fd)


def _ledger_row_pool(row: Mapping[str, Any]) -> str | None:
    cls = row.get("class")
    if isinstance(cls, str):
        if cls in _AGY_GEMINI or cls in _AGY_RESEARCH:
            return POOL_GEMINI
        if cls in _AGY_SONNET:
            return POOL_SONNET
    provider = row.get("provider")
    if provider == "google":
        return POOL_GEMINI
    if provider == "anthropic":
        return POOL_SONNET
    return None


def _ledger_row_finish_ts(row: Mapping[str, Any]) -> float | None:
    ts = row.get("ts")
    if not isinstance(ts, str) or len(ts) > 40:
        return None
    try:
        parsed = datetime.fromisoformat(ts)
    except (ValueError, OverflowError, OSError):
        return None
    if parsed.tzinfo is None:
        return None
    stamp = parsed.timestamp()
    elapsed = _num(row.get("seconds"))
    if elapsed is not None and 0.0 <= elapsed <= 86_400.0:
        stamp += elapsed
    return stamp


def agy_tripped_pools(
    home: str,
    now: float,
    *,
    threshold: int = EXIT60_TRIP_THRESHOLD,
    window_seconds: int = EXIT60_WINDOW_SECONDS,
) -> dict[str, int]:
    """Count recent consecutive exit=60 headless agy-run failures per pool (read-only, bounded, fail-safe)."""
    path = f"{home}/.local/state/safo/agy-runs.jsonl"
    try:
        raw = _read_tail(path, LEDGER_TAIL_BYTES, private=True)
    except (_Absent, _Unsafe, OSError, ValueError):
        return {}
    counts: dict[str, int] = {}
    stopped: set[str] = set()
    for line in reversed(raw.splitlines()):
        if not line or len(line) > LEDGER_LINE_MAX_BYTES:
            continue
        try:
            row = bounded.loads(line, LEDGER_LINE_MAX_BYTES)
        except (ValueError, UnicodeError, RecursionError, OverflowError):
            continue
        if not isinstance(row, Mapping) or row.get("status") != "finished":
            continue
        pool = _ledger_row_pool(row)
        if pool is None or pool in stopped:
            continue
        finish_ts = _ledger_row_finish_ts(row)
        if finish_ts is None or finish_ts > now + MAX_SKEW_S:
            continue
        if now - finish_ts > window_seconds:
            stopped.add(pool)
            continue
        exit_val = row.get("exit")
        if isinstance(exit_val, int) and not isinstance(exit_val, bool) and exit_val == EXIT60_CODE:
            counts[pool] = counts.get(pool, 0) + 1
        else:
            stopped.add(pool)
        if len(stopped) >= 2:
            break
    return {pool: count for pool, count in counts.items() if count >= threshold}


def account_home() -> str:
    return pwd.getpwuid(os.getuid()).pw_dir


# -- config ------------------------------------------------------------------------------------------------------------


def _pct_value(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ConfigError("bad number")
    try:
        result = float(value)
    except (OverflowError, ValueError, TypeError):
        raise ConfigError("bad number") from None
    if not math.isfinite(result) or not 0.0 <= result <= 100.0:
        raise ConfigError("number out of range")
    return result


def _name_list(value: object, *, allowed: Sequence[str] | None) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > 16 or not all(isinstance(x, str) for x in value):
        raise ConfigError("bad list")
    items = tuple(value)
    if len(set(items)) != len(items) or any(not x or len(x) > 64 for x in items):
        raise ConfigError("bad list")
    if allowed is not None and any(x not in allowed for x in items):
        raise ConfigError("unknown pool")
    return items


def parse_config(doc: object) -> Config:
    if not isinstance(doc, dict):
        raise ConfigError("not an object")
    if not set(doc) <= CONFIG_KEYS:
        raise ConfigError("unknown key")
    base = Config()
    values: dict[str, Any] = {}
    for key, value in doc.items():
        if key == "mode":
            if value not in MODES:
                raise ConfigError("bad mode")
            values[key] = value
        elif key in ("spread_pct", "five_hour_hot_pct", "five_hour_cool_pct", "weekly_high_pct"):
            values[key] = _pct_value(value)
        elif key == "stale_seconds":
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 86_400:
                raise ConfigError("bad stale_seconds")
            values[key] = value
        elif key == "snapshot_path":
            if not isinstance(value, str) or not value.startswith("/") or "\0" in value or len(value) > 4096:
                raise ConfigError("bad snapshot_path")
            values[key] = value
        elif key == "fail_closed_on_missing":
            if not isinstance(value, bool):
                raise ConfigError("bad flag")
            values[key] = value
        elif key == "exempt_subagents":
            values[key] = _name_list(value, allowed=None)
        elif key == "primary_pool":
            if value is not None and value not in ALL_POOLS:
                raise ConfigError("unknown primary_pool")
            values[key] = value
        elif key == "primary_pace_limit":
            limit = _num(value)
            if limit is None or not 0.0 < limit <= 5.0:
                raise ConfigError("bad primary_pace_limit")
            values[key] = limit
        elif key == "primary_pace_min_elapsed_seconds":
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= WEEK_SECONDS:
                raise ConfigError("bad primary_pace_min_elapsed_seconds")
            values[key] = value
        elif key == "primary_pace_min_weekly_pct":
            values[key] = _pct_value(value)
        elif key == "proactive_burn_ratio_limit":
            burn_limit = _num(value)
            if burn_limit is None or not 0.5 <= burn_limit <= 10.0:
                raise ConfigError("bad proactive_burn_ratio_limit")
            values[key] = burn_limit
        elif key == "proactive_min_elapsed_seconds":
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= WEEK_SECONDS:
                raise ConfigError("bad proactive_min_elapsed_seconds")
            values[key] = value
        elif key == "proactive_min_weekly_pct":
            values[key] = _pct_value(value)
        else:  # worker_pools or disabled_pools
            values[key] = _name_list(value, allowed=ALL_POOLS)
    return Config(**{**base.__dict__, **values})


def load_config(path: str) -> Config:
    """Defaults when the file is absent; ConfigError for anything present that is not fully trusted."""
    try:
        raw, _ = _read_file(path, CONFIG_MAX_BYTES, private=True)
    except _Absent:
        return Config()
    except _Unsafe:
        raise ConfigError("unsafe config file") from None
    try:
        doc = bounded.loads(raw, CONFIG_MAX_BYTES)
    except (ValueError, UnicodeError, RecursionError):
        raise ConfigError("corrupt config file") from None
    return parse_config(doc)


# -- telemetry ---------------------------------------------------------------------------------------------------------


def _num(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    try:
        result = float(value)
    except (OverflowError, ValueError, TypeError):
        return None
    return result if math.isfinite(result) else None


def _runner_readiness(home: str, pool: str) -> Readiness:
    # Lazy imports avoid a cycle with the runners. Only their local configuration validators run.
    from safo import agyrun, codexrun

    try:
        if pool in (POOL_GEMINI, POOL_SONNET):
            agyrun.configured_agy(home)
        else:
            codexrun.configured_binaries(home)
    except (agyrun.AgyRunError, codexrun.CodexRunError):
        return Readiness("unavailable", "invalid-runner")
    except (OSError, ValueError, RecursionError, OverflowError):
        return UNKNOWN
    return READY


def _health(home: str, now: float, limit: int) -> dict[str, Readiness]:
    """Optional private pool-health.json maps pool names to {status, as_of} with Unix seconds."""
    invalid = Readiness("unknown", "invalid-health")
    try:
        raw, _ = _read_file(f"{home}/.local/state/safo/pool-health.json", 4096, private=True)
        doc = bounded.loads(raw, 4096)
        if not isinstance(doc, dict) or not set(doc) <= set(ALL_POOLS):
            raise _Unsafe
    except _Absent:
        return {}
    except (_Unsafe, OSError, ValueError, RecursionError):
        return dict.fromkeys(WORKER_POOLS, invalid)
    results: dict[str, Readiness] = {}
    for pool, record in doc.items():
        if not isinstance(record, dict) or set(record) != {"as_of", "status"}:
            results[pool] = invalid
            continue
        stamp = _num(record["as_of"])
        if stamp is None or not 0 <= now - stamp <= limit:
            results[pool] = Readiness("unknown", "stale-health")
        elif record["status"] == "failed":
            results[pool] = Readiness("unavailable", "failed")
        elif record["status"] == "degraded":
            results[pool] = Readiness("unavailable", "degraded")
        elif record["status"] != "healthy":
            results[pool] = invalid
    return results


def pool_readiness(home: str, now: float, *, cfg: Config | None = None) -> dict[str, Readiness]:
    """Take one local snapshot. Health may disqualify a worker but cannot establish runnability."""
    if cfg is None:
        cfg = load_config(f"{home}/.config/safo/pool-guard.json")
    health = _health(home, now, cfg.stale_seconds)
    results: dict[str, Readiness] = {}
    for pool in WORKER_POOLS:
        if pool in cfg.disabled_pools:
            results[pool] = DISABLED
        elif pool in health:
            results[pool] = health[pool]
        elif pool not in cfg.worker_pools:
            results[pool] = Readiness("unavailable", "excluded")
        else:
            results[pool] = _runner_readiness(home, pool)
    return results


def _percentage(raw: object) -> float | None:
    pct = _num(raw)
    return pct if pct is not None and 0.0 <= pct <= 100.0 else None


def _pct_of(item: Mapping[str, Any]) -> float | None:
    for key in ("used_pct", "used_percent"):
        if key in item:
            return _percentage(item[key])
    if "remaining_fraction" in item:
        rem = _num(item["remaining_fraction"])
        return round((1.0 - rem) * 100.0, 2) if rem is not None and 0.0 <= rem <= 1.0 else None
    return None


def _fresh_sample(
    raw: object, container: Mapping[str, Any], now: float, limit: int, mtime: float | None
) -> tuple[float, float | None] | None:
    """File time can establish freshness for display, never an independent capture."""
    if isinstance(raw, Mapping):
        pct = _pct_of(raw)
        as_of = highwater.first_timestamp(
            raw.get("captured_at"), container.get("captured_at"), raw.get("as_of"), container.get("as_of")
        )
        stale = raw["stale"] if "stale" in raw else container.get("stale")
    else:
        as_of = highwater.first_timestamp(container.get("captured_at"), container.get("as_of"))
        pct = _num(raw)
        pct = pct if pct is not None and 0.0 <= pct <= 100.0 else None
        stale = container.get("stale")
    captured = bounded.number(as_of)
    stamp = mtime if as_of is None else captured
    if pct is None or stamp is None or stale:
        return None
    return (pct, captured) if stamp <= now + MAX_SKEW_S and now - stamp <= limit else None


def _norm(label: object) -> str:
    return label.strip().lower().replace("_", "-") if isinstance(label, str) else ""


_GEM = "gemini"
_AGY_WINDOWS = {
    f"{_GEM}-weekly": (POOL_GEMINI, "weekly"),
    f"{_GEM}-5h": (POOL_GEMINI, "five_hour"),
    "3p-weekly": (POOL_SONNET, "weekly"),
    "3p-5h": (POOL_SONNET, "five_hour"),
}
_PLAIN_WINDOWS = {"weekly": "weekly", "wk": "weekly", "5h": "five_hour", "five-hour": "five_hour"}


def _reset_seconds(row: Mapping[str, Any], now: float) -> float | None:
    if row.get("resets_in_s") is not None:
        return _num(row["resets_in_s"])
    iso = row.get("reset_time")
    if isinstance(iso, str):
        try:
            reset = datetime.fromisoformat(iso)
            if reset.tzinfo is not None:
                return reset.timestamp() - now
        except (ValueError, OverflowError, OSError):
            pass
    epoch = _num(row.get("resets_at"))
    return epoch - now if epoch is not None else None


def weekly_pace(window: Mapping[str, float], *, min_elapsed_seconds: int = 0) -> float | None:
    """Usage versus the linear weekly budget; elapsed time is floored at min_elapsed_seconds to damp reset spikes."""
    remaining = _num(window.get("resets_in_s"))
    used = _num(window.get("weekly"))
    if used is None or remaining is None or not 0 < remaining <= WEEK_SECONDS:
        return None
    elapsed_s = max(WEEK_SECONDS - Fraction(str(remaining)), Fraction(min_elapsed_seconds))
    if elapsed_s == 0:
        return 0.0 if used == 0 else math.inf
    # Round only the final ratio so an exact pace limit stays inclusive.
    return float(Fraction(str(used)) * WEEK_SECONDS / (100 * elapsed_s))


def _pace(cfg: Config, window: Mapping[str, float]) -> float | None:
    return weekly_pace(window, min_elapsed_seconds=cfg.primary_pace_min_elapsed_seconds)


def _pace_trips(cfg: Config, window: Mapping[str, float], pace: float | None) -> bool:
    """True when the damped pace reaches the limit and weekly use is at or above the optional floor."""
    if pace is None or pace < cfg.primary_pace_limit:
        return False
    return window.get("weekly", 0.0) >= cfg.primary_pace_min_weekly_pct


def _burn_trips(cfg: Config, window: Mapping[str, float]) -> bool:
    """True when proactive burn-rate projection exceeds sustainable budget AND early-window floors are met."""
    ratio = _num(window.get("burn_ratio"))
    if ratio is None or ratio < cfg.proactive_burn_ratio_limit:
        return False
    weekly = _num(window.get("weekly"))
    remaining = _num(window.get("resets_in_s"))
    if weekly is None or remaining is None or not 0 < remaining <= WEEK_SECONDS:
        return False
    elapsed_s = WEEK_SECONDS - remaining
    return elapsed_s >= cfg.proactive_min_elapsed_seconds and weekly >= cfg.proactive_min_weekly_pct


_Readings = dict[str, dict[str, tuple[float, object, float | None, float | None]]]


def _reset_at(raw: object) -> object:
    if not isinstance(raw, Mapping):
        return None
    if "resets_at" in raw:
        return raw["resets_at"]
    # Antigravity supplies an ISO timestamp. Never infer a reset from a relative countdown.
    value = raw.get("reset_time")
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        stamp = datetime.fromisoformat(value)
        return stamp.timestamp() if stamp.tzinfo is not None else None
    except (ValueError, OverflowError, OSError):
        return None


def _record(
    usage: _Readings,
    pool: str,
    field: str,
    raw: object,
    node: Mapping[str, Any],
    now: float,
    limit: int,
    mtime: float | None,
) -> None:
    sample = _fresh_sample(raw, node, now, limit, mtime)
    if sample is None:
        if pool == POOL_SONNET and field == "five_hour" and field not in usage.get(pool, {}):
            from safo import pool3p

            if pool3p.stale_full_five_hour(raw, node, now, limit, mtime):
                usage.setdefault(pool, {})[field] = (100.0, None, None, None)
        return
    if field in usage.get(pool, {}):
        return
    pct, stamp = sample
    remaining = None
    reset_at = _reset_at(raw)
    if field == "weekly":
        if not isinstance(raw, Mapping):
            keys = ("resets_in_s", "reset_time", "resets_at")
            raw = {key: node[f"wk_{key}"] for key in keys if f"wk_{key}" in node} or node
        if pool == POOL_SONNET:
            from safo import pool3p

            remaining = pool3p.sonnet_reset_seconds(raw, now, captured_at=stamp)
            if remaining is not None and 0 < remaining <= WEEK_SECONDS:
                reset_at = now + remaining
        else:
            remaining = _reset_seconds(raw, now)
    usage.setdefault(pool, {})[field] = (pct, reset_at, stamp, remaining)


def _read_antigravity(
    node: Mapping[str, Any], now: float, limit: int, usage: _Readings, mtime: float | None = None
) -> None:
    rows: list[tuple[str, object]] = []
    windows = node.get("windows")
    if isinstance(windows, list):
        for item in windows[:64]:
            if isinstance(item, Mapping):
                label = next((item[k] for k in ("id", "key", "name", "label") if k in item), None)
                rows.append((_norm(label), item))
    for key, value in node.items():
        rows.append((_norm(key), value))
    for label, raw in rows:
        target = _AGY_WINDOWS.get(label)
        if target is not None:
            _record(usage, target[0], target[1], raw, node, now, limit, mtime)


def _read_plain(
    node: Mapping[str, Any], pool: str, now: float, limit: int, usage: _Readings, mtime: float | None = None
) -> None:
    """Claude and Codex shapes: `weekly`/`five_hour`/`5h`/`wk` entries, or a `windows` list of labelled rows."""
    rows: list[tuple[str, object]] = []
    windows = node.get("windows")
    if isinstance(windows, list):
        for item in windows[:64]:
            if isinstance(item, Mapping):
                rows.append((_norm(item.get("label")), item))
    for key, value in node.items():
        rows.append((_norm(key), value))
    for label, raw in rows:
        field = _PLAIN_WINDOWS.get(label)
        if field is not None:
            _record(usage, pool, field, raw, node, now, limit, mtime)


def _read_snapshot(doc: object, now: float, limit: int, usage: _Readings) -> None:
    if not isinstance(doc, Mapping):
        return
    quota = doc.get("quota", doc)
    if not isinstance(quota, Mapping):
        return
    agy = quota.get("antigravity")
    if isinstance(agy, Mapping):
        _read_antigravity(agy, now, limit, usage)
    claude = quota.get("claude")
    if isinstance(claude, Mapping):
        _read_plain(claude, POOL_CLAUDE, now, limit, usage)
    codex = quota.get("codex")
    if isinstance(codex, Mapping):
        _read_plain(codex, POOL_CODEX, now, limit, usage)


def _agy_cache_node(doc: object) -> Mapping[str, Any] | None:
    """The cache is either FAFO's quota shape or raw `agy usage --json`; the file time dates an undated reading."""
    if not isinstance(doc, dict):
        return None
    command = doc.get("command")
    if isinstance(command, dict):
        data = command.get("data")
        groups = data.get("groups") if isinstance(data, dict) else None
        rows: list[dict[str, Any]] = []
        for group in groups[:16] if isinstance(groups, list) else []:
            buckets = group.get("buckets") if isinstance(group, dict) else None
            for bucket in buckets[:32] if isinstance(buckets, list) else []:
                if isinstance(bucket, dict):
                    capture = highwater.first_timestamp(bucket.get("captured_at"), group.get("captured_at"))
                    rows.append({**bucket, "captured_at": capture})
        capture = highwater.first_timestamp(
            data.get("captured_at") if isinstance(data, dict) else None,
            command.get("captured_at"),
            doc.get("captured_at"),
        )
        return {"windows": rows, "captured_at": capture, "as_of": doc.get("as_of")}
    return doc


def _fill_from_cache(path: str, pools: Sequence[str], now: float, limit: int, usage: _Readings, *, agy: bool) -> None:
    try:
        raw, mtime = _read_file(path, CACHE_MAX_BYTES, private=True)
        doc = bounded.loads(raw, CACHE_MAX_BYTES)
    except (_Absent, _Unsafe, ValueError, UnicodeError, RecursionError):
        return
    if agy:
        node = _agy_cache_node(doc)
        if node is not None:
            _read_antigravity(node, now, limit, usage, mtime)
    elif isinstance(doc, dict):
        _read_plain(doc, pools[0], now, limit, usage, mtime)


def default_snapshot_paths(home: str) -> tuple[str, ...]:
    """Trusted snapshot locations, in order. Derived only from the account uid and `home`; the caller's environment
    (`XDG_RUNTIME_DIR`, `HOME`) is never consulted. The later path is used only when the earlier one is absent."""
    state = f"{home}/.local/state/fafo/snapshot.json"
    try:
        real_home = account_home()
    except (KeyError, OSError):
        return (state,)
    if home == real_home:
        return (f"/run/user/{os.getuid()}/fafo/snapshot.json", state)
    return (state,)


def _agy_cache_path(home: str, env: Mapping[str, str] | None = None) -> str:
    """Resolve antigravity-usage.json honoring XDG_CACHE_HOME when explicit or matching active HOME."""
    from safo import agy_quota

    if env is not None:
        raw_xdg = env.get("XDG_CACHE_HOME", "")
        if raw_xdg and os.path.isabs(raw_xdg) and ".." not in PurePosixPath(raw_xdg).parts:
            return str(agy_quota.default_cache_path({"HOME": home, "XDG_CACHE_HOME": raw_xdg}))
        return f"{home}/.cache/safo/antigravity-usage.json"
    active_home = os.environ.get("HOME", "")
    raw_xdg = os.environ.get("XDG_CACHE_HOME", "")
    if (
        raw_xdg
        and os.path.isabs(raw_xdg)
        and ".." not in PurePosixPath(raw_xdg).parts
        and active_home
        and os.path.normpath(home) == os.path.normpath(active_home)
    ):
        return str(agy_quota.default_cache_path({"HOME": home, "XDG_CACHE_HOME": raw_xdg}))
    return f"{home}/.cache/safo/antigravity-usage.json"


def read_pool_usage(cfg: Config, now: float, home: str, *, env: Mapping[str, str] | None = None) -> Usage:
    """Fresh used percents per pool. FAFO snapshot first, the two cache files fill any pool field still missing."""
    limit = cfg.stale_seconds
    usage: _Readings = {}
    paths = (cfg.snapshot_path,) if cfg.snapshot_path else default_snapshot_paths(home)
    for path in paths:
        try:
            raw, _ = _read_file(path, SNAPSHOT_MAX_BYTES, private=False)
            _read_snapshot(bounded.loads(raw, SNAPSHOT_MAX_BYTES), now, limit, usage)
        except _Absent:
            continue  # genuinely absent: try the next trusted location
        except (_Unsafe, ValueError, UnicodeError, RecursionError):
            usage.clear()  # present but unsafe or corrupt: unreadable, never fall through to another file
        break

    def missing(pools: Sequence[str]) -> bool:
        return any(f not in usage.get(p, {}) for p in pools for f in ("weekly", "five_hour"))

    agy_cache = _agy_cache_path(home, env)
    if missing((POOL_CLAUDE,)):
        _fill_from_cache(f"{home}/.cache/safo/claude-usage.json", (POOL_CLAUDE,), now, limit, usage, agy=False)
    if missing((POOL_GEMINI, POOL_SONNET)):
        _fill_from_cache(agy_cache, (POOL_GEMINI, POOL_SONNET), now, limit, usage, agy=True)
    if missing((POOL_GEMINI, POOL_SONNET)):
        _fill_from_cache(f"{home}/.cache/safo/agy-usage.json", (POOL_GEMINI, POOL_SONNET), now, limit, usage, agy=True)
    # Only the first fresh reading for each field may update its high-water mark.
    directory = highwater.default_path(home=home).parent

    result: Usage = {}
    for pool, windows in usage.items():
        window = result.setdefault(pool, {})
        for field, (pct, reset, stamp, remaining) in windows.items():
            window[field] = highwater.clamp(directory, pool, field, pct, reset, now, captured_at=stamp)
            if remaining is not None and 0 < remaining <= WEEK_SECONDS:
                window["resets_in_s"] = remaining
    _attach_proactive_burn_ratio(cfg, result, now, agy_cache)
    return result


def _attach_proactive_burn_ratio(cfg: Config, result: Usage, now: float, cache_path: str) -> None:
    """Compute proactive burn_ratio for the primary pool from monotonic history when available."""
    primary = cfg.primary_pool
    if primary not in (POOL_GEMINI, POOL_SONNET):
        return
    window = result.get(primary)
    if not window or "weekly" not in window or "resets_in_s" not in window:
        return
    from pathlib import Path

    from safo import agy_quota

    history = agy_quota.read_cache_history(Path(cache_path))
    samples = history.get(primary, ())
    if not samples:
        return
    metrics = agy_quota.compute_burn_metrics(
        samples,
        weekly_used_pct=window["weekly"],
        resets_at=now + window["resets_in_s"],
        now=now,
    )
    if metrics.burn_ratio is not None and math.isfinite(metrics.burn_ratio) and metrics.burn_ratio > 0.0:
        window["burn_ratio"] = round(metrics.burn_ratio, 3)


# -- the balance decision ----------------------------------------------------------------------------------------------


def _locked(window: Mapping[str, float]) -> bool:
    return any(
        (value := _percentage(window.get(field))) is not None and value >= LOCKDOWN_PCT
        for field in ("weekly", "five_hour")
    )


def _show(window: Mapping[str, float], field: str) -> str:
    value = _percentage(window.get(field))
    return f"{value:.0f}%" if value is not None else "n/a"


def _missing(cfg: Config, what: str) -> Verdict:
    if cfg.fail_closed_on_missing:
        return Verdict(
            "deny", f"safo-pool-guard: no fresh quota telemetry for {what} and fail_closed_on_missing is set"
        )
    return Verdict("notice", f"safo-pool-guard: no fresh quota telemetry for {what}; allowing")


def _hot(cfg: Config, window: Mapping[str, float]) -> bool:
    return "five_hour" in window and window["five_hour"] >= cfg.five_hour_hot_pct


def _complete_windows(window: Mapping[str, float]) -> bool:
    return all(_percentage(window.get(field)) is not None for field in ("weekly", "five_hour"))


def _missing_worker_data(cfg: Config, pool: str, window: Mapping[str, float]) -> str | None:
    if not cfg.fail_closed_on_missing:
        return None
    if not _complete_windows(window):
        return f"{pool} weekly/5h telemetry"
    if pool == cfg.primary_pool:
        remaining = _num(window.get("resets_in_s"))
        if remaining is None or not 0 < remaining <= WEEK_SECONDS:
            return f"{pool} reset"
    return None


def _over_pace(cfg: Config, pool: str, window: Mapping[str, float]) -> bool:
    return pool == cfg.primary_pool and (_pace_trips(cfg, window, _pace(cfg, window)) or _burn_trips(cfg, window))


def _preferred(cfg: Config, usage: Usage) -> str | None:
    primary = cfg.primary_pool
    if primary is None or primary not in cfg.redirectable_workers:
        return None
    window = usage.get(primary, {})
    if _missing_worker_data(cfg, primary, window):
        return None
    if primary == POOL_SONNET and _third_party_denial(cfg, window):
        return None
    pace = _pace(cfg, window)
    if (
        pace is None
        or _pace_trips(cfg, window, pace)
        or _burn_trips(cfg, window)
        or _locked(window)
        or _hot(cfg, window)
    ):
        return None
    return primary


def _third_party_denial(cfg: Config, window: Mapping[str, float] | None) -> str:
    from safo import pool3p

    return pool3p.sonnet_denial(window, cfg.third_party)


def _candidates(cfg: Config, usage: Usage, target: str) -> list[tuple[int, str, dict[str, float]]]:
    found = []
    for rank, pool in enumerate(cfg.redirectable_workers):
        window = usage.get(pool)
        if pool == target or not window or "weekly" not in window or _locked(window):
            continue
        if _missing_worker_data(cfg, pool, window) or _hot(cfg, window) or _over_pace(cfg, pool, window):
            continue
        if pool == POOL_SONNET and _third_party_denial(cfg, window):
            continue
        found.append((rank, pool, window))
    return found


def _coolest(cands: list[tuple[int, str, dict[str, float]]]) -> tuple[int, str, dict[str, float]]:
    low = min(c[2]["weekly"] for c in cands)
    return min((c for c in cands if c[2]["weekly"] <= low + TIE_PP), key=lambda c: c[0])


def _spillover(cfg: Config, usage: Usage) -> str | None:
    source = cfg.primary_pool
    if source is None or source not in cfg.ready_workers:
        return None
    window = usage.get(source, {})
    if not (_over_pace(cfg, source, window) or _hot(cfg, window) or _locked(window)):
        return None
    cands = _candidates(cfg, usage, source)
    for _, pool, candidate in cands:
        if candidate["weekly"] < cfg.weekly_high_pct:
            return pool
    return _coolest(cands)[1] if cands else None


def recommend(cfg: Config, usage: Usage) -> str | None:
    preferred = _preferred(cfg, usage) or _spillover(cfg, usage)
    if preferred:
        return preferred
    # Status must not point back at a 5h-hot worker just because its weekly use is low.
    for pool in cfg.ready_workers:
        if _hot(cfg, usage.get(pool, {})):
            cool = _cool_five_hour(cfg, usage, pool)
            if cool is not None:
                return cool
    cands = _admitted_candidates(cfg, usage, "")
    return _coolest(cands)[1] if cands else None


def _cool_five_hour(cfg: Config, usage: Usage, target: str) -> str | None:
    """Prefer a fully admitted cool worker over a fail-open telemetry fallback."""
    found = []
    for rank, pool in enumerate(cfg.redirectable_workers):
        window = usage.get(pool)
        if pool == target or not window or _locked(window) or _hot(cfg, window):
            continue
        if _missing_worker_data(cfg, pool, window) or _over_pace(cfg, pool, window):
            continue
        if pool == POOL_SONNET and _third_party_denial(cfg, window):
            continue
        five = window.get("five_hour")
        weekly = window.get("weekly")
        if five is None or five >= cfg.five_hour_cool_pct:
            continue
        if weekly is None or weekly < COOL_WEEKLY_CEILING_FOR_FIVE_HOUR:
            verdict = _judge_weekly(cfg, usage, pool)
            if verdict.kind != "deny":
                found.append((verdict.kind != "allow", five, rank, pool))
    return min(found)[3] if found else None


def _deny(target: str, here: Mapping[str, float], pick: str, usage: Usage, reason: str) -> Verdict:
    other = usage[pick]
    return Verdict(
        "deny",
        f"safo-pool-guard: {target} is hot (weekly {_show(here, 'weekly')}, 5h {_show(here, 'five_hour')}). {pick} "
        f"is eligible (weekly {_show(other, 'weekly')}, 5h {_show(other, 'five_hour')}); {reason}. "
        f"Use `{REPLACEMENT[pick]}` instead.",
    )


_NETWORK_TASK_CLASSES = frozenset({"implementer-network", "live-host", "web-read"})
_UNBORN_HEAD_HINT = (
    " Empty repo (0 commits / unborn HEAD): create an initial commit on main first before creating a worktree."
)


def is_unborn_head(cwd: str | None) -> bool:
    """Read-only, zero-subprocess check for a valid git repo with unborn HEAD (0 commits)."""
    if not isinstance(cwd, str) or not cwd.startswith("/") or "\0" in cwd:
        return False
    cur = os.path.normpath(cwd)
    git_dir: str | None = None
    for _ in range(64):
        candidate = os.path.join(cur, ".git")
        try:
            st = os.lstat(candidate)
        except OSError:
            st = None
        if st is not None:
            if (
                stat.S_ISDIR(st.st_mode)
                and st.st_uid == os.geteuid()
                and trust.trusted_directory(st, allow_sticky_root=False)
            ):
                git_dir = candidate
            break
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    if git_dir is None:
        return False
    try:
        if stat.S_ISDIR(os.lstat(os.path.join(git_dir, "reftable")).st_mode):
            return False
    except OSError:
        pass
    try:
        raw_head, _ = _read_file(os.path.join(git_dir, "HEAD"), 512, private=False)
    except (_Absent, _Unsafe):
        return False
    head_text = raw_head.decode("utf-8", errors="ignore").strip()
    if not head_text.startswith("ref: "):
        return False
    ref_name = head_text[5:].strip()
    if not ref_name.startswith("refs/") or "\0" in ref_name or ".." in ref_name.split("/"):
        return False
    ref_path = os.path.join(git_dir, ref_name)
    try:
        os.lstat(ref_path)
        return False
    except FileNotFoundError:
        pass
    except OSError:
        return False
    try:
        packed, _ = _read_file(os.path.join(git_dir, "packed-refs"), 256 * 1024, private=False)
    except _Absent:
        return True
    except _Unsafe:
        return False
    needle = f" {ref_name}"
    for line in packed.decode("utf-8", errors="ignore").splitlines():
        if line.startswith(("#", "^")):
            continue
        if line.endswith(needle):
            return False
    return True


def _pool_has_headroom(cfg: Config, usage: Usage, pool: str) -> bool:
    if pool not in cfg.ready_workers:
        return False
    window = usage.get(pool)
    if not window or "weekly" not in window or _locked(window) or _hot(cfg, window):
        return False
    if pool == POOL_SONNET and _third_party_denial(cfg, window):
        return False
    return not _missing_worker_data(cfg, pool, window)


def _lockdown_advice(
    cfg: Config,
    usage: Usage,
    target: str,
    *,
    task_class: str | None = None,
    unborn_head: bool = False,
) -> str:
    replacement = recommend(cfg, usage) or _cool_five_hour(cfg, usage, target)
    if not replacement:
        advice = "no replacement worker pool is available; wait for a reset"
        return advice + _UNBORN_HEAD_HINT if unborn_head else advice
    if target == POOL_GEMINI and task_class in _NETWORK_TASK_CLASSES:
        codex_ok = replacement == POOL_CODEX or _pool_has_headroom(cfg, usage, POOL_CODEX)
        sonnet_ok = replacement == POOL_SONNET or _pool_has_headroom(cfg, usage, POOL_SONNET)
        if codex_ok and sonnet_ok:
            advice = (
                "safo-agy-run --sandbox blocks network/sibling repos; "
                f"use `{REPLACEMENT[POOL_CODEX]}` or `/swarm` with a 3P Sonnet worker instead."
            )
        elif codex_ok:
            advice = f"safo-agy-run --sandbox blocks network/sibling repos; use `{REPLACEMENT[POOL_CODEX]}` instead."
        elif sonnet_ok:
            advice = (
                "safo-agy-run --sandbox blocks network/sibling repos; use `/swarm` with a 3P Sonnet worker instead."
            )
        else:
            advice = f"Use `{REPLACEMENT[replacement]}` instead."
    else:
        advice = f"Use `{REPLACEMENT[replacement]}` instead."
    if unborn_head:
        advice += _UNBORN_HEAD_HINT
    return advice


def judge_pool(
    cfg: Config,
    usage: Usage,
    target: str,
    *,
    task_class: str | None = None,
    unborn_head: bool = False,
) -> Verdict:
    """Report skipped alternatives unless the verdict already lists every worker."""
    verdict = _judge_pool(cfg, usage, target, task_class=task_class, unborn_head=unborn_head)
    if not cfg.ready_workers:
        return verdict
    skipped: list[str] = []
    for p in cfg.worker_pools:
        if p not in WORKER_POOLS or p == target:
            continue
        if cfg.worker(p).state != "ready":
            skipped.append(f"{p} ({cfg.worker(p).reason})")
        elif cfg.is_tripped(p):
            skipped.append(f"{p} ({cfg.tripped_count(p)} consecutive exit=60 trips in 15m)")
    if not skipped:
        return verdict
    note = "skipped " + ", ".join(skipped)
    if verdict.kind == "allow":
        return Verdict("notice", f"safo-pool-guard: {note}.")
    return Verdict(verdict.kind, f"{verdict.message} {note}.")


def _unavailable_target(cfg: Config, usage: Usage, target: str) -> Verdict | None:
    if not cfg.ready_workers:
        reasons = ", ".join(
            f"{pool} ({cfg.worker(pool).reason if pool in cfg.worker_pools else 'excluded'})" for pool in WORKER_POOLS
        )
        message = f"safo-pool-guard: no verified ready worker pool, nothing was run. {reasons}. Wait for recovery."
        # Preserve actionable runner diagnostics without printing paths or exception text.
        if target in WORKER_POOLS and cfg.worker(target).reason == "invalid-runner":
            key = "codex" if target == POOL_CODEX else "agy"
            message += f' Check {key}-run.json and the executable configured under "{key}".'
        return Verdict("deny", message)
    worker = cfg.worker(target)
    unhealthy = worker.reason in ("failed", "degraded")
    if worker != DISABLED and not unhealthy:
        return None
    best = recommend(cfg, usage) or _cool_five_hour(cfg, usage, target)
    if best is None and unhealthy and not cfg.fail_closed_on_missing:
        best = next((pool for pool in cfg.ready_workers if not usage.get(pool)), None)
    hint = f"Use `{REPLACEMENT[best]}` instead." if best else "Wait for a healthy worker pool."
    return Verdict("deny", f"safo-pool-guard: {target} is {worker.reason}. {hint}")


def _judge_pool(
    cfg: Config,
    usage: Usage,
    target: str,
    *,
    task_class: str | None = None,
    unborn_head: bool = False,
) -> Verdict:
    blocked = _unavailable_target(cfg, usage, target)
    if blocked:
        return blocked
    here = usage.get(target)
    if here and _locked(here):
        return Verdict(
            "deny",
            f"safo-pool-guard: {target} is in lockdown (weekly {_show(here, 'weekly')}, "
            f"5h {_show(here, 'five_hour')}); "
            f"{_lockdown_advice(cfg, usage, target, task_class=task_class, unborn_head=unborn_head)}",
        )
    if target == POOL_CLAUDE and target not in cfg.worker_pools:
        replacement = recommend(cfg, usage)
        advice = f"Use `{REPLACEMENT[replacement]}` instead." if replacement else "No eligible worker pool."
        return Verdict("deny", f"safo-pool-guard: {target} is disabled. {advice}")

    missing = _missing_worker_data(cfg, target, here or {})
    if missing:
        return _missing(cfg, missing)
    primary = _preferred(cfg, usage)
    if target == primary:
        return ALLOW
    if target == POOL_SONNET and primary == POOL_GEMINI:
        return Verdict(
            "deny",
            f"safo-pool-guard: {primary} weekly pace is below primary_pace_limit ({cfg.primary_pace_limit:g}x). "
            f"Return Antigravity work to the primary. Use `{REPLACEMENT[primary]}` instead.",
        )
    if here and target == POOL_SONNET and "weekly" in here:
        denial = _third_party_denial(cfg, here)
        if denial:
            replacement = recommend(cfg, usage) or _cool_five_hour(cfg, usage, target)
            if replacement is not None and replacement in usage:
                return _deny(target, here, replacement, usage, denial)
            return Verdict(
                "deny",
                f"safo-pool-guard: {target} is ineligible (weekly {_show(here, 'weekly')}, "
                f"5h {_show(here, 'five_hour')}); {denial}.",
            )
    if here and target == cfg.primary_pool and target in cfg.ready_workers:
        reasons = []
        pace = _pace(cfg, here)
        if _pace_trips(cfg, here, pace) and pace is not None:
            reasons.append(f"weekly pace {pace:.2f}x >= {cfg.primary_pace_limit}x")
        if _burn_trips(cfg, here):
            reasons.append(f"proactive burn ratio {here['burn_ratio']:.2f}x >= {cfg.proactive_burn_ratio_limit}x")
        if _hot(cfg, here):
            reasons.append(f"5h {here['five_hour']:.0f}% >= {cfg.five_hour_hot_pct:g}%")
        if reasons:
            replacement = _spillover(cfg, usage)
            if replacement is not None:
                return _deny(target, here, replacement, usage, ", ".join(reasons))
    if here and _hot(cfg, here):
        # A hot 5h reading is decisive: judged first, independent of any weekly reading on either side.
        hot = f"5h {here['five_hour']:.0f}% >= {cfg.five_hour_hot_pct:g}%"
        if primary is not None:
            return _deny(target, here, primary, usage, hot)
        pick = _cool_five_hour(cfg, usage, target)
        if pick is not None:
            return _deny(target, here, pick, usage, f"{hot} while a pool is under {cfg.five_hour_cool_pct:g}%")
        if cfg.ready_workers and all(_hot(cfg, usage.get(pool, {})) for pool in cfg.ready_workers):
            return Verdict("deny", "safo-pool-guard: all worker pools are 5h hot; wait for a reset")
        # Below lockdown, no cool replacement alone does not block a launch. Apply normal weekly rules.
    if not here or "weekly" not in here:
        return _missing(cfg, target)
    if _spillover(cfg, usage) == target:
        return ALLOW
    verdict = _judge_weekly(cfg, usage, target)
    if verdict.kind != "deny":
        return verdict
    # A tight spread can disqualify the preferred worker within a weekly tie.
    return _judge_weekly(cfg, usage, target, _admitted_candidates(cfg, usage, target))


def _admitted_candidates(cfg: Config, usage: Usage, target: str) -> list[tuple[int, str, dict[str, float]]]:
    return [c for c in _candidates(cfg, usage, target) if _judge_weekly(cfg, usage, c[1]).kind != "deny"]


def _judge_weekly(
    cfg: Config, usage: Usage, target: str, cands: list[tuple[int, str, dict[str, float]]] | None = None
) -> Verdict:
    """Ready, non-hot replacements only need this final admission check."""
    here = usage.get(target)
    if not here or "weekly" not in here:
        return _missing(cfg, target)
    others = [p for p in cfg.redirectable_workers if p != target]
    if not others:
        if any(cfg.is_tripped(p) for p in cfg.ready_workers if p != target):
            return ALLOW
        return Verdict("notice", "safo-pool-guard: no verified alternative worker pool, allowing launch.")
    if not any("weekly" in usage.get(p, {}) for p in others):
        return _missing(cfg, "any other worker pool")
    if cands is None:
        cands = _candidates(cfg, usage, target)
    if not cands:
        return ALLOW
    weekly = here["weekly"]
    _, best, best_w = _coolest(cands)
    reason = ""
    if weekly - best_w["weekly"] >= cfg.spread_pct:
        reason = f"weekly spread {weekly - best_w['weekly']:.0f}pp >= {cfg.spread_pct:g}pp"
    elif weekly >= cfg.weekly_high_pct and best_w["weekly"] < COOL_WEEKLY_FOR_HIGH:
        reason = f"weekly {weekly:.0f}% >= {cfg.weekly_high_pct:g}% while a pool is under {COOL_WEEKLY_FOR_HIGH:g}%"
    if not reason:
        return ALLOW
    primary = _preferred(cfg, usage)
    if primary is not None and primary != best:
        reason += f" (compared with {best})"
    return _deny(target, here, primary or best, usage, reason)


def judge_exempt(
    cfg: Config,
    usage: Usage,
    who: str,
    *,
    task_class: str | None = None,
    unborn_head: bool = False,
) -> Verdict:
    """Check Gemini lockdown and strict telemetry requirements for research launches."""
    blocked = _unavailable_target(cfg, usage, POOL_GEMINI)
    if blocked:
        return blocked
    worker = cfg.worker(POOL_GEMINI)
    if worker.state == "unknown":
        return Verdict("deny", f"safo-pool-guard: {POOL_GEMINI} availability unknown ({worker.reason}).")
    gemini = usage.get(POOL_GEMINI)
    if not gemini:
        return _missing(cfg, POOL_GEMINI)
    if _locked(gemini):
        return Verdict(
            "deny",
            f"safo-pool-guard: {POOL_GEMINI} is in lockdown (weekly {_show(gemini, 'weekly')}, "
            f"5h {_show(gemini, 'five_hour')}); {who} is blocked. "
            f"{_lockdown_advice(cfg, usage, POOL_GEMINI, task_class=task_class, unborn_head=unborn_head)}",
        )
    if cfg.fail_closed_on_missing and not _complete_windows(gemini):
        return _missing(cfg, POOL_GEMINI)
    return ALLOW


# -- tool call routing -------------------------------------------------------------------------------------------------


def _agent_target(model: object, *, antigravity: bool = False) -> str | None:
    name = model.strip().lower() if isinstance(model, str) else ""
    if name in ("", "inherit", "pro", "flash", "flash_lite") or name.startswith("gemini"):
        return POOL_GEMINI
    if any(word in name for word in ("sonnet", "haiku", "opus", "claude")):
        return POOL_SONNET if antigravity else POOL_CLAUDE
    if antigravity and (name == "v4" or name.startswith(("v4-", "v4_"))):
        return POOL_GEMINI
    return None


def _short(value: object) -> str:
    text = value if isinstance(value, str) else ""
    return "".join(c for c in text[:40] if c.isprintable() and not c.isspace()) or "subagent"


def _parse_agent_class(prompt: str) -> tuple[str | None, str | None]:
    """Return (task_class, error_message) without importing process/network modules."""
    from safo import pace

    try:
        return pace.parse_class_marker(prompt), None
    except pace.ClassMarkerError:
        return None, f"safo-pool-guard: invalid class marker; {pace.VALID_CLASSES_HINT}"


def judge_agent(
    cfg: Config,
    inputs: Inputs,
    tool_input: Mapping[str, Any],
    *,
    antigravity: bool = False,
    cwd: str | None = None,
) -> Verdict:
    kind = tool_input.get("subagent_type", tool_input.get("TypeName"))
    model = tool_input.get("model", tool_input.get("Model"))
    extra = tool_input.get("extra_models", [])
    if not isinstance(extra, list) or not all(isinstance(item, str) for item in extra):
        return Verdict("deny", "safo-pool-guard: extra_models must be a list of strings")
    if model is not None and not isinstance(model, str):
        return Verdict("deny", "safo-pool-guard: invalid model")
    raw_prompt = tool_input.get("prompt", tool_input.get("Prompt"))
    task_class: str | None = None
    if isinstance(raw_prompt, str) and raw_prompt:
        task_class, class_err = _parse_agent_class(raw_prompt)
        if class_err is not None:
            return Verdict("deny", class_err)
    return _judge_models(
        cfg,
        inputs,
        (model, *extra),
        antigravity=antigravity,
        kind=kind,
        task_class=task_class,
        unborn_head=is_unborn_head(cwd),
    )


def _judge_models(
    cfg: Config,
    inputs: Inputs,
    models: Sequence[str | None],
    *,
    antigravity: bool,
    kind: object = None,
    task_class: str | None = None,
    unborn_head: bool = False,
) -> Verdict:
    # Keep unknown models in the set for exemption checks. Judge each distinct pool once.
    targets = dict.fromkeys(_agent_target(item, antigravity=antigravity) for item in models)
    if isinstance(kind, str) and kind in cfg.exempt_subagents and targets.keys() == {POOL_GEMINI}:
        return judge_exempt(*inputs(), f"subagent {_short(kind)}", task_class=task_class, unborn_head=unborn_head)
    result = ALLOW
    for target in targets:
        if target is None:
            continue
        verdict = judge_pool(*inputs(), target, task_class=task_class, unborn_head=unborn_head)
        if verdict.kind == "deny":
            return verdict
        if verdict.kind == "notice":
            result = verdict
    return result


_WORKFLOW_CALLS = frozenset({"agent", "parallel", "pipeline", "phase", "call_tool", "invoke_subagent", "swarm"})
_WORKFLOW_BLOCKED_NAMES = frozenset(
    {
        "eval",
        "exec",
        "compile",
        "getattr",
        "setattr",
        "delattr",
        "globals",
        "locals",
        "vars",
        "open",
        "builtins",
        "importlib",
        "subprocess",
        "os",
        "sys",
    }
)


def _workflow_models(script: object) -> list[str]:
    """Inspect inline Python syntax only. Never load a path or evaluate an expression."""
    if not isinstance(script, str) or len(script.encode()) > MAX_WORKFLOW_BYTES or not script.strip():
        raise ValueError
    tree = ast.parse(script)
    if not tree.body:
        raise ValueError
    models: list[str] = []

    def collect(value: ast.expr) -> None:
        if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
            raise ValueError
        models.append(value.value)

    callees = {call.func for call in ast.walk(tree) if isinstance(call, ast.Call)}
    for count, node in enumerate(ast.walk(tree), start=1):
        if count > MAX_WORKFLOW_AST_NODES:
            raise ValueError
        if isinstance(node, ast.stmt) and not isinstance(node, (ast.Expr, ast.Assign, ast.If, ast.For, ast.Pass)):
            raise ValueError
        if isinstance(node, (ast.Assign, ast.For)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                items = target.elts if isinstance(target, (ast.Tuple, ast.List)) else [target]
                if not all(isinstance(item, ast.Name) for item in items):
                    raise ValueError
        elif isinstance(node, ast.Call):
            if not isinstance(node.func, ast.Name) or node.func.id not in _WORKFLOW_CALLS:
                raise ValueError
        elif isinstance(node, ast.Name):
            if node.id.startswith("__") or node.id in _WORKFLOW_BLOCKED_NAMES:
                raise ValueError
            if node.id in _WORKFLOW_CALLS and node not in callees:
                raise ValueError
        elif isinstance(
            node,
            (
                ast.Attribute,
                ast.Lambda,
                ast.DictComp,
                ast.ListComp,
                ast.SetComp,
                ast.GeneratorExp,
                ast.NamedExpr,
                ast.Starred,
                ast.BitOr,
            ),
        ):
            raise ValueError
        elif isinstance(node, ast.keyword):
            if node.arg is None:
                raise ValueError
            if node.arg in ("model", "Model"):
                collect(node.value)
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values, strict=True):
                if not isinstance(key, ast.Constant):
                    raise ValueError
                if key.value in ("model", "Model"):
                    collect(value)
    return models


_SEPARATORS = frozenset(";&|()\n")
# Only consume control words in command position. Parentheses already delimit segments.
_CONTROL_WORDS = frozenset(
    (
        "if",
        "then",
        "elif",
        "else",
        "fi",
        "do",
        "done",
        "while",
        "until",
        "for",
        "case",
        "in",
        "!",
        "{",
        "}",
        "nocorrect",
        "noglob",
    )
)
_WRAPPER_ARGS: dict[str, frozenset[str]] = {
    "env": frozenset({"-u", "-C", "-S", "-a", "--argv0", "--unset", "--chdir", "--split-string"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "timeout": frozenset({"-k", "-s", "--kill-after", "--signal"}),
    "ionice": frozenset({"-c", "-n", "-p", "-P", "-u"}),
    "stdbuf": frozenset({"-i", "-o", "-e"}),
    "sudo": frozenset({"-u", "-g", "-C", "-h", "-p", "-r", "-t"}),
    "exec": frozenset({"-a"}),
    "command": frozenset(),
    "nohup": frozenset(),
    "time": frozenset(),
    "builtin": frozenset(),
    "setsid": frozenset(),
}
_SHELLS = frozenset({"bash", "sh", "zsh", "dash"})
_LAUNCHERS = {
    "safo-agy-run": "agy",
    "safo-claude-run": "claude",
    "safo-codex-run": "codex",
    "safo.agyrun": "agy",
    "safo.clauderun": "claude",
    "safo.codexrun": "codex",
}
_AGY_GEMINI = frozenset({"implementer-gemini", "review-gemini", "fast-gemini", "gemini-worker"})
_AGY_RESEARCH = frozenset({"research", "gemini-research"})
_AGY_SONNET = frozenset({"implementer-sonnet", "review-sonnet", "sonnet-worker", "sonnet-review"})


def _is_assignment(word: str) -> bool:
    head, eq, _ = word.partition("=")
    return bool(eq) and bool(head) and (head[0].isalpha() or head[0] == "_") and head.replace("_", "a").isalnum()


def _joined(command: str) -> str:
    return command.replace("\\\r\n", "").replace("\\\n", "")


def _segments(command: str) -> list[list[str]]:
    # Split before shlex removes quotes and escapes from literal punctuation.
    return [words for part in _command_parts(_joined(command)) if (words := shlex.split(part))]


def _worker_like(command: str) -> bool:
    flat = "".join(c for c in command.lower() if c not in "'\"\\\n\r")
    return "$(" in command or "`" in command or any(word in flat for word in _FAST_WORDS)


class _Unbalanced(Exception):
    pass


def _command_parts(text: str) -> list[str]:
    """Split at active shell separators and mark active expansions with _DYN."""
    parts: list[str] = []
    out: list[str] = []
    n = len(text)
    i = 0
    single = double = False
    word_start = True
    while i < n:
        c = text[i]
        if c == "#" and word_start and not single and not double:
            i = text.find("\n", i)
            if i < 0:
                break
            c = text[i]
        word_start = c in " \t<>" or c in _SEPARATORS
        if single:
            out.append(c)
            single = c != "'"
        elif c == "\\":
            out.append(text[i : i + 2])
            i += 1
        elif c == "'" and not double:
            single = True
            out.append(c)
        elif c == '"':
            double = not double
            out.append(c)
        elif c in "$`":
            out.append(_DYN)
        elif not double and c in _SEPARATORS:
            if out:
                parts.append("".join(out))
                out.clear()
        else:
            out.append(c)
        i += 1
    if out:
        parts.append("".join(out))
    return parts


def _tick_end(text: str, start: int) -> int:
    k = start + 1
    while k < len(text):
        if text[k] == "\\":
            k += 2
            continue
        if text[k] == "`":
            return k
        k += 1
    raise _Unbalanced


def _span_end(text: str, start: int, nest: int) -> int:
    """Index of the `)` closing a `$(` whose body starts at `start`; quote, escape and nesting aware."""
    if nest > MAX_SUBST_DEPTH:
        raise _Unbalanced
    n = len(text)
    j = start
    parens = 0
    double = False
    while j < n:
        c = text[j]
        if c == "\\":
            j += 2
            continue
        if c == "'" and not double:
            k = text.find("'", j + 1)
            if k < 0:
                raise _Unbalanced
            j = k + 1
            continue
        if c == "`":
            j = _tick_end(text, j) + 1
            continue
        if c == "$" and text[j + 1 : j + 2] == "(":
            j = _span_end(text, j + 2, nest + 1) + 1
            continue
        if c == '"':
            double = not double
        elif not double:
            if c == "(":
                parens += 1
            elif c == ")":
                if parens == 0:
                    return j
                parens -= 1
        j += 1
    raise _Unbalanced


def _substitution_bodies(text: str) -> list[str]:
    """The inner text of each top-level `$(...)` and backtick span outside single quotes. _Unbalanced when unclosed."""
    bodies: list[str] = []
    n = len(text)
    i = 0
    single = double = False
    word_start = True
    while i < n:
        c = text[i]
        if c == "#" and word_start and not single and not double:
            i = text.find("\n", i)
            if i < 0:
                break
            c = text[i]
        word_start = c in " \t<>" or c in _SEPARATORS
        if single:
            single = c != "'"
        elif c == "\\":
            i += 1
        elif c == '"':
            double = not double
        elif c == "'" and not double:
            single = True
        elif c == "`":
            end = _tick_end(text, i)
            bodies.append(text[i + 1 : end])
            i = end
        elif (c == "$" or (c in "<>" and not double)) and text[i + 1 : i + 2] == "(":
            end = _span_end(text, i + 2, 0)
            bodies.append(text[i + 2 : end])
            i = end
        i += 1
    return bodies


def _flat(text: str) -> str:
    return "".join(c for c in text.lower() if c not in "'\"\\\n\r")


def _dynamic_word(word: str) -> bool:
    return _DYN in word.rsplit("/", 1)[-1]


def _env_payload(words: Sequence[str], end: int) -> str | None:
    """The `env -S` / `--split-string` payload (plus the words after it) in the wrapper prefix `words[:end]`."""
    for k in range(end):
        if PurePosixPath(words[k]).name != "env":
            continue
        m = k + 1
        while m < end and words[m].startswith("-") and words[m] != "--":
            opt = words[m]
            text: str | None = None
            after = m + 1
            if opt == "--split-string" or opt == "-S":
                text = words[m + 1] if m + 1 < len(words) else ""
                after = m + 2
            elif opt.startswith("--split-string="):
                text = opt.partition("=")[2]
            elif not opt.startswith("--") and "S" in opt[1:]:
                text = opt[opt.index("S") + 1 :]
                if not text:
                    text = words[m + 1] if m + 1 < len(words) else ""
                    after = m + 2
            if text is not None:
                return text + " " + " ".join(shlex.quote(w) for w in words[after:])
            m += 2 if opt in _WRAPPER_ARGS["env"] else 1
    return None


def _classes_of(args: Sequence[str]) -> list[str | None]:
    """Every `--class` value (None when it has no value), abbreviations included; argparse keeps only the last."""
    found: list[str | None] = []
    for i, arg in enumerate(args):
        name, eq, value = arg.partition("=")
        if len(name) >= 3 and name.startswith("--") and "--class".startswith(name):
            found.append(value if eq else (args[i + 1] if i + 1 < len(args) else None))
    return found


def _command_index(words: Sequence[str]) -> int:
    """Index of the real program after assignments and wrappers (with their option values)."""
    i = 0
    while i < len(words):
        # Parentheses already split f() and subshell bodies into separate segments.
        if words[i] == "function" and i + 1 < len(words):
            i += 2  # keyword and function name
            continue
        if words[i] == "coproc":
            i += 1
            # A brace disambiguates a name. For simple commands, recognize the
            # uppercase NAME convention without consuming commands like echo.
            if i + 1 < len(words) and words[i].isidentifier() and (words[i + 1] == "{" or words[i].isupper()):
                i += 1
            continue
        if words[i] in _CONTROL_WORDS or _is_assignment(words[i]):
            i += 1
            continue
        wrapper = PurePosixPath(words[i]).name
        if wrapper not in _WRAPPER_ARGS:
            break
        i += 1
        valued = _WRAPPER_ARGS[wrapper]
        while i < len(words) and words[i].startswith("-"):
            if words[i] == "--":
                i += 1
                break
            i += 2 if words[i] in valued else 1
        if wrapper == "timeout" and i < len(words):
            i += 1  # the duration operand
    return i


def _is_c_flag(word: str) -> bool:
    return word == "-c" or (word[:1] == "-" and word[1:2] != "-" and "c" in word)


def _launcher_at(words: Sequence[str], i: int) -> str | None:
    program = PurePosixPath(words[i]).name
    if program in _LAUNCHERS:
        return _LAUNCHERS[program]
    if program.startswith("python") and "-m" in words[i + 1 :]:
        at = words.index("-m", i + 1)
        if at + 1 < len(words) and words[at + 1] in _LAUNCHERS:
            return _LAUNCHERS[words[at + 1]]
    return None


def _eval_or_shell_script(program: str, rest: Sequence[str]) -> tuple[str, str] | None:
    """(`eval`, joined arguments) or (`shell`, the `-c` script) for a segment, else None."""
    if program == "eval":
        return "eval", " ".join(rest)
    shell_c = next((k for k, w in enumerate(rest) if _is_c_flag(w)), None)
    if program in _SHELLS and shell_c is not None and shell_c + 1 < len(rest):
        return "shell", rest[shell_c + 1]
    return None


def _nested(text: str, depth: int, nest: int) -> list[tuple[str, list[str | None]]]:
    """Judge a nested command text (shell script, eval payload, env -S payload)."""
    if depth < MAX_SHELL_DEPTH:
        return launches(text, depth + 1, nest)
    return [(UNPARSEABLE, [])] if _worker_like(text) or any(_DYN in part for part in _command_parts(text)) else []


def _launch(kind: str, args: Sequence[str]) -> tuple[str, list[str | None]]:
    """A launcher hit. A launcher with an expansion among its arguments (before `--`) cannot be statically routed or
    proven security-exempt, so it fails closed."""
    before_sep = args[: args.index("--") if "--" in args else len(args)]
    if any(_DYN in a for a in before_sep):
        return DYNAMIC, []
    return kind, _classes_of(args)


_HEREDOC_DEST = (
    r"(?:'[^'\s;&|<>`$*?\[\]{}\\\r\n!]+'|\"[^\"\s;&|<>`$*?\[\]{}\\\r\n!]+\"|[^\s;&|<>`$*?\[\]{}\\\r\n!'\"`]+)"
)
_HEREDOC_DELIM = r"<<(-?)[ \t]*(?:'([A-Za-z_][A-Za-z0-9_]*)'|\"([A-Za-z_][A-Za-z0-9_]*)\"|\\([A-Za-z_][A-Za-z0-9_]*))"
_CAT_HEREDOC_REDIR_FIRST = re.compile(
    rf"[ \t]*cat(?=[ \t<>])[ \t]*(>>?)[ \t]*({_HEREDOC_DEST})[ \t]*{_HEREDOC_DELIM}[ \t]*\Z"
)
_CAT_HEREDOC_DELIM_FIRST = re.compile(
    rf"[ \t]*cat(?=[ \t<>])[ \t]*{_HEREDOC_DELIM}[ \t]*(>>?)[ \t]*({_HEREDOC_DEST})[ \t]*\Z"
)
_HEREDOC_TAIL = re.compile(rf"{_HEREDOC_DELIM}[ \t]*\Z")
_GH_HEADER_FORBIDDEN_UNQUOTED = frozenset(";|&<>()$`\\#!*?[]{}")
_GH_HEADER_FORBIDDEN_DQUOTE = frozenset("$`\\!")
_GH_HEREDOC_ALLOWED_SUBCOMMANDS: dict[str, frozenset[str]] = {
    "issue": frozenset({"create", "comment", "edit"}),
    "pr": frozenset({"create", "comment", "edit", "review"}),
    "release": frozenset({"create", "edit"}),
}
_GH_HEREDOC_STDIN_FLAG: dict[str, str] = {
    "issue": "--body-file",
    "pr": "--body-file",
    "release": "--notes-file",
}
_GH_HEREDOC_DISALLOWED_FLAGS: frozenset[str] = frozenset(
    {"--body", "-b", "--notes", "-n", "--editor", "-e", "--web", "-w"}
)
_GH_HEREDOC_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "--repo",
        "-R",
        "--title",
        "-t",
        "--label",
        "-l",
        "--add-label",
        "--remove-label",
        "--assignee",
        "-a",
        "--add-assignee",
        "--remove-assignee",
        "--project",
        "-p",
        "--add-project",
        "--remove-project",
        "--milestone",
        "-m",
        "--base",
        "-B",
        "--head",
        "-H",
        "--reviewer",
        "-r",
        "--template",
        "-T",
        "--target",
        "--recover",
        "--discussion-category",
        "--notes-start-tag",
        "--notes-from-tag",
        "--body-file",
        "--notes-file",
        "-F",
    }
)


def _unquote_heredoc_token(word: str) -> str:
    out: list[str] = []
    i = 0
    n = len(word)
    while i < n:
        ch = word[i]
        if ch in ("'", '"'):
            end = word.find(ch, i + 1)
            if end < 0:
                return word
            out.append(word[i + 1 : end])
            i = end + 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _has_explicit_gh_stdin_flag(resource: str, args: list[tuple[str, bool]]) -> bool:
    long_flag = _GH_HEREDOC_STDIN_FLAG[resource]
    other_file_flag = "--notes-file" if long_flag == "--body-file" else "--body-file"
    stdin_matches = 0
    expect_value = False
    i = 0
    while i < len(args):
        word, has_quote = args[i]
        if expect_value:
            expect_value = False
            i += 1
            continue
        if has_quote:
            if _unquote_heredoc_token(word).startswith("-"):
                return False
            i += 1
            continue
        if word == "--":
            break
        if (
            word in _GH_HEREDOC_DISALLOWED_FLAGS
            or any(word.startswith(f"{flag}=") for flag in _GH_HEREDOC_DISALLOWED_FLAGS)
            or word.startswith(("-b", "-n", "-e", "-w"))
        ):
            return False
        if word == other_file_flag or word.startswith(f"{other_file_flag}="):
            return False
        if word in (long_flag, "-F"):
            if i + 1 >= len(args):
                return False
            val, val_quoted = args[i + 1]
            if val_quoted or val != "-":
                return False
            stdin_matches += 1
            i += 2
            continue
        if word in (f"{long_flag}=-", "-F-"):
            stdin_matches += 1
            i += 1
            continue
        if word.startswith(f"{long_flag}=") or word.startswith("-F"):
            return False
        if word in _GH_HEREDOC_VALUE_FLAGS:
            expect_value = True
        i += 1
    return stdin_matches == 1 and not expect_value


def _parse_gh_heredoc_header(head: str) -> tuple[str, bool, str] | None:
    if any((ord(c) < 32 and c not in " \t") or ord(c) == 127 for c in head):
        return None
    n = len(head)
    i = 0
    while i < n and head[i] in " \t":
        i += 1
    if not head.startswith("gh", i):
        return None
    i += 2
    if i >= n or head[i] not in " \t":
        return None
    tokens: list[tuple[str, bool]] = []
    resource = ""
    while i < n:
        while i < n and head[i] in " \t":
            i += 1
        if i >= n:
            return None
        if head[i : i + 2] == "<<":
            if len(tokens) < 2 or not _has_explicit_gh_stdin_flag(resource, tokens[2:]):
                return None
            tail = _HEREDOC_TAIL.fullmatch(head, i)
            if tail is None:
                return None
            delim = tail.group(2) or tail.group(3) or tail.group(4)
            if not delim:
                return None
            return head[:i].rstrip(" \t"), bool(tail.group(1)), delim
        word_start = i
        has_quote = False
        while i < n and head[i] not in " \t":
            ch = head[i]
            if ch == "'":
                has_quote = True
                end = head.find("'", i + 1)
                if end < 0:
                    return None
                i = end + 1
            elif ch == '"':
                has_quote = True
                i += 1
                while i < n and head[i] != '"':
                    if head[i] in _GH_HEADER_FORBIDDEN_DQUOTE:
                        return None
                    i += 1
                if i >= n:
                    return None
                i += 1
            elif ch == "<" and i + 1 < n and head[i + 1] == "<":
                if not has_quote and head[word_start:i].isdigit():
                    return None
                break
            elif ch in _GH_HEADER_FORBIDDEN_UNQUOTED:
                return None
            else:
                i += 1
        word = head[word_start:i]
        arg_count = len(tokens)
        if arg_count == 0:
            if has_quote or word not in _GH_HEREDOC_ALLOWED_SUBCOMMANDS:
                return None
            resource = word
        elif arg_count == 1 and (has_quote or word not in _GH_HEREDOC_ALLOWED_SUBCOMMANDS[resource]):
            return None
        tokens.append((word, has_quote))
    return None


def _strip_quoted_heredoc_body(command: str) -> str:
    """Strip the inert body of a quoted here-document (`<<'EOF'`, `<<"EOF"`, `<<\\EOF`) on an audited
    non-executing writer/poster (`cat` redirecting to one literal path, or an audited `gh` text-body command)
    while preserving any lines after the closing delimiter so trailing commands are still scanned. Fails closed
    (returns `command` unchanged) for shells/interpreters, pipes, unquoted delimiters, CR headers, or unterminated
    bodies."""
    if "\n" not in command or "<<" not in command:
        return command
    lines = command.split("\n")
    head = lines[0]
    if "\r" in head:
        return command
    redir_first = _CAT_HEREDOC_REDIR_FIRST.fullmatch(head)
    if redir_first is not None:
        outer = f"cat {redir_first.group(1)} {redir_first.group(2)}"
        strip_tabs = bool(redir_first.group(3))
        delim = redir_first.group(4) or redir_first.group(5) or redir_first.group(6)
    else:
        delim_first = _CAT_HEREDOC_DELIM_FIRST.fullmatch(head)
        if delim_first is not None:
            strip_tabs = bool(delim_first.group(1))
            delim = delim_first.group(2) or delim_first.group(3) or delim_first.group(4)
            outer = f"cat {delim_first.group(5)} {delim_first.group(6)}"
        else:
            gh_parsed = _parse_gh_heredoc_header(head)
            if gh_parsed is None:
                return command
            outer, strip_tabs, delim = gh_parsed
    if not delim:
        return command
    end = None
    for idx in range(1, len(lines)):
        candidate = lines[idx].lstrip("\t") if strip_tabs else lines[idx]
        if candidate == delim:
            end = idx
            break
    if end is None:
        return command
    if any(line.strip(" \t") != "" for line in lines[end + 1 :]):
        return command
    return outer


def launches(command: str, depth: int = 0, nest: int = 0) -> list[tuple[str, list[str | None]]]:
    """(launcher kind, every --class value) for each worker launch; kinds `unparseable`, `substitution` and `dynamic`
    fail closed."""
    found: list[tuple[str, list[str | None]]] = []
    text = _joined(_strip_quoted_heredoc_body(command))
    try:
        bodies = _substitution_bodies(text)
    except _Unbalanced:
        return [(SUBSTITUTION, [])]
    for body in bodies:
        if nest >= MAX_SUBST_DEPTH or any(word in _flat(body) for word in _FAST_WORDS):
            return [(SUBSTITUTION, [])]
        found.extend(launches(body, depth, nest + 1))
    try:
        segments = _segments(text)
    except ValueError:
        return found + ([(UNPARSEABLE, [])] if _worker_like(command) else [])
    for words in segments:
        i = _command_index(words)
        payload = _env_payload(words, i)
        if payload is not None:
            found.extend(_nested(payload, depth, nest))
            continue
        if i >= len(words):
            continue
        program = PurePosixPath(words[i]).name
        rest = words[i + 1 :]
        if _dynamic_word(words[i]):
            found.append((DYNAMIC, []))
            continue
        nested = _eval_or_shell_script(program, rest)
        kind = _launcher_at(words, i)
        if nested is not None:
            what, script = nested
            if _DYN in script:
                found.append((DYNAMIC, []))
            elif what == "eval":
                try:
                    _segments(script)
                except ValueError:
                    found.append((DYNAMIC, []))
                else:
                    found.extend(_nested(script, depth, nest))
            else:
                found.extend(_nested(script, depth, nest))
        elif kind is not None:
            found.append(_launch(kind, rest))
    return found


def judge_launch(inputs: Inputs, kind: str, classes: Sequence[str | None]) -> Verdict:
    if kind == SUBSTITUTION:
        return Verdict(
            "deny", "safo-pool-guard: command substitution invoking a worker launcher is not allowed by pool-guard"
        )
    if kind == DYNAMIC:
        return Verdict(
            "deny", "safo-pool-guard: dynamic or unverifiable command word (expansion, eval); failing closed"
        )
    if kind == UNPARSEABLE:
        return Verdict("deny", "safo-pool-guard: unparseable worker launcher command line; failing closed")
    if len(classes) > 1:
        return Verdict("deny", "safo-pool-guard: ambiguous repeated --class flag on worker launcher; failing closed")
    cls = classes[0] if classes else None
    if kind == "codex":
        if cls is None or cls.startswith("security"):
            return ALLOW  # adversarial security review is never blocked by balance; a bad class is codexrun's refusal
        return judge_pool(*inputs(), POOL_CODEX)
    if kind == "claude":
        return judge_pool(*inputs(), POOL_CLAUDE)
    if cls in _AGY_RESEARCH:
        return judge_exempt(*inputs(), "agy research")
    if cls in _AGY_GEMINI:
        return judge_pool(*inputs(), POOL_GEMINI)
    if cls in _AGY_SONNET:
        return judge_pool(*inputs(), POOL_SONNET)
    return ALLOW


_FAST_WORDS = (*_LAUNCHERS, "agyrun", "clauderun", "codexrun")


def judge_event(cfg: Config, inputs: Inputs, event: Mapping[str, Any], *, host_client: str | None = None) -> Verdict:
    call = event.get("toolCall")
    name = event.get("tool_name")
    if not isinstance(name, str) and isinstance(call, Mapping):
        name = call.get("name")
    tool_input = event.get("tool_input")
    if not isinstance(tool_input, Mapping):
        tool_input = event.get("args")
    if not isinstance(tool_input, Mapping) and isinstance(call, Mapping):
        tool_input = call.get("args")
    if not isinstance(tool_input, Mapping):
        tool_input = {}
    is_agy = host_client == "antigravity-cli"
    cwd = event.get("cwd") if isinstance(event.get("cwd"), str) else None
    if name in ("Agent", "invoke_subagent"):
        return judge_agent(cfg, inputs, tool_input, antigravity=is_agy, cwd=cwd)
    if name in ("swarm", "SwarmModel"):
        if name == "swarm":
            action = tool_input.get("action")
            if action in ("status", "models", "title", "kill"):
                return ALLOW
            if action not in ("add", "model"):
                return Verdict("deny", "safo-pool-guard: missing or unknown swarm action")
        return judge_agent(
            cfg,
            inputs,
            {
                "model": tool_input.get("model", tool_input.get("Model")),
                "extra_models": tool_input.get("extra_models", []),
            },
            antigravity=is_agy,
        )
    if name == "run_workflow":
        if "ScriptPath" in tool_input:
            return Verdict("deny", "safo-pool-guard: cannot inspect ScriptPath; use inline Script")
        try:
            models = _workflow_models(tool_input.get("Script"))
        except (SyntaxError, ValueError, RecursionError, OverflowError):
            return Verdict("deny", "safo-pool-guard: cannot inspect workflow Script or model")
        return _judge_models(cfg, inputs, models or [None], antigravity=is_agy)
    if name in ("Bash", "run_command"):
        command = tool_input.get("command", tool_input.get("CommandLine"))
        if not isinstance(command, str):
            return ALLOW
        result = ALLOW
        for kind, classes in launches(command):
            verdict = judge_launch(inputs, kind, classes)
            if verdict.kind == "deny":
                return verdict
            if verdict.kind == "notice":
                result = verdict
        return result
    return ALLOW


def enforce_runner(
    target: str,
    *,
    security: bool = False,
    research: bool = False,
    home: str | None = None,
    now: float | None = None,
) -> Verdict:
    """The runner-boundary gate: the same balance decision as the hook, made inside `safo-*-run` itself so no shell
    trick (eval, `env -S`, a script, python) can skip it. Security is always allowed; a bad config fails closed."""
    resolved_home = home if home is not None else account_home()
    try:
        cfg = load_config(f"{resolved_home}/.config/safo/pool-guard.json")
    except ConfigError as err:
        return Verdict("deny", f"safo-pool-guard: {err}")
    if security or cfg.mode == "off":
        return ALLOW
    clock = time.time() if now is None else now
    from safo import pool3p

    cfg = replace(
        cfg,
        readiness=pool_readiness(resolved_home, clock, cfg=cfg),
        tripped_pools=agy_tripped_pools(resolved_home, clock),
        third_party=pool3p.load_context(resolved_home),
    )
    usage = read_pool_usage(cfg, clock, resolved_home)
    verdict = judge_exempt(cfg, usage, "research") if research else judge_pool(cfg, usage, target)
    if verdict.kind == "deny" and cfg.mode == "warn":
        return Verdict("notice", WARN_PREFIX + verdict.message)
    return verdict


# -- command line ------------------------------------------------------------------------------------------------------


def sanitize(text: str) -> str:
    kept = [
        " " if c in "\r\n\t\u2028\u2029" else c
        for c in text
        if c in "\r\n\t\u2028\u2029" or not unicodedata.category(c).startswith("C")
    ]
    cleaned = " ".join("".join(kept).split())
    return cleaned if len(cleaned) <= MAX_REASON_CHARS else cleaned[: MAX_REASON_CHARS - 3] + "..."


def status_json(cfg: Config, usage: Usage) -> str:
    pools = {}
    for pool in ALL_POOLS:
        window = usage.get(pool, {}).copy()
        pace = _pace(cfg, window) if pool == cfg.primary_pool else weekly_pace(window)
        if pace is not None and math.isfinite(pace):
            window["pace"] = round(pace, 2)
        pools[pool] = window
    best = recommend(cfg, usage)
    return json.dumps(
        {
            "pools": pools,
            "recommended": best,
            "usage": usage,
            "recommended_worker_pool": best,
            "mode": cfg.mode,
            "stale_seconds": cfg.stale_seconds,
            "readiness": {p: asdict(cfg.worker(p)) for p in WORKER_POOLS},
            "tripped_pools": dict(cfg.tripped_pools or {}),
        }
    )


def status_text(cfg: Config, usage: Usage) -> str:
    lines = [f"{'pool':<15}{'weekly':>8}{'5h':>8}{'pace':>9}  role"]
    for pool in ALL_POOLS:
        window = usage.get(pool, {})
        pace = _pace(cfg, window) if pool == cfg.primary_pool else weekly_pace(window)
        rate = f"{pace:.2f}x" if pace is not None and math.isfinite(pace) else "n/a"
        role = "worker" if pool in WORKER_POOLS and pool in cfg.worker_pools else "not a worker pool"
        if pool == POOL_GEMINI:
            role = "lead/" + role
        if pool in WORKER_POOLS:
            worker = cfg.worker(pool)
            role += f" {worker.state} ({worker.reason})"
            if cfg.is_tripped(pool):
                role += f" (tripped: {cfg.tripped_count(pool)}x exit=60)"
        if _locked(window):
            role += " (lockdown)"
        lines.append(f"{pool:<15}{_show(window, 'weekly'):>8}{_show(window, 'five_hour'):>8}{rate:>9}  {role}")
    best = recommend(cfg, usage)
    lines.append(f"mode: {cfg.mode}; stale after {cfg.stale_seconds}s")
    lines.append(
        f"recommended worker pool: {best} ({REPLACEMENT[best]})"
        if best
        else "recommended worker pool: none (no eligible worker)"
    )
    return "\n".join(lines)


def _parse_args(words: Sequence[str]) -> tuple[set[str], str | None, str | None]:
    flags: set[str] = set()
    client = None
    path = None
    args = iter(words)
    for word in args:
        if word in ("-h", "--help", "--status", "--json"):
            flags.add(word)
        elif word == "--host-client" or word.startswith("--host-client="):
            if client is not None:
                raise ValueError("duplicate --host-client")
            client = next(args, "") if word == "--host-client" else word.partition("=")[2]
            if client not in ("antigravity-cli", "claude-code"):
                raise ValueError("--host-client requires antigravity-cli or claude-code")
        elif word == "--config" or word.startswith("--config="):
            if path is not None:
                raise ValueError("duplicate --config")
            path = next(args, "") if word == "--config" else word.partition("=")[2]
            if not path.startswith("/"):
                raise ValueError("--config requires an absolute path")
        else:
            raise ValueError(f"unexpected argument {word!r}")
    return flags, path, client


def _read_hook_input(stream: IO[bytes]) -> bytes:
    """Use one deadline for the entire event, including the wait for EOF."""
    limit = EVENT_MAX_BYTES + 1
    try:
        fd = stream.fileno()
    except io.UnsupportedOperation:  # BytesIO
        return stream.read(limit)
    if stat.S_ISREG(os.fstat(fd).st_mode):
        return stream.read(limit)

    deadline = time.monotonic() + STDIN_TIMEOUT_S
    data = bytearray()
    blocking = os.get_blocking(fd)
    with selectors.PollSelector() as selector:
        selector.register(fd, selectors.EVENT_READ)
        os.set_blocking(fd, False)
        try:
            while len(data) < limit:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    raise TimeoutError
                try:
                    chunk = os.read(fd, min(65_536, limit - len(data)))
                except BlockingIOError:
                    continue
                if not chunk:
                    break
                data.extend(chunk)
        finally:
            os.set_blocking(fd, blocking)
    return bytes(data)


def _main(
    argv: Sequence[str] | None = None,
    stdin: IO[bytes] | None = None,
    stdout: IO[str] | None = None,
    stderr: IO[str] | None = None,
    env: Mapping[str, str] | None = None,
    home: str | None = None,
    now: float | None = None,
) -> int:
    words = list(sys.argv[1:] if argv is None else argv)
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    del env  # accepted for call compatibility; the caller's environment is never trusted for telemetry paths

    def say(stream: IO[str], text: str) -> None:
        stream.write(sanitize(text) + "\n")

    def deny(reason: str) -> int:
        say(err, reason)
        # Claude Code reads stderr on exit 2; the Antigravity shim reads this JSON for its protojson deny reason.
        out.write(
            json.dumps(
                {
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": sanitize(reason),
                    }
                }
            ).replace("::", r":\u003a")
            + "\n"
        )
        return 2

    try:
        flags, explicit, host_client = _parse_args(words)
    except ValueError as exc:
        say(err, f"safo-pool-guard: {exc}")
        return 2
    if flags & {"-h", "--help"}:
        out.write(
            "usage: safo-pool-guard [-h | --help] [--status] [--json] [--config PATH] [--host-client CLIENT]\n"
            "Read one PreToolUse event from stdin. PATH must be absolute.\n"
            "Show pool status as a table (--status) or JSON (--json).\n"
        )
        return 0

    try:
        home_dir = home or account_home()
        cfg = load_config(explicit or f"{home_dir}/.config/safo/pool-guard.json")
    except (ConfigError, KeyError, OSError) as exc:
        reason = str(exc) if isinstance(exc, ConfigError) else "no account home"
        say(err, f"safo-pool-guard: config refused ({reason}); failing closed")
        return 2
    clock = time.time() if now is None else now
    if flags & {"--status", "--json"}:
        from safo import pool3p

        cfg = replace(
            cfg,
            readiness=pool_readiness(home_dir, clock, cfg=cfg),
            tripped_pools=agy_tripped_pools(home_dir, clock),
            third_party=pool3p.load_context(home_dir),
        )
        render = status_json if "--json" in flags else status_text
        out.write(render(cfg, read_pool_usage(cfg, clock, home_dir)) + "\n")
        return 0
    if cfg.mode == "off":
        return 0
    try:
        raw = _read_hook_input(sys.stdin.buffer if stdin is None else stdin)
        event = bounded.loads(raw, EVENT_MAX_BYTES)
        if not isinstance(event, dict):
            raise ValueError("event is not an object")
    except TimeoutError:
        return deny("safo-pool-guard: timed out reading hook input; failing closed")
    except (ValueError, UnicodeError, RecursionError, OSError):
        say(err, "safo-pool-guard: unreadable hook event; failing closed")
        return 2

    @cache
    def inputs() -> tuple[Config, Usage]:
        # Ordinary tools and security launches need neither runner configs nor telemetry.
        from safo import pool3p

        workers = pool_readiness(home_dir, clock, cfg=cfg)
        tripped = agy_tripped_pools(home_dir, clock)
        return (
            replace(cfg, readiness=workers, tripped_pools=tripped, third_party=pool3p.load_context(home_dir)),
            read_pool_usage(cfg, clock, home_dir),
        )

    try:
        verdict = judge_event(cfg, inputs, event, host_client=host_client)
    except Exception:  # a bug in the gate must not look like an allow
        say(err, "safo-pool-guard: internal error; failing closed")
        return 2
    if verdict.kind == "deny":
        if cfg.mode == "warn":
            say(err, WARN_PREFIX + verdict.message)
            return 0
        return deny(verdict.message)
    if verdict.kind == "notice":
        say(err, verdict.message)
    return 0


def main(
    argv: Sequence[str] | None = None,
    stdin: IO[bytes] | None = None,
    stdout: IO[str] | None = None,
    stderr: IO[str] | None = None,
    env: Mapping[str, str] | None = None,
    home: str | None = None,
    now: float | None = None,
) -> int:
    """Never exits 1: any unexpected error is a sanitized deny (exit 2)."""
    try:
        return _main(argv, stdin, stdout, stderr, env, home, now)
    except Exception:  # a bug in the gate must not look like an allow
        (stderr or sys.stderr).write("safo-pool-guard: internal error; failing closed\n")
        return 2


def run() -> None:
    raise SystemExit(main())


if __name__ == "__main__":
    run()
