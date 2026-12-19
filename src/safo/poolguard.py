# SPDX-License-Identifier: Apache-2.0
"""`safo-pool-guard`: a hard, mechanical PreToolUse pool-balance gate (#1129).

Brief text asking the lead to spread work across the Gemini, third-party Sonnet, Claude Code and Codex pools is
advisory. This hook makes the rule mechanical: it reads the last known quota numbers from local files only (the FAFO
snapshot, then two SAFO cache files) and denies a worker launch aimed at a pool that is clearly hotter than a cooler
worker pool, naming the live percentages and the exact replacement command.

Standard Claude-protocol PreToolUse hook: one bounded JSON event on stdin; exit 0 and no output to allow, exit 2 and
one sanitized line on stderr to deny. Run under Antigravity through `safo-agy-hook --silent-allow`, which turns the
deny into a protojson `{"decision": "deny", ...}`. It makes no network call and starts no subprocess.

WHAT IS JUDGED
- `Agent` / `invoke_subagent`: the pool comes from the model (omitted, `inherit`, `pro`, `flash`, `flash_lite` or
  `gemini*` is the Gemini pool. Antigravity Sonnet uses the third-party pool. Other names holding `sonnet`,
  `haiku`, `opus` or `claude` use Claude Code). The `research`
  and `image-generator` subagents are exempt unless the Gemini pool is in lockdown (>= 95% weekly or 5h).
- `Bash` / `run_command`: launches of `safo-agy-run`, `safo-claude-run` and `safo-codex-run` (by program name or
  `python -m safo.agyrun|clauderun|codexrun`, also inside `bash -c` and behind wrappers such as `env`, `nice`,
  `timeout`). Every command is shell-parsed; an unparseable one naming a launcher, and a launcher given `--class`
  more than once, are denied. Anything else is allowed.
- `safo-codex-run --class security*` skips balance checks after configuration validation.
- Every other tool is allowed unread.

CONFIG: `~/.config/safo/pool-guard.json` (the account home, not `$HOME`), or `--config PATH` (absolute) on the hook
command line. There is deliberately no environment override. An absent file means built-in defaults. A present file
must be a regular file, owned by the user, mode with no group or other bits, at most 32 KiB, strict JSON and only the
allowed keys; anything else FAILS CLOSED (exit 2), in every mode.

TELEMETRY is never invented: a missing, stale (older than `stale_seconds`), future-dated or flagged-stale reading is
treated as unknown. With no usable telemetry the hook prints one notice and allows, unless `fail_closed_on_missing`.
"""

from __future__ import annotations

import io
import json
import math
import os
import pwd
import select
import shlex
import stat
import sys
import time
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import IO, Any, TextIO

from safo import bounded, highwater, output

POOL_GEMINI = "agy-gemini"
POOL_SONNET = "agy-sonnet-3p"
POOL_CLAUDE = "claude-code"
POOL_CODEX = "codex-general"
WORKER_POOLS = (POOL_SONNET, POOL_CLAUDE, POOL_CODEX)
ALL_POOLS = (POOL_GEMINI, *WORKER_POOLS)

REPLACEMENT = {
    POOL_SONNET: "safo-agy-run --class implementer-sonnet",
    POOL_CLAUDE: "safo-claude-run --class implementer",
    POOL_CODEX: "safo-codex-run --class implementer",
}

REVIEW_COMMAND = {
    POOL_SONNET: "safo-agy-run --class review-sonnet",
    POOL_CLAUDE: "safo-claude-run --class review",
}
REVIEW_CRITICAL_PCT = 85.0

CONFIG_MAX_BYTES = 32 * 1024
SNAPSHOT_MAX_BYTES = 524_288  # live FAFO snapshots are 15-60 KiB; a larger cap only slows the hook
CACHE_MAX_BYTES = 256 * 1024
EVENT_MAX_BYTES = bounded.MAX_BYTES
EVENT_TIMEOUT_S = 1.0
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
        "short_window_idle_pct",
        "short_window_max_spread",
        "lead_drain_spread",
        "five_hour_hot_pct",
        "five_hour_cool_pct",
        "weekly_high_pct",
        "stale_seconds",
        "snapshot_path",
        "fail_closed_on_missing",
        "exempt_subagents",
        "worker_pools",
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
    short_window_idle_pct: float = 5.0
    short_window_max_spread: float = 25.0
    lead_drain_spread: float = 10.0


Usage = dict[str, dict[str, float]]  # Fresh percentages by pool. five_hour_unverified marks blocking-only 5h data.
UsageFn = Callable[[], Usage]


@dataclass(frozen=True)
class Verdict:
    kind: str  # "allow", "deny" or "notice"
    message: str = ""


ALLOW = Verdict("allow")


# -- safe file reading -------------------------------------------------------------------------------------------------


def _open_no_symlinks(path: str) -> int:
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
                nxt = os.open(name, _O_RO if last else _O_DIR, dir_fd=current)
            except FileNotFoundError:
                raise _Absent from None
            except OSError:
                raise _Unsafe from None
            os.close(current)
            current = nxt
        return current
    except BaseException:
        os.close(current)
        raise


def _read_file(path: str, limit: int, *, private: bool) -> tuple[bytes, float]:
    """Bytes and mtime of a regular file owned by us, judged on the open descriptor. Raises _Absent or _Unsafe."""
    fd = _open_no_symlinks(path)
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
        elif key in (
            "short_window_idle_pct",
            "short_window_max_spread",
            "lead_drain_spread",
            "spread_pct",
            "five_hour_hot_pct",
            "five_hour_cool_pct",
            "weekly_high_pct",
        ):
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
        else:  # worker_pools
            values[key] = _name_list(value, allowed=WORKER_POOLS)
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


def _pct_of(item: Mapping[str, Any]) -> float | None:
    for key in ("used_pct", "used_percent"):
        if key in item:
            pct = _num(item[key])
            return pct if pct is not None and 0.0 <= pct <= 100.0 else None
    if "remaining_fraction" in item:
        rem = _num(item["remaining_fraction"])
        return round((1.0 - rem) * 100.0, 2) if rem is not None and 0.0 <= rem <= 1.0 else None
    return None


def _fresh_reading(
    raw: object, container: Mapping[str, Any], now: float, limit: int
) -> tuple[float, float] | None:
    """Return the timestamp and used percent only for fresh, dated windows."""
    if container.get("stale") or (isinstance(raw, Mapping) and raw.get("stale")):
        return None
    if isinstance(raw, Mapping):
        pct = _pct_of(raw)
        as_of = raw.get("as_of", raw.get("captured_at"))
        if as_of is None:
            as_of = container.get("as_of")
    else:
        pct = _num(raw)
        pct = pct if pct is not None and 0.0 <= pct <= 100.0 else None
        as_of = container.get("as_of")
    stamp = _num(as_of)
    if pct is None or stamp is None:
        return None
    return (stamp, pct) if stamp <= now + MAX_SKEW_S and now - stamp <= limit else None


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


_Readings = dict[str, dict[str, tuple[float, float, object]]]  # timestamp, used percent, absolute reset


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


def _set(usage: _Readings, pool: str, field: str, reading: tuple[float, float] | None, raw: object) -> None:
    if reading is None:
        return
    windows = usage.setdefault(pool, {})
    previous = windows.get(field)
    # Compare within one source, preferring the higher usage on equal timestamps.
    if previous is None or reading > previous[:2]:
        windows[field] = (*reading, _reset_at(raw))


def _read_antigravity(node: Mapping[str, Any], now: float, limit: int, usage: _Readings) -> None:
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
            _set(usage, target[0], target[1], _fresh_reading(raw, node, now, limit), raw)


def _read_plain(node: Mapping[str, Any], pool: str, now: float, limit: int, usage: _Readings) -> None:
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
            _set(usage, pool, field, _fresh_reading(raw, node, now, limit), raw)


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


def _agy_cache_node(doc: object, mtime: float) -> Mapping[str, Any] | None:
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
                    rows.append({**bucket, "as_of": doc.get("captured_at", mtime)})
        return {"windows": rows, "stale": doc.get("stale")}
    return {"as_of": doc.get("captured_at", mtime), **doc}


def _fill_from_cache(path: str, pools: Sequence[str], now: float, limit: int, usage: _Readings, *, agy: bool) -> None:
    try:
        raw, mtime = _read_file(path, CACHE_MAX_BYTES, private=True)
        doc = bounded.loads(raw, CACHE_MAX_BYTES)
    except (_Absent, _Unsafe, ValueError, UnicodeError, RecursionError):
        return
    cached: _Readings = {}
    if agy:
        node = _agy_cache_node(doc, mtime)
        if node is not None:
            _read_antigravity(node, now, limit, cached)
    elif isinstance(doc, dict):
        _read_plain({"as_of": doc.get("captured_at", mtime), **doc}, pools[0], now, limit, cached)
    for pool, windows in cached.items():
        for field, reading in windows.items():
            usage.setdefault(pool, {}).setdefault(field, reading)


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


def read_pool_usage(cfg: Config, now: float, home: str) -> Usage:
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

    if missing((POOL_CLAUDE,)):
        _fill_from_cache(f"{home}/.cache/safo/claude-usage.json", (POOL_CLAUDE,), now, limit, usage, agy=False)
    if missing((POOL_GEMINI, POOL_SONNET)):
        _fill_from_cache(f"{home}/.cache/safo/agy-usage.json", (POOL_GEMINI, POOL_SONNET), now, limit, usage, agy=True)
    # Only the selected fresh reading for each field may update its high-water mark.
    directory = Path(home) / ".local" / "state" / "safo"
    result: Usage = {}
    for pool, windows in usage.items():
        for field, (_, pct, reset) in windows.items():
            checked = highwater.clamp(directory, pool, field, pct, reset, now)
            # Weekly balance still works with flat telemetry. Unverified 5h rows can only block.
            if checked is None:
                if field == "five_hour":
                    if pct < min(cfg.five_hour_hot_pct, LOCKDOWN_PCT, REVIEW_CRITICAL_PCT):
                        continue
                    result.setdefault(pool, {})["five_hour_unverified"] = pct
                checked = pct
            result.setdefault(pool, {})[field] = checked
    return result


# -- the balance decision ----------------------------------------------------------------------------------------------


def _locked(window: Mapping[str, float]) -> bool:
    return window.get("weekly", 0.0) >= LOCKDOWN_PCT or window.get("five_hour", 0.0) >= LOCKDOWN_PCT


def _show(window: Mapping[str, float], field: str) -> str:
    return f"{window[field]:.0f}%" if field in window else "n/a"


def _missing(cfg: Config, what: str) -> Verdict:
    if cfg.fail_closed_on_missing:
        return Verdict(
            "deny", f"safo-pool-guard: no fresh quota telemetry for {what} and fail_closed_on_missing is set"
        )
    return Verdict("notice", f"safo-pool-guard: no fresh quota telemetry for {what}; allowing")


def _candidates(cfg: Config, usage: Usage, target: str) -> list[tuple[int, str, dict[str, float]]]:
    found = []
    for rank, pool in enumerate(cfg.worker_pools):
        window = usage.get(pool)
        if pool in (target, POOL_GEMINI) or not window or "weekly" not in window or _locked(window):
            continue
        if "five_hour" in window and window["five_hour"] >= cfg.five_hour_hot_pct:
            continue
        found.append((rank, pool, window))
    return found


def _coolest(cands: list[tuple[int, str, dict[str, float]]]) -> tuple[int, str, dict[str, float]]:
    low = min(c[2]["weekly"] for c in cands)
    return min((c for c in cands if c[2]["weekly"] <= low + TIE_PP), key=lambda c: c[0])


def recommend(cfg: Config, usage: Usage) -> str | None:
    cands = _candidates(cfg, usage, "")
    return _coolest(cands)[1] if cands else None


def _cool_five_hour(cfg: Config, usage: Usage, target: str) -> str | None:
    """The pool to move a 5h-hot launch to: a confirmed cool 5h reading, weekly unknown or under the ceiling."""
    found = []
    for rank, pool in enumerate(cfg.worker_pools):
        window = usage.get(pool)
        if pool in (target, POOL_GEMINI) or not window or _locked(window):
            continue
        five = window.get("five_hour")
        weekly = window.get("weekly")
        if (
            "five_hour_unverified" in window
            or five is None
            or five >= min(cfg.five_hour_cool_pct, cfg.five_hour_hot_pct)
        ):
            continue
        if weekly is None or weekly < COOL_WEEKLY_CEILING_FOR_FIVE_HOUR:
            found.append((five, rank, pool))
    return min(found)[2] if found else None


def _deny(
    target: str, here: Mapping[str, float], pick: str, usage: Usage, reason: str, *, command: str | None = None
) -> Verdict:
    other = usage[pick]
    return Verdict(
        "deny",
        f"safo-pool-guard: {target} is hot (weekly {_show(here, 'weekly')}, 5h {_show(here, 'five_hour')}) and {pick} "
        f"is cooler (weekly {_show(other, 'weekly')}, 5h {_show(other, 'five_hour')}); {reason}. "
        f"Use `{command or REPLACEMENT[pick]}` instead.",
    )


def _review_available(window: Mapping[str, float]) -> bool:
    return bool(window) and max(window.values()) < REVIEW_CRITICAL_PCT


def judge_review(cfg: Config, usage: Usage, target: str, *, research: bool = False) -> Verdict:
    """Compare a critical window only with the same window on a non-Codex worker."""
    here = usage.get(target)
    if not here:
        return _missing(cfg, target)
    for pool in cfg.worker_pools:
        other = usage.get(pool, {})
        if pool == target or pool not in REVIEW_COMMAND or not _review_available(other):
            continue
        for field, label in (("weekly", "weekly"), ("five_hour", "5h")):
            used = here.get(field)
            if used is None or used < REVIEW_CRITICAL_PCT or field not in other:
                continue
            spread = used - other[field]
            if spread >= cfg.spread_pct:
                reason = f"critical {label} usage, {spread:g}pp spread"
                command = REVIEW_COMMAND[pool]
                if research and pool == POOL_SONNET:
                    reason += ", use Sonnet review for read-only research in a worktree"
                return _deny(target, here, pool, usage, reason, command=command)
    return ALLOW


def _headroom(cfg: Config, target: str, here: Mapping[str, float], spread: float) -> bool:
    five = here.get("five_hour")
    return (
        target in cfg.worker_pools
        and "five_hour_unverified" not in here
        and five is not None
        and five <= cfg.short_window_idle_pct
        and five < cfg.five_hour_hot_pct
        and here["weekly"] < cfg.weekly_high_pct
        and spread <= cfg.short_window_max_spread
    )


def judge_pool(cfg: Config, usage: Usage, target: str) -> Verdict:
    """Allow, deny or notice for a worker launch aimed at `target`."""
    here = usage.get(target)
    if here and here.get("five_hour", 0.0) >= cfg.five_hour_hot_pct:
        # A hot 5h reading is decisive: judged first, independent of any weekly reading on either side.
        pick = _cool_five_hour(cfg, usage, target)
        if pick is not None:
            hot = f"5h {here['five_hour']:.0f}% >= {cfg.five_hour_hot_pct:g}%"
            return _deny(target, here, pick, usage, f"{hot} while a pool is under {cfg.five_hour_cool_pct:g}%")
    if not here or "weekly" not in here:
        return _missing(cfg, target)
    others = [p for p in cfg.worker_pools if p not in (target, POOL_GEMINI) and "weekly" in usage.get(p, {})]
    if not others:
        return _missing(cfg, "any other worker pool")
    cands = _candidates(cfg, usage, target)
    if not cands:
        return ALLOW
    weekly = here["weekly"]
    spread = weekly - min(window["weekly"] for _, _, window in cands)
    reason = ""
    if spread >= cfg.spread_pct:
        if _headroom(cfg, target, here, spread):
            return Verdict(
                "allow",
                f"{target}: allowed by 5h headroom ({_show(here, 'five_hour')} used, "
                f"weekly spread {spread:g}pp <= {cfg.short_window_max_spread:g}pp)",
            )
        reason = f"weekly spread {spread:g}pp >= {cfg.spread_pct:g}pp"
    _, best, best_w = _coolest(cands)
    if not reason and weekly >= cfg.weekly_high_pct and best_w["weekly"] < COOL_WEEKLY_FOR_HIGH:
        reason = f"weekly {weekly:.0f}% >= {cfg.weekly_high_pct:g}% while a pool is under {COOL_WEEKLY_FOR_HIGH:g}%"
    if not reason:
        return ALLOW
    return _deny(target, here, best, usage, reason)


def judge_exempt(cfg: Config, usage: Usage, who: str) -> Verdict:
    """Honor either Gemini lockdown before applying the missing-telemetry policy."""
    gemini = usage.get(POOL_GEMINI, {})
    if _locked(gemini):
        return Verdict(
            "deny",
            f"safo-pool-guard: {POOL_GEMINI} is in lockdown (weekly {_show(gemini, 'weekly')}, "
            f"5h {_show(gemini, 'five_hour')}); {who} is blocked. "
            f"Use `{REPLACEMENT[POOL_SONNET]}` or wait for a reset.",
        )
    if "weekly" not in gemini or "five_hour" not in gemini or "five_hour_unverified" in gemini:
        return _missing(cfg, POOL_GEMINI)
    return ALLOW


# -- tool call routing -------------------------------------------------------------------------------------------------


def _agent_target(model: object, *, antigravity: bool = False) -> str | None:
    name = model.strip().lower() if isinstance(model, str) else ""
    if name in ("", "inherit", "pro", "flash", "flash_lite") or name.startswith("gemini"):
        return POOL_GEMINI
    if "sonnet" in name and (antigravity or "3p" in name or "antigravity" in name or name.startswith("agy-")):
        return POOL_SONNET
    if any(word in name for word in ("sonnet", "haiku", "opus", "claude")):
        return POOL_CLAUDE
    return None


def _short(value: object) -> str:
    text = value if isinstance(value, str) else ""
    return "".join(c for c in text[:40] if c.isprintable() and not c.isspace()) or "subagent"


def judge_agent(
    cfg: Config, usage_fn: UsageFn, tool_input: Mapping[str, Any], *, antigravity: bool = False
) -> Verdict:
    kind = tool_input.get("subagent_type", tool_input.get("TypeName"))
    model = tool_input.get("model", tool_input.get("Model"))
    target = _agent_target(model, antigravity=antigravity)
    if isinstance(kind, str) and kind in cfg.exempt_subagents and target == POOL_GEMINI:
        return judge_exempt(cfg, usage_fn(), f"subagent {_short(kind)}")
    return ALLOW if target is None else judge_pool(cfg, usage_fn(), target)


_SEPARATORS = frozenset(";&|()`")
_WRAPPER_ARGS: dict[str, frozenset[str]] = {
    "env": frozenset({"-u", "-C", "-S", "--unset", "--chdir", "--split-string"}),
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
_AGY_SONNET = frozenset({"implementer-sonnet", "sonnet-worker"})


def _is_assignment(word: str) -> bool:
    head, eq, _ = word.partition("=")
    return bool(eq) and bool(head) and (head[0].isalpha() or head[0] == "_") and head.replace("_", "a").isalnum()


def _joined(command: str) -> str:
    return command.replace("\\\r\n", "").replace("\\\n", "")


def _segments(command: str) -> list[list[str]]:
    lexer = shlex.shlex(_joined(command).replace("\n", " ; "), posix=True, punctuation_chars=";&|()`")
    lexer.whitespace_split = True
    lexer.commenters = ""
    out: list[list[str]] = [[]]
    for token in lexer:
        if set(token) <= _SEPARATORS:
            out.append([])
        else:
            out[-1].append(token)
    return [s for s in out if s]


def _worker_like(command: str) -> bool:
    flat = "".join(c for c in command.lower() if c not in "'\"\\\n\r")
    return "$(" in command or "`" in command or any(word in flat for word in _FAST_WORDS)


class _Unbalanced(Exception):
    pass


def _sentinelize(text: str) -> str:
    """Mark every active expansion (`$` or backtick outside single quotes and not escaped) so a word can be judged."""
    out: list[str] = []
    n = len(text)
    i = 0
    single = double = False
    while i < n:
        c = text[i]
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
        else:
            out.append(c)
        i += 1
    return "".join(out)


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
    while i < n:
        c = text[i]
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
        if _is_assignment(words[i]):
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
    return [(UNPARSEABLE, [])] if _worker_like(text) or _DYN in _sentinelize(text) else []


def _launch(kind: str, args: Sequence[str]) -> tuple[str, list[str | None]]:
    """A launcher hit. A launcher with an expansion among its arguments (before `--`) cannot be statically routed or
    proven security-exempt, so it fails closed."""
    before_sep = args[: args.index("--") if "--" in args else len(args)]
    if any(_DYN in a for a in before_sep):
        return DYNAMIC, []
    return kind, _classes_of(args)


def launches(command: str, depth: int = 0, nest: int = 0) -> list[tuple[str, list[str | None]]]:
    """(launcher kind, every --class value) for each worker launch; kinds `unparseable`, `substitution` and `dynamic`
    fail closed."""
    found: list[tuple[str, list[str | None]]] = []
    text = _joined(command)
    try:
        bodies = _substitution_bodies(text)
    except _Unbalanced:
        return [(SUBSTITUTION, [])]
    for body in bodies:
        if nest >= MAX_SUBST_DEPTH or any(word in _flat(body) for word in _FAST_WORDS):
            return [(SUBSTITUTION, [])]
        found.extend(launches(body, depth, nest + 1))
    try:
        segments = _segments(_sentinelize(text))
    except ValueError:
        return found + ([(UNPARSEABLE, [])] if _worker_like(command) else [])
    for words in segments:
        i = _command_index(words)
        payload = _env_payload(words, i)
        if payload is not None:
            found.extend(_nested(payload, depth, nest))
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
        else:
            # A wrapper earlier in the segment and a launcher anywhere later: enforce even if option arity was misread.
            for j in range(i):
                if PurePosixPath(words[j]).name in _WRAPPER_ARGS:
                    hits = [(k, _launcher_at(words, k)) for k in range(j + 1, len(words))]
                    for k, hit in hits:
                        if hit is not None:
                            found.append(_launch(hit, words[k + 1 :]))
                            break
                    break
    return found


def judge_launch(cfg: Config, usage_fn: UsageFn, kind: str, classes: Sequence[str | None]) -> Verdict:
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
        return judge_pool(cfg, usage_fn(), POOL_CODEX)
    if kind == "claude":
        if cls in ("review", "research"):
            return judge_review(cfg, usage_fn(), POOL_CLAUDE, research=cls == "research")
        return judge_pool(cfg, usage_fn(), POOL_CLAUDE)
    if cls in _AGY_RESEARCH:
        return judge_exempt(cfg, usage_fn(), "agy research")
    if cls in _AGY_GEMINI:
        return judge_pool(cfg, usage_fn(), POOL_GEMINI)
    if cls in ("review-sonnet", "sonnet-review"):
        return judge_review(cfg, usage_fn(), POOL_SONNET)
    if cls in _AGY_SONNET:
        return judge_pool(cfg, usage_fn(), POOL_SONNET)
    return ALLOW


_FAST_WORDS = (*_LAUNCHERS, "agyrun", "clauderun", "codexrun")


def judge_event(cfg: Config, usage_fn: UsageFn, event: Mapping[str, Any]) -> Verdict:
    invalid = Verdict("deny", "safo-pool-guard: missing, malformed or conflicting tool call")
    call = event.get("toolCall", {})
    if not isinstance(call, Mapping) or ("toolCall" in event and not {"name", "args"} <= call.keys()):
        return invalid
    name = event.get("tool_name", call.get("name"))
    if not isinstance(name, str) or not name or name.strip() != name or call.get("name", name) != name:
        return invalid
    tool_input = event.get("tool_input", event.get("args", call.get("args")))
    if not isinstance(tool_input, Mapping):
        return invalid
    if event.get("args", tool_input) != tool_input or call.get("args", tool_input) != tool_input:
        return invalid
    if name in ("Agent", "invoke_subagent"):
        if not tool_input:
            return invalid
        for key, alias in (("model", "Model"), ("subagent_type", "TypeName"), ("prompt", "Prompt")):
            value = tool_input.get(key, tool_input.get(alias))
            if (value is not None and not isinstance(value, str)) or tool_input.get(alias, value) != value:
                return invalid
        agy = name == "invoke_subagent" or _norm(event.get("host")) in ("antigravity", "antigravity-cli", "agy")
        return judge_agent(cfg, usage_fn, tool_input, antigravity=agy)
    if name in ("Bash", "run_command"):
        command = tool_input.get("command", tool_input.get("CommandLine"))
        if not isinstance(command, str) or not command.strip() or tool_input.get("CommandLine", command) != command:
            return invalid
        result = ALLOW
        for kind, classes in launches(command):
            verdict = judge_launch(cfg, usage_fn, kind, classes)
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
    review: bool = False,
    home: str | None = None,
    now: float | None = None,
) -> Verdict:
    """The runner-boundary gate: the same balance decision as the hook, made inside `safo-*-run` itself so no shell
    trick (eval, `env -S`, a script, python) can skip it. Security skips only the balance check."""
    resolved_home = home if home is not None else account_home()
    try:
        cfg = load_config(f"{resolved_home}/.config/safo/pool-guard.json")
    except ConfigError as err:
        return Verdict("deny", f"safo-pool-guard: {err}")
    if security or cfg.mode == "off":
        return ALLOW
    clock = time.time() if now is None else now
    usage = read_pool_usage(cfg, clock, resolved_home)
    if research and target == POOL_GEMINI:
        verdict = judge_exempt(cfg, usage, "research")
    elif (review or research) and target in REVIEW_COMMAND:
        verdict = judge_review(cfg, usage, target, research=research)
    else:
        verdict = judge_pool(cfg, usage, target)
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


def recommended_review_pool(cfg: Config, usage: Usage) -> str | None:
    candidates = [c for c in _candidates(cfg, usage, "") if c[1] in REVIEW_COMMAND and _review_available(c[2])]
    lead = usage.get(POOL_GEMINI, {}).get("weekly")
    if lead is not None and any(pool == POOL_SONNET and w["weekly"] < lead for _, pool, w in candidates):
        return POOL_SONNET
    return _coolest(candidates)[1] if candidates else None


def status_text(cfg: Config, usage: Usage) -> str:
    lines = [f"{'pool':<15}{'weekly':>8}{'5h':>8}  role"]
    for pool in ALL_POOLS:
        window = usage.get(pool, {})
        role = "lead" if pool == POOL_GEMINI else ("worker" if pool in cfg.worker_pools else "not a worker pool")
        if _locked(window):
            role += " (lockdown)"
        lines.append(f"{pool:<15}{_show(window, 'weekly'):>8}{_show(window, 'five_hour'):>8}  {role}")
    best = recommend(cfg, usage)
    lines.append(f"mode: {cfg.mode}; stale after {cfg.stale_seconds}s")
    review = recommended_review_pool(cfg, usage)
    lines.append(
        f"recommended_review_pool: {review} ({REVIEW_COMMAND[review]})" if review else "recommended_review_pool: none"
    )
    lead = usage.get(POOL_GEMINI, {}).get("weekly")
    sonnet = usage.get(POOL_SONNET, {}).get("weekly")
    if review == POOL_SONNET and lead is not None and sonnet is not None and lead - sonnet >= cfg.lead_drain_spread:
        lines.append(
            f"Lead drain: {POOL_GEMINI} is {lead - sonnet:g}pp above {POOL_SONNET} weekly. "
            f"Offload reviews ({REVIEW_COMMAND[POOL_SONNET]}), research (safo-claude-run --class research), "
            f"and secondary workers ({REPLACEMENT[POOL_SONNET]})."
        )
    for pool in cfg.worker_pools:
        verdict = judge_pool(cfg, usage, pool)
        if verdict.kind == "allow" and verdict.message:
            lines.append(verdict.message)
    lines.append(
        f"recommended worker pool: {best} ({REPLACEMENT[best]})"
        if best
        else "recommended worker pool: none (no fresh telemetry)"
    )
    return "\n".join(lines)


def _config_path(words: Sequence[str]) -> str | None:
    for i, word in enumerate(words):
        if word == "--config" and i + 1 < len(words):
            return words[i + 1]
        if word.startswith("--config="):
            return word[len("--config=") :]
    return None


def _read_event(stream: IO[bytes]) -> bytes:
    """Require EOF within one deadline, even when a writer sends a partial event and stalls."""
    if isinstance(stream, io.BytesIO):
        return stream.read(EVENT_MAX_BYTES + 1)
    fd = stream.fileno()
    deadline = time.monotonic() + EVENT_TIMEOUT_S
    blocking = os.get_blocking(fd)
    data = bytearray()
    try:
        os.set_blocking(fd, False)
        while len(data) <= EVENT_MAX_BYTES:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
                raise TimeoutError("hook event timed out")
            try:
                chunk = os.read(fd, min(65_536, EVENT_MAX_BYTES + 1 - len(data)))
            except BlockingIOError:
                continue
            if not chunk:
                return bytes(data)
            data.extend(chunk)
        raise ValueError("hook event exceeds size limit")
    finally:
        os.set_blocking(fd, blocking)


def _main(
    argv: Sequence[str] | None = None,
    stdin: IO[bytes] | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    env: Mapping[str, str] | None = None,
    home: str | None = None,
    now: float | None = None,
) -> int:
    words = list(sys.argv[1:] if argv is None else argv)
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    del env  # accepted for call compatibility; the caller's environment is never trusted for telemetry paths

    def say(stream: TextIO, text: str) -> None:
        output.write(stream, sanitize(text))

    try:
        home_dir = home or account_home()
        explicit = _config_path(words)
        if explicit is not None and not explicit.startswith("/"):
            raise ConfigError("config path must be absolute")
        cfg = load_config(explicit or f"{home_dir}/.config/safo/pool-guard.json")
    except (ConfigError, KeyError, OSError) as exc:
        reason = str(exc) if isinstance(exc, ConfigError) else "no account home"
        say(err, f"safo-pool-guard: config refused ({reason}); failing closed")
        return 2
    clock = time.time() if now is None else now
    if "--status" in words:
        say_lines = status_text(cfg, read_pool_usage(cfg, clock, home_dir))
        for line in say_lines.splitlines():
            output.write(out, line)
        return 0
    if cfg.mode == "off":
        return 0
    try:
        raw = _read_event(stdin if stdin is not None else sys.stdin.buffer)
        event = bounded.loads(raw, EVENT_MAX_BYTES)
        if not isinstance(event, dict):
            raise ValueError("event is not an object")
    except (ValueError, UnicodeError, RecursionError, OSError):
        say(err, "safo-pool-guard: unreadable hook event; failing closed")
        return 2

    cache: list[Usage] = []

    def usage_fn() -> Usage:
        if not cache:
            cache.append(read_pool_usage(cfg, clock, home_dir))
        return cache[0]

    try:
        verdict = judge_event(cfg, usage_fn, event)
    except Exception:  # a bug in the gate must not look like an allow
        say(err, "safo-pool-guard: internal error; failing closed")
        return 2
    if verdict.kind == "deny":
        if cfg.mode == "warn":
            say(err, WARN_PREFIX + verdict.message)
            return 0
        say(err, verdict.message)
        # Claude Code reads stderr on exit 2; the Antigravity shim reads this JSON for its protojson deny reason.
        payload = json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": sanitize(verdict.message),
                }
            },
            ensure_ascii=True,
        )
        # Escape double colons before output.write can introduce a non-JSON escape.
        output.write(out, payload.replace("::", r":\u003a"))
        return 2
    if verdict.kind == "notice":
        say(err, verdict.message)
    return 0


def main(
    argv: Sequence[str] | None = None,
    stdin: IO[bytes] | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    env: Mapping[str, str] | None = None,
    home: str | None = None,
    now: float | None = None,
) -> int:
    """Never exits 1: any unexpected error is a sanitized deny (exit 2)."""
    try:
        return _main(argv, stdin, stdout, stderr, env, home, now)
    except Exception:  # a bug in the gate must not look like an allow
        output.write(stderr or sys.stderr, "safo-pool-guard: internal error; failing closed")
        return 2


def run() -> None:
    raise SystemExit(main())


if __name__ == "__main__":
    run()
