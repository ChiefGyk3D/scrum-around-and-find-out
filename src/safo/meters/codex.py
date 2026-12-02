# SPDX-License-Identifier: Apache-2.0
"""Codex: plan windows and token totals from ~/.codex/sessions/**/*.jsonl.

A `token_count` row carries `rate_limits` (`plan_type`, `primary` the 5-hour window, `secondary` the weekly one,
each with `used_percent` and `resets_at`) and `info.total_token_usage`, the running total for the session.
Sessions are written while we read them, so a half-written last line is skipped, never an error.
"""

from __future__ import annotations

import datetime as dt
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from safo.bounded import count, loads, number


@dataclass(frozen=True)
class CodexSessionUsage:
    name: str
    cwd: str
    last_seen: float
    input_tokens: int
    cached_input_tokens: int
    output_tokens: int
    total_tokens: int


@dataclass(frozen=True)
class CodexUsage:
    found: bool
    plan: str | None
    five_hour_percent: float | None
    five_hour_resets_at: int | None
    weekly_percent: float | None
    weekly_resets_at: int | None
    sessions: tuple[CodexSessionUsage, ...]
    unreadable_files: int = 0
    weekly_reason: str | None = None

    @property
    def input_tokens(self) -> int:
        return sum(s.input_tokens for s in self.sessions)


def _number(value: Any) -> float | None:
    return number(value)


def _window(raw: Any, now: float) -> tuple[float | None, int | None]:
    """(percent used, reset time). A reading whose window has already reset says nothing about the new one."""
    if not isinstance(raw, dict):
        return None, None
    percent, resets = _number(raw.get("used_percent")), _number(raw.get("resets_at"))
    if percent is not None and percent > 100:
        percent = None
    if resets is not None and resets > 253402300799:
        resets = None
    if resets is not None and resets <= now:
        return None, int(resets)
    return percent, int(resets) if resets is not None else None


def read_codex_usage(home: Path, since: dt.datetime, now: dt.datetime) -> CodexUsage:
    """Read bounded tails of owned regular session files; quota comes from the newest file."""
    root = home / ".codex" / "sessions"
    try:
        paths = sorted(root.glob("*/*/*/*.jsonl"), key=lambda p: p.lstat().st_mtime)
    except OSError:
        paths = []
    if not paths:
        return CodexUsage(False, None, None, None, None, None, (), weekly_reason="no session files")
    sessions: list[CodexSessionUsage] = []
    unreadable = 0
    plan = None
    week = reset = None
    reason: str | None = "no weekly reading"
    for path in paths:
        newest = path == paths[-1]
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
                    raise OSError("untrusted file")
                os.lseek(fd, max(0, info.st_size - 1_048_576), os.SEEK_SET)
                raw = os.read(fd, 1_048_576)
            finally:
                os.close(fd)
            if info.st_size > 1_048_576:
                raw = raw.partition(b"\n")[2]
        except OSError:
            unreadable += 1
            if newest:
                reason = "session unreadable or untrusted"
            continue
        cwd, totals = "?", {}
        for line in raw.splitlines():
            try:
                row = loads(line)
            except (ValueError, UnicodeError):
                continue
            if not isinstance(row, dict) or not isinstance(row.get("payload"), dict):
                continue
            payload = row["payload"]
            if row.get("type") == "session_meta":
                cwd = str(payload.get("cwd", "?"))
            if payload.get("type") != "token_count":
                continue
            data = payload.get("info")
            if isinstance(data, dict) and isinstance(data.get("total_token_usage"), dict):
                totals = data["total_token_usage"]
            limits = payload.get("rate_limits")
            if newest and isinstance(limits, dict):
                plan = limits.get("plan_type") if isinstance(limits.get("plan_type"), str) else None
                week = reset = None
                reason = "no weekly window"
                windows = [limits.get("primary"), limits.get("secondary")]
                for window in windows:
                    if not isinstance(window, dict) or window.get("window_minutes") != 10080:
                        continue
                    percent, resets = _number(window.get("used_percent")), _number(window.get("resets_at"))
                    try:
                        timestamp = dt.datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
                        age = now.timestamp() - timestamp.timestamp() if timestamp.tzinfo else -1
                    except (KeyError, ValueError, TypeError, AttributeError, OverflowError):
                        age = -1
                    if age < 0 or age > 1800:
                        reason = "stale or invalid timestamp"
                    elif (
                        percent is None
                        or percent > 100
                        or resets is None
                        or not resets.is_integer()
                        or not now.timestamp() < resets <= 253402300799
                    ):
                        reason = "invalid weekly reading"
                    else:
                        week, reset, reason = percent, int(resets), None
                    break
        if info.st_mtime < since.timestamp():
            continue
        try:
            totals = {k: count(v) for k, v in totals.items()}
        except ValueError:
            unreadable += 1
            continue
        sessions.append(
            CodexSessionUsage(
                path.stem,
                Path(cwd).name or cwd,
                info.st_mtime,
                int(totals.get("input_tokens", 0) or 0),
                int(totals.get("cached_input_tokens", 0) or 0),
                int(totals.get("output_tokens", 0) or 0),
                int(totals.get("total_tokens", 0) or 0),
            )
        )
    return CodexUsage(True, plan, None, None, week, reset, tuple(sessions), unreadable, reason)
