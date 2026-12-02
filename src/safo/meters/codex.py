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


def _open_dir(parent: int, name: str) -> int:
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    info = os.fstat(fd)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
        os.close(fd)
        raise OSError("untrusted directory")
    return fd


def _session_files(home: Path) -> list[tuple[tuple[str, ...], float]]:
    paths: list[tuple[tuple[str, ...], float]] = []
    try:
        fd = os.open(home, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:

            def walk(parent: int, parts: tuple[str, ...], depth: int) -> None:
                if depth == 0:
                    for entry in os.scandir(parent):
                        try:
                            info = entry.stat(follow_symlinks=False)
                            if (
                                entry.name.endswith(".jsonl")
                                and stat.S_ISREG(info.st_mode)
                                and info.st_uid == os.getuid()
                            ):
                                paths.append(((*parts, entry.name), info.st_mtime))
                        except OSError:
                            continue
                    return
                for entry in os.scandir(parent):
                    try:
                        child = _open_dir(parent, entry.name)
                    except OSError:
                        continue
                    try:
                        walk(child, (*parts, entry.name), depth - 1)
                    finally:
                        os.close(child)

            codex = _open_dir(fd, ".codex")
            try:
                root = _open_dir(codex, "sessions")
                try:
                    walk(root, (), 3)
                finally:
                    os.close(root)
            finally:
                os.close(codex)
        finally:
            os.close(fd)
    except OSError:
        pass
    return sorted(paths, key=lambda item: item[1])


def _open_session(home: Path, parts: tuple[str, ...]) -> int:
    fd = os.open(home, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in (".codex", "sessions", *parts[:-1]):
            child = _open_dir(fd, part)
            os.close(fd)
            fd = child
        return os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    finally:
        os.close(fd)


def read_codex_usage(home: Path, since: dt.datetime, now: dt.datetime) -> CodexUsage:
    """Read bounded tails of owned regular session files; quota comes from the newest file."""
    paths = _session_files(home)
    if not paths:
        return CodexUsage(False, None, None, None, None, None, (), weekly_reason="no session files")
    sessions: list[CodexSessionUsage] = []
    unreadable = 0
    plan = None
    week = reset = None
    reason: str | None = "no weekly reading"
    for parts, mtime in paths:
        newest = parts == paths[-1][0]
        if not newest and mtime < since.timestamp():
            continue
        try:
            fd = _open_session(home, parts)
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
            if newest and not isinstance(limits, dict):
                plan = None
                week = reset = None
                reason = "invalid rate limits"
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
                Path(parts[-1]).stem,
                Path(cwd).name or cwd,
                info.st_mtime,
                int(totals.get("input_tokens", 0) or 0),
                int(totals.get("cached_input_tokens", 0) or 0),
                int(totals.get("output_tokens", 0) or 0),
                int(totals.get("total_tokens", 0) or 0),
            )
        )
    return CodexUsage(True, plan, None, None, week, reset, tuple(sessions), unreadable, reason)
