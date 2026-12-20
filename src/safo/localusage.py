# SPDX-License-Identifier: Apache-2.0
"""Count calls and decisions without exposing records; trust root or user directories through home.

Below home, trust user-owned entries writable by the user or a private primary group.
"""

from __future__ import annotations

import datetime as dt
import grp
import os
import pwd
import re
import stat
from collections import Counter
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from safo import bounded

_LIMIT = 64 * 1024 * 1024
_WRITES = frozenset(
    f"gh {subject} {action}"
    for subject, actions in {
        "issue": ("create", "comment", "edit"),
        "pr": ("create", "comment", "edit", "review"),
    }.items()
    for action in actions
)


def _private_primary_group() -> bool:
    try:
        uid, gid = os.getuid(), os.getgid()
        user = pwd.getpwuid(uid)
        return (
            user.pw_gid == gid
            and all(member == user.pw_name for member in grp.getgrgid(gid).gr_mem)
            and all(account.pw_name == user.pw_name or account.pw_gid != gid for account in pwd.getpwall())
        )
    except (OSError, KeyError):
        return False


def _safe_user_entry(info: os.stat_result, private_group: bool) -> bool:
    return (
        info.st_uid == os.getuid()
        and not info.st_mode & 0o002
        and not (info.st_mode & 0o020 and (info.st_gid != os.getgid() or not private_group))
    )


def _read(
    path: Path, home: Path, parse: Callable[[dict[str, Any]], tuple[dt.date, bool, bool]], private_group: bool
) -> tuple[Counter[dt.date], Counter[dt.date]]:
    if not path.is_absolute() or not home.is_absolute() or ".." in path.parts or ".." in home.parts:
        raise ValueError("unsafe path")
    parts = path.parts[1:]
    if not parts:
        raise ValueError("unsafe path")
    dfd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for index, name in enumerate(parts[:-1]):
            info = os.fstat(dfd)
            above_home = index < len(home.parts) and path.parts[: index + 1] == home.parts[: index + 1]
            if above_home:
                if info.st_uid not in (0, os.getuid()):
                    raise ValueError("unsafe directory")
            elif not _safe_user_entry(info, private_group):
                raise ValueError("unsafe directory")
            next_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dfd)
            os.close(dfd)
            dfd = next_fd
        info = os.fstat(dfd)
        index = len(parts) - 1
        above_home = index < len(home.parts) and path.parts[: index + 1] == home.parts[: index + 1]
        if (above_home and info.st_uid not in (0, os.getuid())) or (
            not above_home and not _safe_user_entry(info, private_group)
        ):
            raise ValueError("unsafe directory")
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
    finally:
        os.close(dfd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not _safe_user_entry(info, private_group) or info.st_size > _LIMIT:
            raise ValueError("unsafe log")
        counts: Counter[dt.date] = Counter()
        unattributed: Counter[dt.date] = Counter()
        with os.fdopen(fd, "rb", closefd=False) as handle:
            consumed = 0
            while consumed < _LIMIT:
                line = handle.readline(_LIMIT - consumed)
                if not line:
                    break
                consumed += len(line)
                if not line.endswith(b"\n"):
                    raise ValueError("incomplete line")
                row = bounded.loads(line, _LIMIT)
                if not isinstance(row, dict):
                    raise ValueError("invalid row")
                day, include, missing_caller = parse(row)
                if include:
                    counts[day] += 1
                if missing_caller:
                    unattributed[day] += 1
            # A file that grew or changed during the read cannot be trusted.
            after = os.fstat(fd)
            if consumed != after.st_size or (info.st_size, info.st_mtime_ns, info.st_ctime_ns) != (
                after.st_size,
                after.st_mtime_ns,
                after.st_ctime_ns,
            ):
                raise ValueError("changed log")
        return counts, unattributed
    finally:
        os.close(fd)


def _local_day(timestamp: Any) -> dt.date:
    if not isinstance(timestamp, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", timestamp):
        raise ValueError("invalid timestamp")
    local = dt.datetime.strptime(timestamp, "%Y-%m-%dT%H:%M:%S")
    return local.astimezone(dt.UTC).date()


def _call(row: dict[str, Any]) -> tuple[dt.date, bool, bool]:
    timestamp, caller, status = row["ts"], row.get("caller"), row.get("status")
    kind = row.get("kind")
    if kind not in (None, "call", "outcome"):
        raise ValueError("invalid kind")
    day = _local_day(timestamp)
    if kind == "outcome":
        return day, False, False
    if (
        not isinstance(timestamp, str)
        or (caller is not None and not isinstance(caller, str))
        or ("status" in row and not isinstance(status, str))
    ):
        raise ValueError("invalid call")
    return day, caller == "lead" and status == "ok", "caller" not in row


def _decision(row: dict[str, Any]) -> tuple[dt.date, bool, bool]:
    decision, kind, sidechain = row.get("decision"), row.get("kind"), row.get("sidechain", False)
    if (
        ("decision" in row and not isinstance(decision, str))
        or ("kind" in row and not isinstance(kind, str))
        or not isinstance(sidechain, bool)
    ):
        raise ValueError("invalid decision")
    if "epoch" in row:
        epoch = row["epoch"]
        if isinstance(epoch, bool) or not isinstance(epoch, int | float):
            raise ValueError("invalid epoch")
        day = dt.datetime.fromtimestamp(epoch, dt.UTC).date()
    else:
        day = _local_day(row["ts"])
    return day, decision in ("allow", "warn") and kind in _WRITES and not sidechain, False


def local_usage(env: Mapping[str, str], today: dt.date | None = None) -> tuple[list[str], list[str]]:
    """Report daily counts, or no data if either input cannot be trusted."""
    try:
        home = Path(env["HOME"])
        private_group = _private_primary_group()
        calls, unattributed = _read(
            Path(env.get("SAFO_LOCAL_CALLS_LOG", str(home / ".local/share/llm-local/calls.jsonl"))),
            home,
            _call,
            private_group,
        )
        writes, _ = _read(
            Path(env.get("SAFO_TEXT_GUARD_LOG", str(home / ".local/state/lead-text-guard/log.jsonl"))),
            home,
            _decision,
            private_group,
        )
        current = today if today is not None else dt.datetime.now(dt.UTC).date()
        candidates = {
            day: count
            for day, count in writes.items()
            if current - dt.timedelta(days=13) <= day <= current and count >= 10 and not calls[day]
        }
        drift = [
            f"LOCALFIRST {day.isoformat()}: {count} lead text writes and no lead llm-local calls"
            for day, count in sorted(candidates.items())
            if not unattributed[day]
        ]
        skipped = sum(1 for day in candidates if unattributed[day])
        notes = [f"local-first-usage: {skipped} day(s) skipped, calls before caller attribution"] if skipped else []
        return drift, notes if drift or notes else ["local-first-usage: ok (counts only)"]
    except (OSError, ValueError, KeyError, TypeError, OverflowError, RecursionError):
        return [], ["local-first-usage: no data"]
