# SPDX-License-Identifier: Apache-2.0
"""Keep the highest fresh usage per pool and reset window across concurrent readers."""

from __future__ import annotations

import fcntl
import json
import os
import secrets
import stat
import time
from contextlib import ExitStack, suppress
from pathlib import Path

from safo import bounded, trust
from safo.errors import ConfigError

_NAME = "usage-highwater.json"
_LIMIT = 16384
_FLAGS = os.O_NOFOLLOW | os.O_NONBLOCK
_State = dict[str, dict[str, float]]


def _directory(stack: ExitStack, directory: Path, create: bool) -> int:
    parent = None
    for part in directory.absolute().parts:
        if part == "..":
            raise ValueError("unsafe directory")
        if create and parent is not None:
            with suppress(FileExistsError):
                os.mkdir(part, 0o700, dir_fd=parent)
        parent = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        stack.callback(os.close, parent)
        trust._check_directory(parent, allow_private_group=True)
    if parent is None or os.fstat(parent).st_uid != os.geteuid():
        raise ValueError("unsafe state directory")
    return parent


def _private(fd: int) -> None:
    info = trust._check_file(fd)
    if stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1:
        raise ValueError("unsafe state file")


def _load(parent: int) -> tuple[_State, os.stat_result | None]:
    try:
        fd = os.open(_NAME, os.O_RDONLY | _FLAGS, dir_fd=parent)
    except FileNotFoundError:
        return {}, None
    try:
        _private(fd)
        before = os.fstat(fd)
        raw = os.read(fd, _LIMIT + 1)
        if len(raw) != before.st_size:
            raise ValueError("incomplete usage history")
        data = bounded.loads(raw, _LIMIT)
    finally:
        os.close(fd)
    if not isinstance(data, dict):
        raise ValueError("invalid usage history")
    for key, row in data.items():
        if (
            not key.endswith((":weekly", ":five_hour"))
            or not isinstance(row, dict)
            or row.keys() != {"used_pct", "resets_at", "updated_at"}
            or any(bounded.number(value) is None for value in row.values())
            or row["used_pct"] > 100
            or row["resets_at"] <= 0
        ):
            raise ValueError("invalid usage entry")
    return data, before


def _save(parent: int, data: _State, before: os.stat_result | None) -> None:
    raw = json.dumps(data, allow_nan=False).encode()
    if len(raw) > _LIMIT:
        raise ValueError("usage history exceeds size limit")
    tmp = f".{_NAME}.{secrets.token_hex(12)}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _FLAGS, 0o600, dir_fd=parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(fd, 0o600)
            handle.write(raw)
            handle.flush()
            os.fsync(fd)
        if before is None:
            # Publish without replacing anything that appeared after the initial read.
            os.link(tmp, _NAME, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
        else:
            current = os.stat(_NAME, dir_fd=parent, follow_symlinks=False)
            if not os.path.samestat(before, current) or before.st_ctime_ns != current.st_ctime_ns:
                raise ValueError("usage history changed")
            os.replace(tmp, _NAME, src_dir_fd=parent, dst_dir_fd=parent)
    finally:
        with suppress(FileNotFoundError):
            os.unlink(tmp, dir_fd=parent)
    os.fsync(parent)


def _lock(stack: ExitStack, parent: int) -> bool:
    fd = os.open(_NAME + ".lock", os.O_RDWR | os.O_CREAT | _FLAGS, 0o600, dir_fd=parent)
    stack.callback(os.close, fd)
    _private(fd)
    deadline = time.monotonic() + 0.25
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.01)


def _window_peak(old: dict[str, float] | None, used_pct: float, reset: float, now: float) -> tuple[float, float]:
    """A changed forecast cannot advance or postpone the active boundary."""
    if old is not None and now < old["resets_at"]:
        return max(old["used_pct"], used_pct), old["resets_at"]
    return used_pct, reset


def clamp(
    directory: Path, pool: str, window: str, used_pct: float, resets_at: object, now: float, *, persist: bool = True
) -> float | None:
    """Return verified usage, or None when the sample cannot prove spare capacity."""
    reset = bounded.number(resets_at)
    if (
        reset is None
        or not now < reset <= now + (5 * 3600 if window == "five_hour" else 7 * 86400)
        or bounded.number(used_pct) is None
        or used_pct > 100
    ):
        return None
    key = f"{pool}:{window}"
    try:
        with ExitStack() as stack:
            parent = _directory(stack, directory, persist)
            if persist and not _lock(stack, parent):
                return None
            data, before = _load(parent)
            old = data.get(key)
            used_pct, reset = _window_peak(old, used_pct, reset, now)
            if old is not None and (used_pct, reset) == (old["used_pct"], old["resets_at"]):
                return used_pct
            if persist:
                data[key] = {"used_pct": float(used_pct), "resets_at": reset, "updated_at": float(now)}
                _save(parent, data, before)
    except (ConfigError, OSError, ValueError):
        return None
    return used_pct
