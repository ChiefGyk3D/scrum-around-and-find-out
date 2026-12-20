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
        return
    tmp = f".{_NAME}.{secrets.token_hex(12)}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _FLAGS, 0o600, dir_fd=parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(fd, 0o600)
            handle.write(raw)
        if before is None:
            # Publish without replacing anything that appeared after the initial read.
            os.link(tmp, _NAME, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
        else:
            current = os.stat(_NAME, dir_fd=parent, follow_symlinks=False)
            if os.path.samestat(before, current) and before.st_ctime_ns == current.st_ctime_ns:
                os.replace(tmp, _NAME, src_dir_fd=parent, dst_dir_fd=parent)
    finally:
        with suppress(FileNotFoundError):
            os.unlink(tmp, dir_fd=parent)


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


def clamp(
    directory: Path, pool: str, window: str, used_pct: float, resets_at: object, now: float, *, persist: bool = True
) -> float:
    """Apply history to a fresh sample. Atomic replacement lets read-only callers skip locking."""
    reset = bounded.number(resets_at)
    if reset is None or reset <= 0 or bounded.number(used_pct) is None or used_pct > 100:
        return used_pct
    key = f"{pool}:{window}"
    try:
        with ExitStack() as stack:
            parent = _directory(stack, directory, persist)
            write = persist and _lock(stack, parent)
            data, before = _load(parent)
            old = data.get(key)
            if old is not None:
                delta = reset - old["resets_at"]
                if delta < -60:
                    return old["used_pct"] if old["resets_at"] > now else used_pct
                if delta <= 60:
                    if used_pct <= old["used_pct"]:
                        return old["used_pct"]
                    # Anchor the window so successive jitter cannot move the boundary.
                    reset = old["resets_at"]
            if write and reset > now:
                data[key] = {"used_pct": float(used_pct), "resets_at": reset, "updated_at": float(now)}
                _save(parent, data, before)
    except (ConfigError, OSError, ValueError):
        # History is optional. An unreadable file must never be treated as empty.
        pass
    return used_pct
