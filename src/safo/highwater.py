# SPDX-License-Identifier: Apache-2.0
"""Keep the highest fresh usage per pool and reset window across concurrent readers."""

from __future__ import annotations

import fcntl
import json
import os
import re
import secrets
import stat
import time
from collections.abc import Mapping
from contextlib import ExitStack, suppress
from pathlib import Path
from typing import TypedDict, cast

from safo import bounded, trust
from safo.errors import ConfigError

_NAME = "usage-highwater.json"
_LIMIT = 16384
# Match strings intact so digits inside keys and quoted values are never rewritten.
_HISTORY_TOKEN = re.compile(rb'"(?:[^"\\]|\\.)*"|(?<=[:\[ \t\r\n,])(-?[1-9][0-9]{300,})(?=[ \t\r\n,}\]])')
STALE_SECONDS = 30 * 60
_MIN_CAPTURES = 3
_MIN_SPAN = 15 * 60
_BASE = {"used_pct", "resets_at", "updated_at"}
_TIMES_AND_VALUES = {
    "lower_since",
    "lower_observed_since",
    "lower_mono_since",
    "lower_mono_last",
    "lower_last_at",
    "lower_count",
    "lower_pct",
}
_PENDING = _BASE | _TIMES_AND_VALUES | {"lower_boot_id"}
_BOOT_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_FLAGS = os.O_NOFOLLOW | os.O_NONBLOCK


def first_timestamp(*values: object) -> object:
    """Select before validating so malformed captures cannot inherit newer timestamps."""
    return next((value for value in values if value is not None), None)


def window_times(raw: object, document: float | None) -> tuple[float | None, float | None]:
    """Return freshness time and provider evidence separately for usage windows."""
    if raw is None:
        return document, document
    capture = bounded.number(raw)
    return (document if capture is None else capture), capture


class _BaseRow(TypedDict):
    used_pct: float
    resets_at: float
    updated_at: float


class _Row(_BaseRow, total=False):
    lower_since: float
    lower_observed_since: float
    lower_mono_since: float
    lower_mono_last: float
    lower_boot_id: str
    lower_last_at: float
    lower_count: int
    lower_pct: float


_State = dict[str, _Row]


def default_path(env: Mapping[str, str] | None = None, *, home: str | None = None) -> Path:
    """Resolve the shared history file, retaining the caller's home as the fallback."""
    values = os.environ if env is None else env
    base = Path(values.get("XDG_STATE_HOME", ""))
    if not base.is_absolute():
        base = Path(home or values.get("HOME") or Path.home()) / ".local" / "state"
    return base / "safo" / _NAME


def _boot_id() -> str | None:
    try:
        with open("/proc/sys/kernel/random/boot_id", "rb", buffering=0) as handle:
            value = handle.read(38).removesuffix(b"\n").decode("ascii")
    except (OSError, UnicodeError):
        return None
    return value if _BOOT_ID.fullmatch(value) else None


def _same_boot(row: _Row, boot: str | None, mono: float | None) -> bool:
    start = bounded.number(row.get("lower_mono_since"))
    last = bounded.number(row.get("lower_mono_last"))
    return (
        boot is not None
        and row.get("lower_boot_id") == boot
        and start is not None
        and mono is not None
        and last is not None
        and start <= last <= mono
    )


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


def _valid_pending(row: _Row, now: float | None) -> bool:
    if row.keys() != _PENDING or any(bounded.number(row.get(k)) is None for k in _TIMES_AND_VALUES):
        return False
    since, last = row["lower_since"], row["lower_last_at"]
    observed, updated = row["lower_observed_since"], row["updated_at"]
    count = row["lower_count"]
    return (
        isinstance(row["lower_boot_id"], str)
        and _BOOT_ID.fullmatch(row["lower_boot_id"]) is not None
        and isinstance(count, int)
        and count >= 1
        and 0 <= row["lower_mono_since"] <= row["lower_mono_last"]
        and 0 <= since <= last <= updated < row["resets_at"]
        and since <= observed <= updated
        and observed - since <= STALE_SECONDS
        and updated - last <= STALE_SECONDS
        and (now is None or updated <= now)
        and (
            (since == last and observed == updated and row["lower_mono_since"] == row["lower_mono_last"])
            if count == 1
            else since < last
        )
        # Both timestamps can span 15 minutes while the monotonic clock still falls short.
        and row["lower_pct"] < row["used_pct"]
    )


def _load(
    parent: int, *, now: float | None = None, mono_now: float | None = None, strict: bool = False
) -> tuple[_State, os.stat_result | None, bool]:
    """Return history, its file identity, and whether invalid evidence was stripped."""
    try:
        fd = os.open(_NAME, os.O_RDONLY | _FLAGS, dir_fd=parent)
    except FileNotFoundError:
        return {}, None, False
    try:
        _private(fd)
        before = os.fstat(fd)
        raw = os.read(fd, _LIMIT + 1)
        if len(raw) != before.st_size:
            raise ValueError("incomplete usage history")
        # bounded.loads has no parse_int hook. Map oversized integers to the
        # same nonfinite float as an overflowing exponent before int conversion.
        if len(raw) <= _LIMIT:
            raw = _HISTORY_TOKEN.sub(lambda m: b"1e400" if m[1] else m[0], raw)
        data = bounded.loads(raw, _LIMIT)
    finally:
        os.close(fd)
    if not isinstance(data, dict):
        raise ValueError("invalid usage history")
    boot = _boot_id()
    mono = bounded.number(time.monotonic() if mono_now is None else mono_now)
    dirty = False
    for key, row in data.items():
        if (
            not key.endswith((":weekly", ":five_hour"))
            or not isinstance(row, dict)
            or not _BASE <= row.keys() <= _PENDING
            or any(bounded.number(row[k]) is None for k in _BASE)
            or row["used_pct"] > 100
            or row["resets_at"] <= 0
        ):
            raise ValueError("invalid usage entry")
        if row.keys() == _BASE:
            continue
        pending = cast(_Row, row)
        valid = key.endswith(":weekly") and _valid_pending(pending, now)
        # Strict reset reads validate structure without aging unrelated evidence.
        if strict:
            if not valid:
                raise ValueError("invalid pending correction")
            continue
        if valid and _same_boot(pending, boot, mono):
            continue
        # Only complete, current observations may accompany the recorded maximum.
        data[key] = {k: row[k] for k in _BASE}
        dirty = True
    return data, before, dirty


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
            os.fsync(handle.fileno())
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


def _lower_reading(
    old: _Row, pct: float, captured_at: float | None, now: float, *, mono_now: float | None = None
) -> _Row | None:
    """Propose a weekly update only for a distinct, fresh provider capture."""
    boot = _boot_id()
    mono = bounded.number(time.monotonic() if mono_now is None else mono_now)
    discarded = "lower_pct" in old and not _same_boot(old, boot, mono)
    if discarded:
        old = {"used_pct": old["used_pct"], "resets_at": old["resets_at"], "updated_at": old["updated_at"]}
    if boot is None or mono is None:
        return old
    stamp = bounded.number(captured_at)
    if stamp is None or not 0 <= now - stamp <= STALE_SECONDS or stamp <= old.get("lower_last_at", -1):
        return old if discarded else None
    if now < old["updated_at"]:
        return old if discarded else None
    if "lower_pct" not in old or pct < old["lower_pct"]:
        since, observed, started, count = stamp, now, mono, 1
    else:
        since, observed = old["lower_since"], old["lower_observed_since"]
        started = old["lower_mono_since"]
        count = int(old["lower_count"]) + 1
    if (
        count >= _MIN_CAPTURES
        and stamp - since >= _MIN_SPAN
        and now - observed >= _MIN_SPAN
        and mono - started >= _MIN_SPAN
    ):
        return {"used_pct": pct, "resets_at": old["resets_at"], "updated_at": now}
    return {
        **old,
        "updated_at": now,
        "lower_since": since,
        "lower_observed_since": observed,
        "lower_mono_since": started,
        "lower_mono_last": mono,
        "lower_boot_id": boot,
        "lower_count": count,
        "lower_last_at": stamp,
        "lower_pct": pct,
    }


def reset_highwater(
    directory: Path, *, pool: str | None = None, window: str | None = None, all_pools: bool = False
) -> int:
    """Remove only explicitly selected history and verify the published state under the writer lock."""
    if all_pools:
        if pool is not None or window is not None:
            raise ValueError("--all cannot be combined with --pool or --window")
    elif not pool or not pool.strip() or window not in (None, "weekly", "five_hour"):
        raise ValueError("expected --pool with an optional window, or --all")
    with ExitStack() as stack:
        try:
            parent = _directory(stack, directory, False)
        except FileNotFoundError:
            return 0
        if not _lock(stack, parent):
            raise ValueError("usage history is busy")
        data, before, _ = _load(parent, strict=True)
        selected = []
        for key in data:
            name, _, label = key.rpartition(":")
            if all_pools or (name == pool and (window is None or label == window)):
                selected.append(key)
        if not selected:
            return 0
        for key in selected:
            del data[key]
        _save(parent, data, before)
        saved, info, stripped = _load(parent, strict=True)
        if info is None or stripped or saved != data:
            raise ValueError("could not verify usage history reset")
        return len(selected)


def clamp(
    directory: Path,
    pool: str,
    window: str,
    used_pct: float,
    resets_at: object,
    now: float,
    *,
    persist: bool = True,
    captured_at: float | None = None,
    mono_now: float | None = None,
) -> float:
    """Apply history to a fresh sample. Atomic replacement lets read-only callers skip locking."""
    reset = bounded.number(resets_at)
    if reset is None or reset <= 0 or bounded.number(used_pct) is None or used_pct > 100:
        return used_pct
    key = f"{pool}:{window}"
    try:
        with ExitStack() as stack:
            parent = _directory(stack, directory, persist)
            try:
                write = persist and _lock(stack, parent)
            except (ConfigError, OSError, ValueError):
                write = False
            data, before, dirty = _load(parent, now=now, mono_now=mono_now)
            old = data.get(key)
            result = used_pct
            update = True
            pending = None
            if old is not None:
                delta = reset - old["resets_at"]
                maximum = old["used_pct"]
                if delta < -60:
                    update = False
                    if old["resets_at"] > now:
                        result = maximum
                elif delta <= 60:
                    # Anchor the window so successive jitter cannot move the boundary.
                    reset = old["resets_at"]
                    if used_pct < maximum:
                        result = maximum
                        if write and window == "weekly" and reset > now:
                            pending = _lower_reading(old, used_pct, captured_at, now, mono_now=mono_now)
                            if pending is not None:
                                data[key] = pending
                                dirty = True
                        update = False
                    elif used_pct == maximum and "lower_count" not in old:
                        update = False
            if update and write and bounded.number(now) is not None and reset > now:
                data[key] = {"used_pct": float(used_pct), "resets_at": reset, "updated_at": float(now)}
                dirty = True
            # Publish cleanup even when this reading would otherwise leave history unchanged.
            if write and dirty:
                try:
                    _save(parent, data, before)
                except (ConfigError, OSError, ValueError):
                    return result
                if pending is not None:
                    return pending["used_pct"]
            return result
    except (ConfigError, OSError, ValueError):
        # History is optional. An unreadable file must never be treated as empty.
        pass
    return used_pct
