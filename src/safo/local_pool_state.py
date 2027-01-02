# SPDX-License-Identifier: Apache-2.0
"""Persistent atomic control-state store for the multi-node local LLM pool (#1206 PR 2).

Stores operator control state (`gaming_mode`, `paused_nodes`, `updated_at`, `schema_version`)
in a private 0600 JSON file (default `~/.local/state/safo/local-pool-state.json`).
Reads use O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC through trusted parent directories, verify
regular file, owner, exact 0600 mode, size cap, and snapshot invariants, and parse through
`safo.bounded.loads`. Writes and read-modify-write mutations hold an exclusive flock in the
same 0700 parent directory and replace via an exclusive temp file + fsync + os.replace.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import fcntl
import json
import os
import re
import secrets
import stat
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from safo import bounded, trust
from safo.errors import ConfigError
from safo.local_pool import LocalPoolScheduler
from safo.local_pool_config import MAX_NODES

SCHEMA_VERSION = 1
MAX_STATE_BYTES = 64 * 1024
MAX_TIMESTAMP_LENGTH = 64

OWNER_FILE_MODE = stat.S_IRUSR | stat.S_IWUSR
OWNER_DIR_MODE = stat.S_IRWXU
_GROUP_OR_OTHER_ACCESS = stat.S_IRWXG | stat.S_IRWXO

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_WRITE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
_LOCK_FLAGS = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC

_ALLOWED_STATE_KEYS = frozenset({"schema_version", "gaming_mode", "paused_nodes", "updated_at"})
_NODE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


@dataclass(frozen=True)
class LocalPoolState:
    """Persisted operator control state for the local LLM pool."""

    gaming_mode: bool = False
    paused_nodes: tuple[str, ...] = ()
    updated_at: str = ""
    schema_version: int = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "gaming_mode": self.gaming_mode,
            "paused_nodes": list(self.paused_nodes),
            "updated_at": self.updated_at,
        }


def default_pool_state_path(home: Path | None = None) -> Path:
    """Return the default user-level path for local-pool-state.json."""
    base = home if home is not None else Path.home()
    return base / ".local" / "state" / "safo" / "local-pool-state.json"


def format_utc_timestamp(now: dt.datetime | None = None) -> str:
    """Format a timezone-aware UTC timestamp as ISO-8601 with trailing Z."""
    current = now if now is not None else dt.datetime.now(dt.UTC)
    if current.tzinfo is None:
        current = current.replace(tzinfo=dt.UTC)
    return current.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _snapshot(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mode, info.st_uid, info.st_mtime_ns, info.st_ctime_ns)


def _validate_updated_at(raw: object) -> str:
    if not isinstance(raw, str) or len(raw) > MAX_TIMESTAMP_LENGTH:
        raise ConfigError("pool state: updated_at must be a bounded string")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ConfigError("pool state: updated_at must not contain whitespace or control characters")
    if raw:
        try:
            dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            raise ConfigError("pool state: updated_at must be a valid ISO-8601 timestamp") from None
    return raw


def parse_pool_state(data: object) -> LocalPoolState:
    """Validate a parsed JSON object into a LocalPoolState."""
    if not isinstance(data, dict):
        raise ConfigError("pool state: top-level JSON must be an object")
    keys = set(data.keys())
    unknown = sorted(str(k) for k in (keys - _ALLOWED_STATE_KEYS))
    if unknown:
        raise ConfigError(f"pool state: unknown key(s): {', '.join(unknown)}")
    missing = sorted(_ALLOWED_STATE_KEYS - keys)
    if missing:
        raise ConfigError(f"pool state: missing required key(s): {', '.join(missing)}")

    version = data["schema_version"]
    if isinstance(version, bool) or not isinstance(version, int) or version != SCHEMA_VERSION:
        raise ConfigError(f"pool state: unsupported schema_version (expected {SCHEMA_VERSION})")
    gaming_mode = data["gaming_mode"]
    if not isinstance(gaming_mode, bool):
        raise ConfigError("pool state: gaming_mode must be a boolean")

    paused_raw = data["paused_nodes"]
    if not isinstance(paused_raw, list) or len(paused_raw) > MAX_NODES:
        raise ConfigError(f"pool state: paused_nodes must be a list of at most {MAX_NODES} names")
    seen: set[str] = set()
    for idx, item in enumerate(paused_raw):
        if not isinstance(item, str) or not _NODE_NAME_RE.fullmatch(item):
            raise ConfigError(f"pool state: paused_nodes[{idx}] is not a valid node name")
        if item in seen:
            raise ConfigError(f"pool state: paused_nodes[{idx}] is a duplicate node name")
        seen.add(item)

    return LocalPoolState(
        gaming_mode=gaming_mode,
        paused_nodes=tuple(sorted(seen)),
        updated_at=_validate_updated_at(data["updated_at"]),
        schema_version=SCHEMA_VERSION,
    )


def _check_state_file_stat(info: os.stat_result, *, context: str) -> None:
    if not stat.S_ISREG(info.st_mode):
        raise ConfigError(f"{context}: pool state file is not a regular file")
    if info.st_uid != os.geteuid():
        raise ConfigError(f"{context}: pool state file is not owned by this user")
    if info.st_mode & _GROUP_OR_OTHER_ACCESS:
        raise ConfigError(f"{context}: pool state file must not be accessible or writable by group or others")
    if stat.S_IMODE(info.st_mode) != OWNER_FILE_MODE:
        raise ConfigError(f"{context}: pool state file must have exact 0600 permissions")


def _check_state_dir_stat(info: os.stat_result, *, context: str) -> None:
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
        raise ConfigError(f"{context}: state directory must be owned by this user")
    if stat.S_IMODE(info.st_mode) != OWNER_DIR_MODE:
        raise ConfigError(f"{context}: state directory must have exact 0700 permissions")


def _open_parent_dir_readonly(parts: tuple[str, ...]) -> int | None:
    dir_fd = os.open(parts[0], _DIR_FLAGS)
    try:
        if not trust.trusted_directory(os.fstat(dir_fd)):
            raise ConfigError("pool state: root directory is not trusted")
        for part in parts[1:-1]:
            try:
                nxt = os.open(part, _DIR_FLAGS, dir_fd=dir_fd)
            except FileNotFoundError:
                os.close(dir_fd)
                return None
            except OSError:
                raise ConfigError("pool state: parent directory cannot be opened without following a symlink") from None
            os.close(dir_fd)
            dir_fd = nxt
            if not trust.trusted_directory(os.fstat(dir_fd)):
                raise ConfigError("pool state: a parent directory is writable by group or others or not owned by user")
        return dir_fd
    except BaseException:
        os.close(dir_fd)
        raise


def _open_or_create_parent_dir(parts: tuple[str, ...]) -> int:
    dir_fd = os.open(parts[0], _DIR_FLAGS)
    try:
        if not trust.trusted_directory(os.fstat(dir_fd)):
            raise ConfigError("pool state: root directory is not trusted")
        for part in parts[1:-1]:
            created = False
            try:
                nxt = os.open(part, _DIR_FLAGS, dir_fd=dir_fd)
            except FileNotFoundError:
                try:
                    os.mkdir(part, mode=OWNER_DIR_MODE, dir_fd=dir_fd)
                    created = True
                except FileExistsError:
                    pass
                except OSError:
                    raise ConfigError("pool state: cannot create state directory") from None
                try:
                    nxt = os.open(part, _DIR_FLAGS, dir_fd=dir_fd)
                except OSError:
                    raise ConfigError("pool state: state directory cannot be opened safely") from None
            except OSError:
                raise ConfigError("pool state: parent directory cannot be opened without following a symlink") from None
            os.close(dir_fd)
            dir_fd = nxt
            if created:
                os.fchmod(dir_fd, OWNER_DIR_MODE)
            if not trust.trusted_directory(os.fstat(dir_fd)):
                raise ConfigError("pool state: a parent directory is writable by group or others or not owned by user")
        _check_state_dir_stat(os.fstat(dir_fd), context="pool state")
        return dir_fd
    except BaseException:
        os.close(dir_fd)
        raise


def _path_parts(path: Path) -> tuple[str, ...]:
    if ".." in path.parts:
        raise ConfigError("pool state: path cannot contain parent traversal")
    parts = path.absolute().parts
    if len(parts) < 2:
        raise ConfigError("pool state: path must name a file inside a directory")
    return parts


def _read_state_in_dir(dir_fd: int, target_name: str) -> LocalPoolState:
    try:
        file_fd = os.open(target_name, _READ_FLAGS, dir_fd=dir_fd)
    except FileNotFoundError:
        return LocalPoolState()
    except OSError:
        raise ConfigError("pool state: cannot open state file without following a symbolic link") from None

    try:
        before = os.fstat(file_fd)
        _check_state_file_stat(before, context="pool state")
        if before.st_size > MAX_STATE_BYTES:
            raise ConfigError(f"pool state: file exceeds maximum size ({MAX_STATE_BYTES} bytes)")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(file_fd, min(65_536, MAX_STATE_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_STATE_BYTES:
                break
        after = os.fstat(file_fd)
    except OSError:
        raise ConfigError("pool state: failed reading state file") from None
    finally:
        os.close(file_fd)

    if total > MAX_STATE_BYTES:
        raise ConfigError(f"pool state: file exceeds maximum size ({MAX_STATE_BYTES} bytes)")
    if _snapshot(before) != _snapshot(after) or total != before.st_size:
        raise ConfigError("pool state: file changed while being read")

    raw = b"".join(chunks)
    if b"\x00" in raw:
        raise ConfigError("pool state: NUL bytes are not allowed")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ConfigError("pool state: file must be valid UTF-8") from None
    try:
        parsed = bounded.loads(text, limit=MAX_STATE_BYTES)
    except ValueError as err:
        raise ConfigError(f"pool state: invalid JSON ({err})") from None
    return parse_pool_state(parsed)


def load_pool_state(path: Path | None = None) -> LocalPoolState:
    """Safely load persisted pool state; returns default state when the file does not exist yet."""
    target = path if path is not None else default_pool_state_path()
    parts = _path_parts(target)
    dir_fd = _open_parent_dir_readonly(parts)
    if dir_fd is None:
        return LocalPoolState()
    try:
        _check_state_dir_stat(os.fstat(dir_fd), context="pool state")
        return _read_state_in_dir(dir_fd, parts[-1])
    finally:
        os.close(dir_fd)


def _write_all(fd: int, payload: bytes) -> None:
    view = memoryview(payload)
    written = 0
    while written < len(payload):
        count = os.write(fd, view[written:])
        if count <= 0:
            raise OSError("short write")
        written += count


def _atomic_write_in_dir(dir_fd: int, target_name: str, state: LocalPoolState) -> LocalPoolState:
    normalized = parse_pool_state(state.to_dict())
    payload = (json.dumps(normalized.to_dict(), indent=2, sort_keys=True) + "\n").encode("utf-8")
    if len(payload) > MAX_STATE_BYTES:
        raise ConfigError(f"pool state: serialized state exceeds {MAX_STATE_BYTES} bytes")

    tmp_name = f".{target_name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
    created_tmp = False
    try:
        try:
            existing = os.lstat(target_name, dir_fd=dir_fd)
        except FileNotFoundError:
            existing = None
        if existing is not None:
            _check_state_file_stat(existing, context="pool state save")

        tmp_fd = os.open(tmp_name, _WRITE_FLAGS, OWNER_FILE_MODE, dir_fd=dir_fd)
        created_tmp = True
        try:
            os.fchmod(tmp_fd, OWNER_FILE_MODE)
            _write_all(tmp_fd, payload)
            os.fsync(tmp_fd)
        finally:
            os.close(tmp_fd)

        os.replace(tmp_name, target_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        created_tmp = False
        os.fsync(dir_fd)
    except ConfigError:
        raise
    except OSError:
        raise ConfigError("pool state: atomic save failed") from None
    finally:
        if created_tmp:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name, dir_fd=dir_fd)
    return normalized


def _open_lock_in_dir(dir_fd: int, target_name: str) -> int:
    lock_name = f".{target_name}.lock"
    try:
        lock_fd = os.open(lock_name, _LOCK_FLAGS, OWNER_FILE_MODE, dir_fd=dir_fd)
    except OSError:
        raise ConfigError("pool state: cannot open state lock file safely") from None
    try:
        info = os.fstat(lock_fd)
        _check_state_file_stat(info, context="pool state lock")
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
    except BaseException:
        os.close(lock_fd)
        raise
    return lock_fd


def mutate_pool_state(
    path: Path | None,
    mutator: Callable[[LocalPoolState], LocalPoolState],
    *,
    dry_run: bool = False,
) -> LocalPoolState:
    """Atomically read-modify-write pool state under an exclusive flock to prevent lost updates."""
    target = path if path is not None else default_pool_state_path()
    if dry_run:
        return parse_pool_state(mutator(load_pool_state(target)).to_dict())
    parts = _path_parts(target)
    dir_fd = _open_or_create_parent_dir(parts)
    try:
        lock_fd = _open_lock_in_dir(dir_fd, parts[-1])
        try:
            current = _read_state_in_dir(dir_fd, parts[-1])
            updated = mutator(current)
            return _atomic_write_in_dir(dir_fd, parts[-1], updated)
        finally:
            with contextlib.suppress(OSError):
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)
    finally:
        os.close(dir_fd)


def save_pool_state(path: Path | None, state: LocalPoolState) -> LocalPoolState:
    """Atomically persist pool state with 0600 permissions inside a 0700 parent directory."""
    return mutate_pool_state(path, lambda _current: state)


def apply_state_to_scheduler(scheduler: LocalPoolScheduler, state: LocalPoolState) -> list[str]:
    """Restore persisted gaming_mode and paused_nodes onto a scheduler, returning diagnostics."""
    warnings: list[str] = []
    scheduler.set_gaming_mode(state.gaming_mode)
    paused_set = set(state.paused_nodes)
    known_names = {node.name for node in scheduler.queue_status().nodes}
    for name in sorted(known_names):
        if name not in paused_set:
            scheduler.resume_node(name)
    for name in state.paused_nodes:
        if name not in known_names:
            warnings.append(f"ignored unknown paused node '{name}' from pool state")
            continue
        scheduler.pause_node(name)
    return warnings
