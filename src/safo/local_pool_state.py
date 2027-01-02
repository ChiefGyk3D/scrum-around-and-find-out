# SPDX-License-Identifier: Apache-2.0
"""Persistent atomic control-state store for the multi-node local LLM pool (#1206 PR 2).

Stores operator control state (`gaming_mode`, `paused_nodes`, `updated_at`, `schema_version`)
in a private 0600 JSON file (default `~/.local/state/safo/local-pool-state.json`).
Reads use O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC through trusted parent directories, verify
regular file, owner, mode, size cap, and snapshot invariants, and parse through
`safo.bounded.loads` (rejecting duplicate keys, nonfinite numbers, and excessive depth).
Writes use an exclusive temp file in the same 0700 parent directory + fsync + atomic replace.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import json
import os
import re
import secrets
import stat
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
    if not isinstance(paused_raw, list):
        raise ConfigError("pool state: paused_nodes must be a list")
    if len(paused_raw) > MAX_NODES:
        raise ConfigError(f"pool state: paused_nodes exceeds maximum count ({MAX_NODES})")
    seen: set[str] = set()
    for idx, item in enumerate(paused_raw):
        if not isinstance(item, str) or not _NODE_NAME_RE.fullmatch(item):
            raise ConfigError(f"pool state: paused_nodes[{idx}] is not a valid node name")
        if item in seen:
            raise ConfigError(f"pool state: paused_nodes[{idx}] is a duplicate node name")
        seen.add(item)

    updated_at = _validate_updated_at(data["updated_at"])
    return LocalPoolState(
        gaming_mode=gaming_mode,
        paused_nodes=tuple(sorted(seen)),
        updated_at=updated_at,
        schema_version=SCHEMA_VERSION,
    )


def _check_state_file_stat(info: os.stat_result, *, context: str) -> None:
    if not stat.S_ISREG(info.st_mode):
        raise ConfigError(f"{context}: pool state file is not a regular file")
    if info.st_uid != os.geteuid():
        raise ConfigError(f"{context}: pool state file is not owned by this user")
    if info.st_mode & _GROUP_OR_OTHER_ACCESS:
        raise ConfigError(f"{context}: pool state file must not be accessible or writable by group or others")


def _open_parent_dir_readonly(parts: tuple[str, ...]) -> int | None:
    """Walk parent directories without following symlinks; return None if any component is missing."""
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
    """Walk parent directories, creating missing ones with mode 0700 without following symlinks."""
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
        parent_info = os.fstat(dir_fd)
        if parent_info.st_uid != os.geteuid() or (parent_info.st_mode & trust.GROUP_OR_OTHER_WRITE):
            raise ConfigError("pool state: state directory must be owned by this user and not group/other writable")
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


def load_pool_state(path: Path | None = None) -> LocalPoolState:
    """Safely load persisted pool state; returns default state when the file does not exist yet."""
    target = path if path is not None else default_pool_state_path()
    parts = _path_parts(target)
    dir_fd = _open_parent_dir_readonly(parts)
    if dir_fd is None:
        return LocalPoolState()
    try:
        try:
            file_fd = os.open(parts[-1], _READ_FLAGS, dir_fd=dir_fd)
        except FileNotFoundError:
            return LocalPoolState()
        except OSError:
            raise ConfigError("pool state: cannot open state file without following a symbolic link") from None
    finally:
        os.close(dir_fd)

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


def _write_all(fd: int, payload: bytes) -> None:
    view = memoryview(payload)
    written = 0
    while written < len(payload):
        count = os.write(fd, view[written:])
        if count <= 0:
            raise OSError("short write")
        written += count


def save_pool_state(path: Path | None, state: LocalPoolState) -> LocalPoolState:
    """Atomically persist pool state with 0600 permissions inside a 0700 parent directory."""
    normalized = parse_pool_state(state.to_dict())
    target = path if path is not None else default_pool_state_path()
    parts = _path_parts(target)
    target_name = parts[-1]
    payload = (json.dumps(normalized.to_dict(), indent=2, sort_keys=True) + "\n").encode("utf-8")
    if len(payload) > MAX_STATE_BYTES:
        raise ConfigError(f"pool state: serialized state exceeds {MAX_STATE_BYTES} bytes")

    dir_fd = _open_or_create_parent_dir(parts)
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
        os.close(dir_fd)

    return normalized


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
