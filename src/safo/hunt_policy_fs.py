# SPDX-License-Identifier: Apache-2.0
"""Filesystem and dir_fd hardening helpers for threat-hunt policy state."""

from __future__ import annotations

import errno
import json
import os
import re
import secrets
import stat
import time
from pathlib import Path
from typing import Any

from safo import bounded

DIR_MODE = stat.S_IRWXU
FILE_MODE = stat.S_IRUSR | stat.S_IWUSR
FORBIDDEN_PERM = stat.S_IRWXG | stat.S_IRWXO | stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX
STATE_FILE = "budget-state.json"
MAX_STATE_BYTES = 128 * 1024
REVOCATION_HEADROOM_BYTES = 4096
MAX_ACTIVE_SESSIONS = 512
SESSION_RETENTION_SECONDS = 7200
COUNTERS = ("queries_used", "hits_used", "bytes_used", "cost_used", "in_flight")
RES_METRIC_KEYS = frozenset({"hits", "bytes", "cost"})
RES_KEYS = frozenset({"hits", "bytes", "cost", "source_alias"})
_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
_MAX_COUNTER = 10**12


class PolicyStorageError(OSError):
    """Raised when policy state storage fails identity or ancestor integrity checks."""


def owner_only_file(fd: int) -> None:
    """Verify an open descriptor is a single-link, owner-only regular file without special bits."""
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise bounded.NotRegularFileError(errno.EINVAL, "expected regular file")
    if st.st_nlink != 1 or st.st_uid != os.geteuid() or (stat.S_IMODE(st.st_mode) & FORBIDDEN_PERM) != 0:
        raise PermissionError("file must be single-link owner-only without special bits")


def open_private_dir(path: Path, expected_identity: tuple[int, int] | None = None) -> tuple[int, tuple[int, int]]:
    """Walk path from / with O_NOFOLLOW on every component and pin (st_dev, st_ino)."""
    if not path.is_absolute() or ".." in path.parts or len(path.parts) < 2:
        raise ValueError("state_dir must be a normalized non-root absolute path")
    cur_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        parts = path.parts[1:]
        for idx, part in enumerate(parts):
            is_leaf = idx == len(parts) - 1
            try:
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
            except FileNotFoundError:
                if not is_leaf:
                    raise
                os.mkdir(part, DIR_MODE, dir_fd=cur_fd)
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise PolicyStorageError(exc.errno, "symlinked or non-directory component in state_dir") from exc
                raise
            os.close(cur_fd)
            cur_fd = nxt
        st = os.fstat(cur_fd)
        if st.st_uid != os.geteuid() or (stat.S_IMODE(st.st_mode) & FORBIDDEN_PERM) != 0:
            raise PermissionError("state_dir must be owner-only without special bits")
        os.fchmod(cur_fd, DIR_MODE)
        ident = (st.st_dev, st.st_ino)
        if expected_identity is not None and ident != expected_identity:
            raise PolicyStorageError(errno.ESTALE, "state_dir identity changed")
        return cur_fd, ident
    except BaseException:
        os.close(cur_fd)
        raise


def load_json_private(dir_fd: int, name: str) -> Any | None:
    """Read and parse a single-link owner-only JSON file via dir_fd using bounded.loads."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as handle:
        owner_only_file(handle.fileno())
        return bounded.loads(handle.read(bounded.MAX_BYTES + 1))


def save_json_atomic(dir_fd: int, name: str, state: dict[str, Any], *, max_bytes: int = MAX_STATE_BYTES) -> None:
    """Atomically write bounded JSON under dir_fd, fsync file, os.replace, and fsync parent dir_fd."""
    payload = json.dumps(state, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(payload) > max_bytes:
        raise PolicyStorageError(errno.EFBIG, "budget state exceeds max_state_bytes")
    tmp = f".{name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, FILE_MODE, dir_fd=dir_fd)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        os.unlink(tmp, dir_fd=dir_fd)
        raise
    os.replace(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    os.fsync(dir_fd)


def _nonneg_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > _MAX_COUNTER:
        raise ValueError(f"{name} must be an integer in [0, {_MAX_COUNTER}]")
    return value


def _safe_id(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _TOKEN_RE.fullmatch(value) or ".." in value:
        raise ValueError(f"invalid {name}")
    return value


def default_session_state(session_id: str, now_utc: int | None = None) -> dict[str, Any]:
    ts = int(time.time()) if now_utc is None else now_utc
    s: dict[str, Any] = dict.fromkeys(COUNTERS, 0)
    return s | {
        "session_id": session_id,
        "revoked": False,
        "revoked_at": None,
        "updated_at_utc": ts,
        "reservations": {},
    }


def default_source_state(source_alias: str) -> dict[str, Any]:
    s: dict[str, Any] = dict.fromkeys(COUNTERS, 0)
    return s | {"source_alias": source_alias}


def validate_session_state(data: Any, session_id: str) -> dict[str, Any]:
    if not isinstance(data, dict) or data.get("session_id") != session_id:
        raise ValueError("corrupt budget state")
    if not isinstance(data.get("revoked"), bool) or not isinstance(data.get("reservations"), dict):
        raise ValueError("corrupt budget state")
    for key in COUNTERS:
        _nonneg_int(data.get(key), key)
    if "updated_at_utc" in data:
        _nonneg_int(data["updated_at_utc"], "updated_at_utc")
    res_map = data["reservations"]
    if len(res_map) != data["in_flight"] or data["in_flight"] > data["queries_used"]:
        raise ValueError("corrupt budget state")
    sums = dict.fromkeys(RES_METRIC_KEYS, 0)
    for rk, rv in res_map.items():
        _safe_id(rk, "reservation_id")
        if not isinstance(rv, dict) or set(rv) not in (RES_KEYS, RES_METRIC_KEYS):
            raise ValueError("corrupt budget state")
        if "source_alias" in rv:
            _safe_id(rv["source_alias"], "source_alias")
        sums = {k: sums[k] + _nonneg_int(rv[k], k) for k in RES_METRIC_KEYS}
    if any(sums[k] > data[f"{k}_used"] for k in RES_METRIC_KEYS):
        raise ValueError("corrupt budget state")
    return data


def validate_source_state(data: Any, source_alias: str) -> dict[str, Any]:
    if not isinstance(data, dict) or data.get("source_alias") != source_alias:
        raise ValueError("corrupt source budget state")
    for key in COUNTERS:
        _nonneg_int(data.get(key), key)
    return data


def default_store_state() -> dict[str, Any]:
    return {"sessions": {}, "sources": {}}


def validate_store_state(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict) or set(data) != {"sessions", "sources"}:
        raise ValueError("corrupt budget state")
    sessions, sources = data["sessions"], data["sources"]
    if not isinstance(sessions, dict) or not isinstance(sources, dict):
        raise ValueError("corrupt budget state")
    for sid, s_data in sessions.items():
        _safe_id(sid, "session_id")
        validate_session_state(s_data, sid)
    for alias, src_data in sources.items():
        _safe_id(alias, "source_alias")
        validate_source_state(src_data, alias)
    return data


def prune_expired_sessions(store: dict[str, Any], now_utc: int) -> None:
    """Prune idle sessions older than HARD_MAX_TTL_SECONDS + 3600 so no live grant can be affected."""
    sessions: dict[str, Any] = store["sessions"]
    stale = [
        sid
        for sid, s in sessions.items()
        if s["in_flight"] == 0 and s.get("updated_at_utc", 0) + SESSION_RETENTION_SECONDS < now_utc
    ]
    for sid in stale:
        del sessions[sid]


def load_or_migrate_store(dir_fd: int, *, max_bytes: int = MAX_STATE_BYTES) -> dict[str, Any]:
    """Load budget-state.json or fail-closed migrate legacy *.budget.json files."""
    raw = load_json_private(dir_fd, STATE_FILE)
    if raw is not None:
        return validate_store_state(raw)
    legacy = sorted(n for n in os.listdir(dir_fd) if n.endswith(".budget.json"))
    if not legacy:
        return default_store_state()
    store = default_store_state()
    now_ts = int(time.time())
    for name in legacy:
        try:
            data = load_json_private(dir_fd, name)
            if data is None:
                raise ValueError("missing legacy file")
            if name.startswith("source."):
                alias = _safe_id(name.removeprefix("source.").removesuffix(".budget.json"), "source_alias")
                store["sources"][alias] = validate_source_state(data, alias)
            else:
                sid = _safe_id(name.removesuffix(".budget.json"), "session_id")
                validated = validate_session_state(data, sid)
                validated.setdefault("updated_at_utc", now_ts)
                store["sessions"][sid] = validated
        except (OSError, ValueError) as exc:
            raise PolicyStorageError(errno.EIO, f"failed to migrate legacy state {name}") from exc
    save_json_atomic(dir_fd, STATE_FILE, store, max_bytes=max_bytes)
    for name in legacy:
        os.unlink(name, dir_fd=dir_fd)
    os.fsync(dir_fd)
    return store
