# SPDX-License-Identifier: Apache-2.0
"""Per-task and per-swarm budget circuit breakers for OWASP ASI08/ASI10 (Gap 27, #1305).

Deterministic Tier-0 budget tracker (100% offline, zero GPU assumption) that tracks configurable resource ceilings
per task or per swarm:
- `max_tokens`
- `max_wall_seconds`
- `max_tool_calls`
- `max_subagents`
- `max_retries`
- `max_turns` (optional)

State storage and integrity guarantees:
- Stored inside a caller-owned `0700` state directory, verified component-by-component with `O_NOFOLLOW`.
- Serialized via an advisory `flock` lock file opened inside the pinned directory descriptor (`O_NOFOLLOW | O_NONBLOCK`,
  mode `0600`) with bounded timeout.
- Each budget file is `0600`, single-link regular file (`st_nlink == 1`), bounded size (`MAX_STATE_BYTES`), parsed with
  `safo.bounded.loads` (rejecting duplicate keys, deep nesting, and non-finite numbers), and protected by an embedded
  canonical SHA-256 digest (`state_sha256`).
- Atomic updates use `O_CREAT | O_EXCL | O_NOFOLLOW` temp files inside the pinned directory descriptor, `fchmod(0600)`,
  `fsync`, `os.replace`, and directory `fsync`.
- Fail-closed: tampered, symlinked, hardlinked, wrong-mode, corrupt, or untrusted state ALWAYS raises
  `BudgetTamperError` (exit 2) and never silently resets or allows execution.
- Verdicts: `ok` (exit 0), `warn` (exit 0, >= `soft_warn_pct`% of any limit), `trip` (exit 1, >= 100% of any limit or
  already tripped; stays tripped until an auditable `reset` with a reason).
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import stat
import time
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from safo.bounded import loads
from safo.errors import ConfigError, SafoError

SCHEMA_VERSION = 1
SCOPES: tuple[str, ...] = ("task", "swarm")
DEFAULT_SOFT_WARN_PCT = 75
MIN_SOFT_WARN_PCT = 1
MAX_SOFT_WARN_PCT = 99
LOCK_TIMEOUT_SECONDS = 2.0
MAX_STATE_BYTES = 16_384
MAX_REASON_CHARS = 200
MAX_RESET_COUNT = 10_000

EXIT_OK = 0
EXIT_TRIPPED = 1
EXIT_ERROR = 2

BUDGET_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
SHA256_RE = re.compile(r"[0-9a-f]{64}")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_GROUP_OR_OTHER_WRITE = stat.S_IWGRP | stat.S_IWOTH

# (usage_key, limit_key, max_allowed_limit)
METRIC_SPECS: tuple[tuple[str, str, int], ...] = (
    ("tokens", "max_tokens", 10**12),
    ("wall_seconds", "max_wall_seconds", 30 * 86_400),
    ("tool_calls", "max_tool_calls", 10**7),
    ("subagents", "max_subagents", 10**5),
    ("retries", "max_retries", 10**5),
    ("turns", "max_turns", 10**5),
)
USAGE_KEYS: tuple[str, ...] = tuple(u for u, _, _ in METRIC_SPECS)
LIMIT_KEYS: tuple[str, ...] = tuple(lim for _, lim, _ in METRIC_SPECS)
METRIC_LIMIT_MAX: Mapping[str, int] = {lim: cap for _, lim, cap in METRIC_SPECS}
METRIC_USAGE_MAX: Mapping[str, int] = {u: cap * 10 for u, _, cap in METRIC_SPECS}
_STATE_KEYS: frozenset[str] = frozenset(
    {
        "v",
        "scope",
        "budget_id",
        "created_at",
        "updated_at",
        "soft_warn_pct",
        "limits",
        "used",
        "tripped",
        "trip_reasons",
        "reset_count",
        "last_reset_reason",
        "state_sha256",
    }
)


class BudgetError(SafoError):
    """Fail-closed operational or validation error for budget circuit breakers."""

    exit_code = EXIT_ERROR


class BudgetTamperError(BudgetError):
    """State file or directory failed confinement, mode, schema, or SHA-256 integrity verification."""


@dataclass(frozen=True)
class BudgetLimits:
    """Configured resource ceilings for one task or swarm budget."""

    max_tokens: int | None = None
    max_wall_seconds: int | None = None
    max_tool_calls: int | None = None
    max_subagents: int | None = None
    max_retries: int | None = None
    max_turns: int | None = None
    soft_warn_pct: int = DEFAULT_SOFT_WARN_PCT

    def __post_init__(self) -> None:
        if type(self.soft_warn_pct) is not int or not (MIN_SOFT_WARN_PCT <= self.soft_warn_pct <= MAX_SOFT_WARN_PCT):
            raise ConfigError(f"soft_warn_pct must be an integer between {MIN_SOFT_WARN_PCT} and {MAX_SOFT_WARN_PCT}")
        any_set = False
        for _, limit_key, cap in METRIC_SPECS:
            val = getattr(self, limit_key)
            if val is None:
                continue
            if type(val) is not int or not (1 <= val <= cap):
                raise ConfigError(f"{limit_key} must be an integer between 1 and {cap}")
            any_set = True
        if not any_set:
            raise ConfigError("at least one budget limit (--max-*) must be configured")

    def to_dict(self) -> dict[str, int | None]:
        return {limit_key: getattr(self, limit_key) for _, limit_key, _ in METRIC_SPECS}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], soft_warn_pct: int) -> BudgetLimits:
        if set(data) != set(LIMIT_KEYS):
            raise BudgetTamperError("budget limits object has unexpected keys")
        kwargs: dict[str, Any] = {"soft_warn_pct": soft_warn_pct}
        for _, limit_key, cap in METRIC_SPECS:
            val = data[limit_key]
            if val is not None and (type(val) is not int or not (1 <= val <= cap)):
                raise BudgetTamperError(f"budget limit {limit_key} is invalid")
            kwargs[limit_key] = val
        try:
            return cls(**kwargs)
        except ConfigError as exc:
            raise BudgetTamperError(str(exc)) from None


@dataclass(frozen=True)
class BudgetDelta:
    """Non-negative usage increments applied in one `record_usage` call."""

    tokens: int = 0
    wall_seconds: int = 0
    tool_calls: int = 0
    subagents: int = 0
    retries: int = 0
    turns: int = 0

    def __post_init__(self) -> None:
        for usage_key, _, cap in METRIC_SPECS:
            val = getattr(self, usage_key)
            if type(val) is not int or not (0 <= val <= cap):
                raise ConfigError(f"{usage_key} delta must be an integer between 0 and {cap}")


@dataclass(frozen=True)
class BudgetVerdict:
    """Deterministic budget evaluation result."""

    verdict: str  # "ok" | "warn" | "trip"
    scope: str
    budget_id: str
    soft_warn_pct: int
    limits: dict[str, int | None]
    used: dict[str, int]
    effective_wall_seconds: int
    warn_reasons: tuple[str, ...]
    trip_reasons: tuple[str, ...]
    tripped: bool
    reset_count: int
    swarm_verdict: BudgetVerdict | None = None

    @property
    def exit_code(self) -> int:
        return EXIT_TRIPPED if self.verdict == "trip" else EXIT_OK

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "verdict": self.verdict,
            "exit": self.exit_code,
            "scope": self.scope,
            "budget_id": self.budget_id,
            "soft_warn_pct": self.soft_warn_pct,
            "limits": dict(self.limits),
            "used": dict(self.used),
            "effective_wall_seconds": self.effective_wall_seconds,
            "warn_reasons": list(self.warn_reasons),
            "trip_reasons": list(self.trip_reasons),
            "tripped": self.tripped,
            "reset_count": self.reset_count,
        }
        if self.swarm_verdict is not None:
            payload["swarm"] = self.swarm_verdict.to_dict()
        return payload

    def lines(self) -> list[str]:
        tag = self.verdict.upper()
        summary_parts: list[str] = []
        for usage_key, limit_key, _ in METRIC_SPECS:
            lim = self.limits.get(limit_key)
            if lim is not None:
                val = self.effective_wall_seconds if usage_key == "wall_seconds" else self.used[usage_key]
                pct = (val * 100) // lim
                summary_parts.append(f"{usage_key}={val}/{lim} ({pct}%)")
        out = [f"BUDGET {tag} [{self.scope}:{self.budget_id}] " + ", ".join(summary_parts)]
        if self.trip_reasons:
            out.append("  trip_reasons: " + "; ".join(self.trip_reasons))
        if self.warn_reasons:
            out.append("  warn_reasons: " + "; ".join(self.warn_reasons))
        if self.swarm_verdict is not None:
            out.append(f"  swarm [{self.swarm_verdict.budget_id}]: {self.swarm_verdict.verdict.upper()}")
        return out


def validate_scope(scope: str) -> str:
    if type(scope) is not str or scope not in SCOPES:
        raise ConfigError(f"scope must be one of {', '.join(SCOPES)}")
    return scope


def validate_budget_id(budget_id: str) -> str:
    if type(budget_id) is not str or not BUDGET_ID_RE.fullmatch(budget_id):
        raise ConfigError("budget id must match [A-Za-z0-9][A-Za-z0-9._-]{0,63}")
    return budget_id


def validate_reason(reason: str) -> str:
    if type(reason) is not str or not reason.strip() or len(reason) > MAX_REASON_CHARS or _CONTROL_RE.search(reason):
        raise ConfigError(f"reset reason must be 1..{MAX_REASON_CHARS} printable characters")
    return reason.strip()


def _state_filename(scope: str, budget_id: str) -> str:
    digest = hashlib.sha256(f"{scope}:{budget_id}".encode()).hexdigest()[:32]
    return f"{scope}-{digest}.json"


def _canonical_json(obj: Mapping[str, Any]) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _compute_state_sha256(payload: Mapping[str, Any]) -> str:
    without_sig = {k: v for k, v in payload.items() if k != "state_sha256"}
    return hashlib.sha256(_canonical_json(without_sig).encode("utf-8")).hexdigest()


def _sign_state(payload: dict[str, Any]) -> dict[str, Any]:
    signed = dict(payload)
    signed["state_sha256"] = _compute_state_sha256(signed)
    return signed


def _open_state_dir(state_dir: Path, *, create: bool) -> int:
    """Open and verify `state_dir` component-by-component with O_NOFOLLOW; leaf must be owner-only 0o700."""
    raw_str = str(state_dir)
    if not raw_str or "\x00" in raw_str or ".." in Path(raw_str).parts:
        raise BudgetTamperError("budget state directory must not contain '..' or NUL bytes")
    abs_dir = Path(os.path.abspath(state_dir))
    parts = abs_dir.parts
    if not abs_dir.is_absolute() or len(parts) < 2 or ".." in parts:
        raise BudgetTamperError("budget state directory must be an absolute path without '..'")
    uid = os.geteuid()
    try:
        fd = os.open(parts[0], _DIR_FLAGS)
    except OSError as exc:
        raise BudgetError(f"cannot open filesystem root ({type(exc).__name__})") from None
    try:
        for idx, part in enumerate(parts[1:], start=1):
            is_last = idx == len(parts) - 1
            try:
                nxt = os.open(part, _DIR_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise BudgetError("budget state directory does not exist") from None
                try:
                    os.mkdir(part, stat.S_IRWXU, dir_fd=fd)
                    nxt = os.open(part, _DIR_FLAGS, dir_fd=fd)
                    os.fchmod(nxt, stat.S_IRWXU)
                except OSError as exc:
                    raise BudgetError(f"cannot create budget state directory ({type(exc).__name__})") from None
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    with contextlib.suppress(OSError):
                        if stat.S_ISLNK(os.lstat(part, dir_fd=fd).st_mode):
                            raise BudgetTamperError("budget state directory path contains a symbolic link") from None
                    raise BudgetTamperError(
                        "budget state directory path contains a symbolic link or non-directory"
                    ) from None
                raise BudgetTamperError(f"cannot open budget state directory ({type(exc).__name__})") from None
            os.close(fd)
            fd = nxt
            info = os.fstat(fd)
            if not stat.S_ISDIR(info.st_mode):
                raise BudgetTamperError("budget state path component is not a directory")
            sticky_root = bool(info.st_mode & stat.S_ISVTX) and info.st_uid == 0
            if info.st_uid not in (0, uid):
                raise BudgetTamperError("budget state directory ancestor is owned by another user")
            if is_last:
                if info.st_uid != uid:
                    raise BudgetTamperError("budget state directory must be owned by this user")
                if stat.S_IMODE(info.st_mode) != 0o700:
                    raise BudgetTamperError("budget state directory must have exact 0700 permissions")
            elif (info.st_mode & _GROUP_OR_OTHER_WRITE) and not sticky_root:
                raise BudgetTamperError("budget state directory ancestor is writable by group or others")
        return fd
    except BaseException:
        os.close(fd)
        raise


@contextlib.contextmanager
def _locked_state_dir(state_dir: Path, *, create: bool) -> Iterator[int]:
    """Pin `state_dir` fd and hold an exclusive flock on `.budgets.lock` inside it."""
    dir_fd = _open_state_dir(state_dir, create=create)
    lock_fd: int | None = None
    try:
        try:
            lock_fd = os.open(
                ".budgets.lock",
                os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                0o600,
                dir_fd=dir_fd,
            )
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise BudgetTamperError("budget lock file must not be a symbolic link") from None
            raise BudgetError(f"cannot open budget lock file ({type(exc).__name__})") from None
        info = os.fstat(lock_fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
            raise BudgetTamperError("budget lock file failed regular-file ownership/hardlink checks")
        if stat.S_IMODE(info.st_mode) != 0o600:
            raise BudgetTamperError("budget lock file must have exact 0600 permissions")
        deadline = time.monotonic() + LOCK_TIMEOUT_SECONDS
        while True:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise BudgetError("budget state lock timed out") from None
                time.sleep(0.01)
        yield dir_fd
    finally:
        if lock_fd is not None:
            with contextlib.suppress(OSError):
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)
        os.close(dir_fd)


def _read_state_fd(dir_fd: int, filename: str, expected_scope: str, expected_id: str) -> dict[str, Any]:
    """Read, validate, and SHA-256 verify one budget state file from pinned `dir_fd`."""
    try:
        fd = os.open(filename, _FILE_READ_FLAGS, dir_fd=dir_fd)
    except FileNotFoundError:
        raise BudgetError(f"budget state not initialized for {expected_scope}:{expected_id}") from None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise BudgetTamperError("budget state file must not be a symbolic link") from None
        raise BudgetTamperError(f"cannot open budget state file ({type(exc).__name__})") from None

    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise BudgetTamperError("budget state file must be a regular file")
        if info.st_uid != os.geteuid():
            raise BudgetTamperError("budget state file is not owned by this user")
        if info.st_nlink != 1:
            raise BudgetTamperError("budget state file must not have multiple hardlinks")
        if stat.S_IMODE(info.st_mode) != 0o600:
            raise BudgetTamperError("budget state file must have exact 0600 permissions")
        if info.st_size <= 0 or info.st_size > MAX_STATE_BYTES:
            raise BudgetTamperError("budget state file size is out of bounds")
        raw = os.read(fd, MAX_STATE_BYTES + 1)
    finally:
        os.close(fd)

    if len(raw) > MAX_STATE_BYTES:
        raise BudgetTamperError("budget state file exceeds size cap")
    try:
        data = loads(raw, MAX_STATE_BYTES)
    except (ValueError, UnicodeDecodeError):
        raise BudgetTamperError("budget state file is not valid bounded JSON") from None

    return _validate_state_payload(data, expected_scope=expected_scope, expected_id=expected_id)


def _validate_state_payload(data: Any, *, expected_scope: str, expected_id: str) -> dict[str, Any]:
    if not isinstance(data, dict) or set(data) != _STATE_KEYS:
        raise BudgetTamperError("budget state has invalid schema keys")
    if type(data["v"]) is not int or data["v"] != SCHEMA_VERSION:
        raise BudgetTamperError("budget state has unsupported schema version")
    if data["scope"] != expected_scope or data["budget_id"] != expected_id:
        raise BudgetTamperError("budget state scope/id mismatch (possible file swap)")
    for ts_key in ("created_at", "updated_at"):
        ts_val = data[ts_key]
        if type(ts_val) not in (int, float) or not math.isfinite(float(ts_val)) or float(ts_val) < 0:
            raise BudgetTamperError(f"budget state {ts_key} is invalid")
    if float(data["updated_at"]) < float(data["created_at"]):
        raise BudgetTamperError("budget state updated_at precedes created_at")
    soft_warn = data["soft_warn_pct"]
    if type(soft_warn) is not int or not (MIN_SOFT_WARN_PCT <= soft_warn <= MAX_SOFT_WARN_PCT):
        raise BudgetTamperError("budget state soft_warn_pct is invalid")
    if not isinstance(data["limits"], dict):
        raise BudgetTamperError("budget state limits must be an object")
    BudgetLimits.from_dict(data["limits"], soft_warn)
    used = data["used"]
    if not isinstance(used, dict) or set(used) != set(USAGE_KEYS):
        raise BudgetTamperError("budget state used counters have invalid keys")
    for usage_key in USAGE_KEYS:
        val = used[usage_key]
        if type(val) is not int or not (0 <= val <= METRIC_USAGE_MAX[usage_key]):
            raise BudgetTamperError(f"budget state counter {usage_key} is invalid")
    if type(data["tripped"]) is not bool:
        raise BudgetTamperError("budget state tripped flag must be boolean")
    reasons = data["trip_reasons"]
    if not isinstance(reasons, list) or len(reasons) > 32 or any(type(r) is not str for r in reasons):
        raise BudgetTamperError("budget state trip_reasons is invalid")
    if type(data["reset_count"]) is not int or not (0 <= data["reset_count"] <= MAX_RESET_COUNT):
        raise BudgetTamperError("budget state reset_count is invalid")
    if type(data["last_reset_reason"]) is not str or len(data["last_reset_reason"]) > MAX_REASON_CHARS:
        raise BudgetTamperError("budget state last_reset_reason is invalid")
    sig = data["state_sha256"]
    if type(sig) is not str or not SHA256_RE.fullmatch(sig):
        raise BudgetTamperError("budget state integrity digest format is invalid")
    expected_sig = _compute_state_sha256(data)
    if not hmac.compare_digest(sig, expected_sig):
        raise BudgetTamperError("budget state SHA-256 integrity check failed (tampered state)")
    return data


def _stage_state_fd(dir_fd: int, filename: str, state: dict[str, Any]) -> str:
    """Write and fsync signed 0600 JSON state to a unique exclusive temp file in `dir_fd`."""
    signed = _sign_state(state)
    encoded = (_canonical_json(signed) + "\n").encode("utf-8")
    if len(encoded) > MAX_STATE_BYTES:
        raise BudgetError("serialized budget state exceeds size cap")
    tmp_name = f".{filename}.{secrets.token_hex(8)}.tmp"
    out_fd: int | None = None
    try:
        out_fd = os.open(
            tmp_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=dir_fd,
        )
        os.fchmod(out_fd, 0o600)
        view = memoryview(encoded)
        written = 0
        while written < len(view):
            written += os.write(out_fd, view[written:])
        os.fsync(out_fd)
        os.close(out_fd)
        out_fd = None
        return tmp_name
    except BaseException:
        if out_fd is not None:
            os.close(out_fd)
        with contextlib.suppress(OSError):
            os.unlink(tmp_name, dir_fd=dir_fd)
        raise


def _write_state_fd(dir_fd: int, filename: str, state: dict[str, Any]) -> None:
    """Atomically write signed 0600 JSON state into pinned `dir_fd`."""
    tmp_name = _stage_state_fd(dir_fd, filename, state)
    try:
        os.replace(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        os.fsync(dir_fd)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name, dir_fd=dir_fd)
        raise


def _evaluate_state(state: Mapping[str, Any], *, now: float) -> tuple[BudgetVerdict, bool, list[str]]:
    """Evaluate `state` at timestamp `now`. Returns (verdict, newly_tripped, merged_trip_reasons)."""
    elapsed = max(0, int(now - float(state["created_at"])))
    used: dict[str, int] = dict(state["used"])
    effective_wall = max(used["wall_seconds"], elapsed)
    limits: dict[str, int | None] = dict(state["limits"])
    soft_warn_pct: int = int(state["soft_warn_pct"])

    warn_reasons: list[str] = []
    trip_reasons: list[str] = list(state["trip_reasons"])

    for usage_key, limit_key, _ in METRIC_SPECS:
        lim = limits[limit_key]
        if lim is None:
            continue
        current = effective_wall if usage_key == "wall_seconds" else used[usage_key]
        if current >= lim:
            reason = f"{usage_key} reached {current}/{lim} (100%)"
            if not any(r.startswith(f"{usage_key} reached ") for r in trip_reasons):
                trip_reasons.append(reason)
        elif current * 100 >= lim * soft_warn_pct:
            pct = (current * 100) // lim
            warn_reasons.append(f"{usage_key} at {current}/{lim} ({pct}% >= {soft_warn_pct}%)")

    tripped = bool(state["tripped"]) or bool(trip_reasons)
    verdict_str = "trip" if tripped else ("warn" if warn_reasons else "ok")
    verdict = BudgetVerdict(
        verdict=verdict_str,
        scope=str(state["scope"]),
        budget_id=str(state["budget_id"]),
        soft_warn_pct=soft_warn_pct,
        limits=limits,
        used=used,
        effective_wall_seconds=effective_wall,
        warn_reasons=tuple(warn_reasons),
        trip_reasons=tuple(trip_reasons),
        tripped=tripped,
        reset_count=int(state["reset_count"]),
    )
    return verdict, (tripped and not bool(state["tripped"])), trip_reasons


def _combine_with_swarm(task_verdict: BudgetVerdict, swarm_verdict: BudgetVerdict) -> BudgetVerdict:
    rank = {"ok": 0, "warn": 1, "trip": 2}
    combined = (
        task_verdict.verdict if rank[task_verdict.verdict] >= rank[swarm_verdict.verdict] else swarm_verdict.verdict
    )
    extra_trips = list(task_verdict.trip_reasons)
    if swarm_verdict.verdict == "trip":
        extra_trips.append(f"parent swarm {swarm_verdict.budget_id} tripped")
    extra_warns = list(task_verdict.warn_reasons)
    if swarm_verdict.verdict == "warn":
        extra_warns.append(f"parent swarm {swarm_verdict.budget_id} in warn state")
    return BudgetVerdict(
        verdict=combined,
        scope=task_verdict.scope,
        budget_id=task_verdict.budget_id,
        soft_warn_pct=task_verdict.soft_warn_pct,
        limits=task_verdict.limits,
        used=task_verdict.used,
        effective_wall_seconds=task_verdict.effective_wall_seconds,
        warn_reasons=tuple(extra_warns),
        trip_reasons=tuple(extra_trips),
        tripped=task_verdict.tripped or swarm_verdict.tripped,
        reset_count=task_verdict.reset_count,
        swarm_verdict=swarm_verdict,
    )


def init_budget(
    state_dir: Path,
    *,
    scope: str,
    budget_id: str,
    limits: BudgetLimits,
    overwrite: bool = False,
    reason: str = "",
    now: float | None = None,
) -> BudgetVerdict:
    """Initialize a new per-task or per-swarm budget state file (mode 0600).

    When `overwrite=True` and a state file already exists, the existing state is first fully verified
    via `_read_state_fd` (so tampered/corrupt/wrong-mode state always raises `BudgetTamperError`),
    tripped budgets are refused (requiring explicit `reset_budget`), a non-empty audit `reason` is
    required, and `reset_count` is preserved and incremented.
    """
    clean_scope = validate_scope(scope)
    clean_id = validate_budget_id(budget_id)
    ts = float(time.time() if now is None else now)
    if not math.isfinite(ts) or ts < 0:
        raise ConfigError("timestamp must be finite and non-negative")
    filename = _state_filename(clean_scope, clean_id)
    with _locked_state_dir(state_dir, create=True) as dir_fd:
        prior_reset_count = 0
        prior_reason = ""
        exists = True
        try:
            os.stat(filename, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            exists = False
        if exists:
            if not overwrite:
                raise BudgetError(
                    f"budget already exists for {clean_scope}:{clean_id}; use reset or overwrite explicitly"
                )
            existing_state = _read_state_fd(dir_fd, filename, clean_scope, clean_id)
            existing_verdict, _, _ = _evaluate_state(existing_state, now=ts)
            if existing_verdict.tripped:
                raise BudgetError(
                    f"cannot overwrite tripped budget {clean_scope}:{clean_id}; use reset --reason explicitly"
                )
            clean_reason = validate_reason(reason)
            current_resets = int(existing_state["reset_count"])
            if current_resets >= MAX_RESET_COUNT:
                raise BudgetError(f"reset_count cap ({MAX_RESET_COUNT}) reached for {clean_scope}:{clean_id}")
            prior_reset_count = current_resets + 1
            prior_reason = clean_reason
        state: dict[str, Any] = {
            "v": SCHEMA_VERSION,
            "scope": clean_scope,
            "budget_id": clean_id,
            "created_at": ts,
            "updated_at": ts,
            "soft_warn_pct": limits.soft_warn_pct,
            "limits": limits.to_dict(),
            "used": {k: 0 for k in USAGE_KEYS},
            "tripped": False,
            "trip_reasons": [],
            "reset_count": prior_reset_count,
            "last_reset_reason": prior_reason,
            "state_sha256": "",
        }
        _write_state_fd(dir_fd, filename, state)
        verdict, _, _ = _evaluate_state(state, now=ts)
        return verdict


@dataclass
class RequestReservation:
    """Set sent before invoking transport. Replace tokens only with verified usage."""

    tokens: int
    sent: bool = False


@contextlib.contextmanager
def reserve_request(state_dir: Path, budget_id: str, delta: BudgetDelta) -> Iterator[RequestReservation]:
    """Charge projected task usage before approval, releasing the store lock during I/O."""
    filename = _state_filename("task", validate_budget_id(budget_id))

    def save(dir_fd: int, state: dict[str, Any]) -> None:
        now = time.time()
        state["updated_at"] = max(state["updated_at"], now)
        verdict, _, reasons = _evaluate_state(state, now=now)
        state["tripped"] = verdict.tripped
        state["trip_reasons"] = reasons
        _write_state_fd(dir_fd, filename, state)

    with _locked_state_dir(state_dir, create=False) as dir_fd:
        state = _read_state_fd(dir_fd, filename, "task", budget_id)
        verdict, _, _ = _evaluate_state(state, now=time.time())
        if verdict.tripped:
            raise BudgetError("task budget tripped")
        if not delta.tokens or verdict.limits["max_tokens"] is None:
            raise BudgetError("request requires a positive projection and a max_tokens task limit")
        for metric, key, _ in METRIC_SPECS:
            projected = verdict.used[metric] + getattr(delta, metric)
            cap = verdict.limits[key]
            if projected > METRIC_USAGE_MAX[metric] or (cap is not None and projected > cap):
                raise BudgetError(f"request would exceed {key}")
            state["used"][metric] = projected
        generation = verdict.reset_count
        save(dir_fd, state)

    reservation = RequestReservation(delta.tokens)
    try:
        yield reservation
    finally:
        if type(reservation.tokens) is not int or not 0 <= reservation.tokens <= delta.tokens:
            raise BudgetError("invalid request settlement")
        if not reservation.sent or reservation.tokens < delta.tokens:
            with _locked_state_dir(state_dir, create=False) as dir_fd:
                state = _read_state_fd(dir_fd, filename, "task", budget_id)
                if state["reset_count"] != generation:
                    raise BudgetError("task budget reset during request")
                for metric in USAGE_KEYS:
                    refund = getattr(delta, metric) if not reservation.sent else 0
                    if reservation.sent and metric == "tokens":
                        refund = delta.tokens - reservation.tokens
                    if state["used"][metric] < refund:
                        raise BudgetError("invalid reservation balance")
                    state["used"][metric] -= refund
                # Admission required an untripped budget. Recompute any trips since
                # then from current counters and elapsed time after the refund.
                state["tripped"] = False
                state["trip_reasons"] = []
                save(dir_fd, state)


def record_usage(
    state_dir: Path,
    *,
    scope: str,
    budget_id: str,
    delta: BudgetDelta,
    swarm_id: str | None = None,
    now: float | None = None,
) -> BudgetVerdict:
    """Atomically add usage `delta` to `scope:budget_id` (and optional parent `swarm_id`) and evaluate verdict."""
    clean_scope = validate_scope(scope)
    clean_id = validate_budget_id(budget_id)
    clean_swarm = validate_budget_id(swarm_id) if swarm_id else None
    if clean_swarm is not None and clean_scope != "task":
        raise ConfigError("--swarm-id cascade is only valid when --scope is task")
    ts = float(time.time() if now is None else now)
    if not math.isfinite(ts) or ts < 0:
        raise ConfigError("timestamp must be finite and non-negative")

    def _prepare_update(
        dir_fd: int, s_scope: str, s_id: str
    ) -> tuple[str, dict[str, Any], dict[str, Any], BudgetVerdict]:
        filename = _state_filename(s_scope, s_id)
        prior_state = _read_state_fd(dir_fd, filename, s_scope, s_id)
        state = dict(prior_state)
        updated_used = dict(prior_state["used"])
        for usage_key in USAGE_KEYS:
            inc = getattr(delta, usage_key)
            new_val = updated_used[usage_key] + inc
            if new_val > METRIC_USAGE_MAX[usage_key]:
                new_val = METRIC_USAGE_MAX[usage_key]
            updated_used[usage_key] = new_val
        state["used"] = updated_used
        state["updated_at"] = max(float(prior_state["updated_at"]), ts)
        verdict, _, trip_reasons = _evaluate_state(state, now=ts)
        state["tripped"] = verdict.tripped
        state["trip_reasons"] = trip_reasons
        return filename, prior_state, state, verdict

    with _locked_state_dir(state_dir, create=False) as dir_fd:
        # Read and validate both task and optional swarm states BEFORE staging/writing either.
        primary_file, primary_prior, primary_state, primary = _prepare_update(dir_fd, clean_scope, clean_id)
        if clean_swarm is not None:
            swarm_file, swarm_prior, swarm_state, swarm_v = _prepare_update(dir_fd, "swarm", clean_swarm)
            swarm_tmp: str | None = None
            primary_tmp: str | None = None
            swarm_replaced = False
            primary_replaced = False
            try:
                # Stage and fsync BOTH temp files before replacing either, then replace swarm FIRST so
                # a failure on the second replace can never under-count the swarm ceiling.
                swarm_tmp = _stage_state_fd(dir_fd, swarm_file, swarm_state)
                primary_tmp = _stage_state_fd(dir_fd, primary_file, primary_state)
                os.replace(swarm_tmp, swarm_file, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                swarm_tmp = None
                swarm_replaced = True
                os.replace(primary_tmp, primary_file, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                primary_tmp = None
                primary_replaced = True
                os.fsync(dir_fd)
            except BaseException:
                for leftover in (swarm_tmp, primary_tmp):
                    if leftover is not None:
                        with contextlib.suppress(OSError):
                            os.unlink(leftover, dir_fd=dir_fd)
                # Roll back task FIRST if both were replaced; only roll back swarm if task was never
                # replaced or task rollback succeeded (so swarm can never be under-counted vs task).
                # Never suppress rollback failures silently: surface an explicit recovery error so
                # callers do not blindly retry on an uncertain pair.
                can_rollback_swarm = not primary_replaced
                rollback_failed = False
                if primary_replaced:
                    try:
                        _write_state_fd(dir_fd, primary_file, primary_prior)
                        can_rollback_swarm = True
                    except (OSError, BudgetError):
                        can_rollback_swarm = False
                        rollback_failed = True
                if swarm_replaced and can_rollback_swarm:
                    try:
                        _write_state_fd(dir_fd, swarm_file, swarm_prior)
                    except (OSError, BudgetError):
                        rollback_failed = True
                if rollback_failed:
                    raise BudgetError(
                        "dual budget rollback failed after write error; inspect task and swarm state before retrying"
                    ) from None
                raise
            return _combine_with_swarm(primary, swarm_v)
        _write_state_fd(dir_fd, primary_file, primary_state)
        return primary


def check_budget(
    state_dir: Path,
    *,
    scope: str,
    budget_id: str,
    swarm_id: str | None = None,
    persist_wall_trip: bool = True,
    now: float | None = None,
) -> BudgetVerdict:
    """Evaluate budget state (including wall-clock elapsed time) and fail closed on any tamper/corruption."""
    clean_scope = validate_scope(scope)
    clean_id = validate_budget_id(budget_id)
    clean_swarm = validate_budget_id(swarm_id) if swarm_id else None
    if clean_swarm is not None and clean_scope != "task":
        raise ConfigError("--swarm-id cascade is only valid when --scope is task")
    ts = float(time.time() if now is None else now)
    if not math.isfinite(ts) or ts < 0:
        raise ConfigError("timestamp must be finite and non-negative")

    def _check_one(dir_fd: int, s_scope: str, s_id: str) -> BudgetVerdict:
        filename = _state_filename(s_scope, s_id)
        state = _read_state_fd(dir_fd, filename, s_scope, s_id)
        verdict, newly_tripped, trip_reasons = _evaluate_state(state, now=ts)
        if newly_tripped and persist_wall_trip:
            state["tripped"] = True
            state["trip_reasons"] = trip_reasons
            state["updated_at"] = max(float(state["updated_at"]), ts)
            _write_state_fd(dir_fd, filename, state)
        return verdict

    with _locked_state_dir(state_dir, create=False) as dir_fd:
        primary = _check_one(dir_fd, clean_scope, clean_id)
        if clean_swarm is not None:
            swarm_v = _check_one(dir_fd, "swarm", clean_swarm)
            return _combine_with_swarm(primary, swarm_v)
        return primary


def reset_budget(
    state_dir: Path,
    *,
    scope: str,
    budget_id: str,
    reason: str,
    now: float | None = None,
) -> BudgetVerdict:
    """Reset a verified budget's counters and trip flag while preserving limits and incrementing `reset_count`."""
    clean_scope = validate_scope(scope)
    clean_id = validate_budget_id(budget_id)
    clean_reason = validate_reason(reason)
    ts = float(time.time() if now is None else now)
    if not math.isfinite(ts) or ts < 0:
        raise ConfigError("timestamp must be finite and non-negative")

    filename = _state_filename(clean_scope, clean_id)
    with _locked_state_dir(state_dir, create=False) as dir_fd:
        state = _read_state_fd(dir_fd, filename, clean_scope, clean_id)
        current_resets = int(state["reset_count"])
        if current_resets >= MAX_RESET_COUNT:
            raise BudgetError(f"reset_count cap ({MAX_RESET_COUNT}) reached for {clean_scope}:{clean_id}")
        state["created_at"] = ts
        state["updated_at"] = ts
        state["used"] = {k: 0 for k in USAGE_KEYS}
        state["tripped"] = False
        state["trip_reasons"] = []
        state["reset_count"] = current_resets + 1
        state["last_reset_reason"] = clean_reason
        _write_state_fd(dir_fd, filename, state)
        verdict, _, _ = _evaluate_state(state, now=ts)
        return verdict


__all__ = [
    "DEFAULT_SOFT_WARN_PCT",
    "EXIT_ERROR",
    "EXIT_OK",
    "EXIT_TRIPPED",
    "METRIC_SPECS",
    "SCOPES",
    "BudgetDelta",
    "BudgetError",
    "BudgetLimits",
    "BudgetTamperError",
    "BudgetVerdict",
    "RequestReservation",
    "check_budget",
    "init_budget",
    "record_usage",
    "reserve_request",
    "reset_budget",
    "validate_budget_id",
    "validate_reason",
    "validate_scope",
]
