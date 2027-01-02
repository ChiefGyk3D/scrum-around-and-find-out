# SPDX-License-Identifier: Apache-2.0
"""Caller-bound A2A-style task state machine with bounded suspend/resume.

Every task binds `(task_id, caller_id, binding_mac)` using HMAC-SHA256 over a per-coordinator
secret key (`secrets.token_bytes(32)`, never logged or serialized into snapshots) so a worker
cannot hijack or resume another worker's task ID as a bearer token.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import re
import secrets
import time
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum

from safo.errors import SafoError

MAX_SUSPEND_TTL = 3600  # 1 hour upper bound on suspended tasks
MAX_TASKS = 4096
MAX_REASON_LEN = 256

TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
CALLER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
SCOPE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
GRANT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_MAC_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_MAC_DOMAIN = "safo-task-binding-v1"


class TaskState(StrEnum):
    """Explicit lifecycle states for a coordinated task."""

    PENDING = "pending"
    RUNNING = "running"
    AUTH_REQUIRED = "auth_required"
    INPUT_REQUIRED = "input_required"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    EXPIRED = "expired"


TERMINAL_STATES: frozenset[TaskState] = frozenset(
    {TaskState.COMPLETED, TaskState.FAILED, TaskState.CANCELLED, TaskState.EXPIRED}
)

LEGAL_TRANSITIONS: Mapping[TaskState, frozenset[TaskState]] = {
    TaskState.PENDING: frozenset({TaskState.RUNNING, TaskState.CANCELLED, TaskState.FAILED}),
    TaskState.RUNNING: frozenset(
        {TaskState.AUTH_REQUIRED, TaskState.INPUT_REQUIRED, TaskState.COMPLETED, TaskState.FAILED, TaskState.CANCELLED}
    ),
    TaskState.AUTH_REQUIRED: frozenset({TaskState.RUNNING, TaskState.CANCELLED, TaskState.FAILED, TaskState.EXPIRED}),
    TaskState.INPUT_REQUIRED: frozenset({TaskState.RUNNING, TaskState.CANCELLED, TaskState.FAILED, TaskState.EXPIRED}),
    TaskState.COMPLETED: frozenset(),
    TaskState.FAILED: frozenset(),
    TaskState.CANCELLED: frozenset(),
    TaskState.EXPIRED: frozenset(),
}


class TaskStateError(SafoError):
    """Base error for task state machine violations."""


class InvalidTransitionError(TaskStateError):
    """Attempted a state transition disallowed by the transition table."""


class CallerBindingError(TaskStateError):
    """Caller identity or HMAC binding verification failed."""


class TaskExpiredError(TaskStateError):
    """Suspended task exceeded its TTL deadline and was transitioned to EXPIRED."""


class TaskNotFoundError(TaskStateError):
    """Referenced task_id does not exist in this coordinator."""


@dataclass(frozen=True)
class TaskBinding:
    """Caller-bound identity token returned once when a task is created."""

    task_id: str
    caller_id: str
    binding_mac: str

    def __repr__(self) -> str:
        return f"TaskBinding(task_id={self.task_id!r}, caller_id={self.caller_id!r}, binding_mac='<redacted>')"


@dataclass(frozen=True)
class SuspendMetadata:
    """Static, secret-free metadata emitted when a task suspends."""

    task_id: str
    state: TaskState
    scope: str
    reason: str
    suspended_at: float
    expires_at: float
    ttl_seconds: int


@dataclass
class _TaskRecord:
    task_id: str
    caller_id: str
    state: TaskState
    created_at: float
    updated_at: float
    suspend_scope: str | None = None
    suspend_reason: str | None = None
    suspended_at: float | None = None
    expires_at: float | None = None
    terminal_reason: str | None = None
    has_grant: bool = False
    transition_count: int = 0


def _validate_now(now: float | None) -> float:
    ts = time.time() if now is None else now
    if isinstance(ts, bool) or not isinstance(ts, (int, float)) or not math.isfinite(ts) or ts < 0:
        raise TaskStateError("now must be a finite non-negative timestamp")
    return float(ts)


def _validate_ttl(ttl_seconds: int) -> int:
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or not 1 <= ttl_seconds <= MAX_SUSPEND_TTL:
        raise TaskStateError(f"ttl_seconds must be an integer between 1 and {MAX_SUSPEND_TTL}")
    return ttl_seconds


def _validate_reason(reason: str) -> str:
    if not isinstance(reason, str) or not reason.strip():
        raise TaskStateError("reason must be a non-empty string")
    if len(reason) > MAX_REASON_LEN or any(ord(ch) < 32 or ord(ch) == 127 for ch in reason):
        raise TaskStateError(f"reason must be printable and at most {MAX_REASON_LEN} characters")
    return reason.strip()


def _validate_regex(
    value: str, pattern: re.Pattern[str], label: str, exc: type[TaskStateError] = TaskStateError
) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise exc(f"{label} is invalid")
    return value


class TaskCoordinator:
    """In-memory caller-bound task state machine with per-coordinator HMAC key."""

    def __init__(self) -> None:
        self._mac_key: bytes = secrets.token_bytes(32)
        self._tasks: dict[str, _TaskRecord] = {}

    def __repr__(self) -> str:
        return f"TaskCoordinator(tasks={len(self._tasks)})"

    def _compute_mac(self, task_id: str, caller_id: str) -> str:
        payload = f"{_MAC_DOMAIN}\x00{task_id}\x00{caller_id}".encode()
        return hmac.new(self._mac_key, payload, hashlib.sha256).hexdigest()

    def _get_record(self, task_id: str) -> _TaskRecord:
        _validate_regex(task_id, TASK_ID_RE, "task_id")
        record = self._tasks.get(task_id)
        if record is None:
            raise TaskNotFoundError("unknown task_id")
        return record

    def _verify_caller_binding(self, record: _TaskRecord, caller_id: str, binding_mac: str) -> None:
        _validate_regex(caller_id, CALLER_ID_RE, "caller_id", CallerBindingError)
        if not isinstance(binding_mac, str) or not _MAC_HEX_RE.fullmatch(binding_mac):
            raise CallerBindingError("caller binding verification failed")
        expected = self._compute_mac(record.task_id, record.caller_id)
        caller_ok = hmac.compare_digest(record.caller_id, caller_id)
        mac_ok = hmac.compare_digest(expected, binding_mac)
        if not (caller_ok and mac_ok):
            raise CallerBindingError("caller binding verification failed")

    def _verify_caller_identity(self, record: _TaskRecord, caller_id: str, binding_mac: str | None) -> None:
        if binding_mac is not None:
            self._verify_caller_binding(record, caller_id, binding_mac)
            return
        _validate_regex(caller_id, CALLER_ID_RE, "caller_id", CallerBindingError)
        if not hmac.compare_digest(record.caller_id, caller_id):
            raise CallerBindingError("caller identity mismatch")

    def _transition(self, record: _TaskRecord, target: TaskState, now_ts: float) -> None:
        if target not in LEGAL_TRANSITIONS.get(record.state, frozenset()):
            raise InvalidTransitionError(f"cannot transition task from {record.state.value} to {target.value}")
        record.state = target
        record.updated_at = now_ts
        record.transition_count += 1

    def create_task(self, caller_id: str, *, task_id: str | None = None, now: float | None = None) -> TaskBinding:
        """Create a new task in PENDING state bound to `caller_id`."""
        _validate_regex(caller_id, CALLER_ID_RE, "caller_id", CallerBindingError)
        now_ts = _validate_now(now)
        if len(self._tasks) >= MAX_TASKS:
            raise TaskStateError(f"coordinator task limit reached ({MAX_TASKS})")
        if task_id is None:
            resolved_id = f"task-{secrets.token_hex(16)}"
        else:
            resolved_id = _validate_regex(task_id, TASK_ID_RE, "task_id")
            if resolved_id in self._tasks:
                raise TaskStateError("task_id already exists")
        self._tasks[resolved_id] = _TaskRecord(
            task_id=resolved_id, caller_id=caller_id, state=TaskState.PENDING, created_at=now_ts, updated_at=now_ts
        )
        return TaskBinding(
            task_id=resolved_id, caller_id=caller_id, binding_mac=self._compute_mac(resolved_id, caller_id)
        )

    def start_task(self, task_id: str, caller_id: str, binding_mac: str, *, now: float | None = None) -> TaskState:
        """Transition a PENDING task to RUNNING after verifying caller binding."""
        now_ts = _validate_now(now)
        record = self._get_record(task_id)
        self._verify_caller_binding(record, caller_id, binding_mac)
        self._transition(record, TaskState.RUNNING, now_ts)
        return record.state

    def suspend_for_auth(
        self,
        task_id: str,
        caller_id: str,
        *,
        scope: str,
        reason: str,
        ttl_seconds: int,
        now: float | None = None,
        binding_mac: str | None = None,
    ) -> SuspendMetadata:
        """Suspend a RUNNING task into AUTH_REQUIRED with a bounded TTL deadline."""
        return self._suspend(task_id, caller_id, TaskState.AUTH_REQUIRED, scope, reason, ttl_seconds, now, binding_mac)

    def suspend_for_input(
        self,
        task_id: str,
        caller_id: str,
        *,
        scope: str = "user_input",
        reason: str,
        ttl_seconds: int,
        now: float | None = None,
        binding_mac: str | None = None,
    ) -> SuspendMetadata:
        """Suspend a RUNNING task into INPUT_REQUIRED with a bounded TTL deadline."""
        return self._suspend(task_id, caller_id, TaskState.INPUT_REQUIRED, scope, reason, ttl_seconds, now, binding_mac)

    def _suspend(
        self,
        task_id: str,
        caller_id: str,
        target: TaskState,
        scope: str,
        reason: str,
        ttl_seconds: int,
        now: float | None,
        binding_mac: str | None,
    ) -> SuspendMetadata:
        now_ts = _validate_now(now)
        clean_scope = _validate_regex(scope, SCOPE_RE, "scope")
        clean_reason = _validate_reason(reason)
        ttl = _validate_ttl(ttl_seconds)
        record = self._get_record(task_id)
        self._verify_caller_identity(record, caller_id, binding_mac)
        self._transition(record, target, now_ts)
        expires_at = now_ts + float(ttl)
        record.suspend_scope = clean_scope
        record.suspend_reason = clean_reason
        record.suspended_at = now_ts
        record.expires_at = expires_at
        if target == TaskState.AUTH_REQUIRED:
            record.has_grant = False
        return SuspendMetadata(
            task_id=record.task_id,
            state=record.state,
            scope=clean_scope,
            reason=clean_reason,
            suspended_at=now_ts,
            expires_at=expires_at,
            ttl_seconds=ttl,
        )

    def resume_task(
        self,
        task_id: str,
        caller_id: str,
        binding_mac: str,
        *,
        grant_id: str | None = None,
        now: float | None = None,
    ) -> TaskState:
        """Resume a suspended task after verifying caller binding, TTL deadline, and auth grant."""
        now_ts = _validate_now(now)
        record = self._get_record(task_id)
        self._verify_caller_binding(record, caller_id, binding_mac)
        if record.state not in (TaskState.AUTH_REQUIRED, TaskState.INPUT_REQUIRED):
            raise InvalidTransitionError(f"cannot resume task from state {record.state.value}")
        if record.suspended_at is not None and now_ts < record.suspended_at:
            raise TaskStateError("now cannot precede suspended_at")
        if record.expires_at is None or now_ts >= record.expires_at:
            self._transition(record, TaskState.EXPIRED, now_ts)
            record.terminal_reason = "suspend deadline expired"
            raise TaskExpiredError("task suspend deadline expired")
        if record.state == TaskState.AUTH_REQUIRED:
            if not isinstance(grant_id, str) or not GRANT_ID_RE.fullmatch(grant_id):
                raise TaskStateError("non-empty valid grant_id is required to resume from auth_required")
            record.has_grant = True
        elif grant_id is not None and (not isinstance(grant_id, str) or not GRANT_ID_RE.fullmatch(grant_id)):
            raise TaskStateError("grant_id is invalid")
        self._transition(record, TaskState.RUNNING, now_ts)
        record.suspend_scope = record.suspend_reason = None
        record.suspended_at = record.expires_at = None
        return record.state

    def complete_task(self, task_id: str, caller_id: str, binding_mac: str, *, now: float | None = None) -> TaskState:
        """Transition a RUNNING task to COMPLETED."""
        now_ts = _validate_now(now)
        record = self._get_record(task_id)
        self._verify_caller_binding(record, caller_id, binding_mac)
        self._transition(record, TaskState.COMPLETED, now_ts)
        return record.state

    def fail_task(
        self, task_id: str, caller_id: str, binding_mac: str, *, reason: str, now: float | None = None
    ) -> TaskState:
        """Transition a non-terminal task to FAILED."""
        return self._terminate(task_id, caller_id, binding_mac, TaskState.FAILED, reason, now)

    def cancel_task(
        self, task_id: str, caller_id: str, binding_mac: str, *, reason: str = "cancelled", now: float | None = None
    ) -> TaskState:
        """Transition a non-terminal task to CANCELLED."""
        return self._terminate(task_id, caller_id, binding_mac, TaskState.CANCELLED, reason, now)

    def _terminate(
        self, task_id: str, caller_id: str, binding_mac: str, target: TaskState, reason: str, now: float | None
    ) -> TaskState:
        now_ts = _validate_now(now)
        clean_reason = _validate_reason(reason)
        record = self._get_record(task_id)
        self._verify_caller_binding(record, caller_id, binding_mac)
        self._transition(record, target, now_ts)
        record.terminal_reason = clean_reason
        record.expires_at = None
        return record.state

    def snapshot_task(self, task_id: str) -> dict[str, object]:
        """Return a safe JSON-serializable status dict with zero secrets or raw MAC keys."""
        record = self._get_record(task_id)
        return {
            "task_id": record.task_id,
            "caller_id": record.caller_id,
            "state": record.state.value,
            "terminal": record.state in TERMINAL_STATES,
            "created_at": record.created_at,
            "updated_at": record.updated_at,
            "suspend_scope": record.suspend_scope,
            "suspend_reason": record.suspend_reason,
            "suspended_at": record.suspended_at,
            "expires_at": record.expires_at,
            "terminal_reason": record.terminal_reason,
            "has_grant": record.has_grant,
            "transition_count": record.transition_count,
        }
