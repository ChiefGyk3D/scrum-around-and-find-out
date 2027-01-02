# SPDX-License-Identifier: Apache-2.0
"""Caller-bound A2A-style task state machine with bounded suspend/resume.

Trust boundary: `TaskCoordinator` and `AuthGrantAuthority` run exclusively inside the trusted
coordinator/broker process. Workers are out-of-process callers that only receive serialized
`TaskBinding` values over an IPC/API boundary and never hold an in-process Python reference to
`TaskCoordinator` or `AuthGrantAuthority`.

Every task binds `(task_id, caller_id, nonce, binding_mac)` using HMAC-SHA256 over a
per-coordinator secret key (`secrets.token_bytes(32)`, never logged or serialized into
snapshots) so an out-of-process worker cannot hijack, suspend, inspect, or resume another
worker's task ID as a bearer token. AUTH_REQUIRED grants are issued only through
`AuthGrantAuthority`, whose token preimage is never stored on `TaskCoordinator`.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import re
import secrets
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import StrEnum

from safo.errors import SafoError

MAX_SUSPEND_TTL = 3600  # 1 hour upper bound on suspended tasks
MAX_ACTIVE_TASKS = 1024
MAX_TERMINAL_HISTORY = 1024
MAX_TASKS_PER_CALLER = 128
MAX_REASON_LEN = 256

TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
CALLER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
SCOPE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
GRANT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_MAC_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_MAC_DOMAIN = "safo-task-binding-v2"
_GRANT_DOMAIN = "safo-auth-grant-v2"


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
class _GrantRecord:
    grant_digest: str
    scope: str
    expires_at: float


@dataclass
class _TaskRecord:
    task_id: str
    caller_id: str
    nonce: str
    state: TaskState
    created_at: float
    updated_at: float
    suspend_scope: str | None = None
    suspend_reason: str | None = None
    suspended_at: float | None = None
    expires_at: float | None = None
    terminal_reason: str | None = None
    pending_grant: _GrantRecord | None = None
    has_grant: bool = False
    transition_count: int = 0


def _validate_positive_int(value: int, label: str, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= maximum:
        raise TaskStateError(f"{label} must be an integer between 1 and {maximum}")
    return value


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


class AuthGrantAuthority:
    """Independent capability held only by the approval broker or owner path, never by workers."""

    def __init__(self, coordinator: TaskCoordinator, approver_token: str) -> None:
        self._coordinator = coordinator
        self._approver_token = approver_token

    def __repr__(self) -> str:
        return "AuthGrantAuthority(<redacted>)"

    def issue_grant(self, task_id: str, *, scope: str, ttl_seconds: int | None = None) -> str:
        """Issue a single-use auth grant for a suspended AUTH_REQUIRED task."""
        return self._coordinator._issue_auth_grant(
            task_id, scope=scope, approver_token=self._approver_token, ttl_seconds=ttl_seconds
        )


class TaskCoordinator:
    """In-memory caller-bound task state machine with per-coordinator HMAC key and trusted clock."""

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.monotonic,
        max_active_tasks: int = MAX_ACTIVE_TASKS,
        max_terminal_history: int = MAX_TERMINAL_HISTORY,
        max_tasks_per_caller: int = MAX_TASKS_PER_CALLER,
        _approver_token_hash: str | None = None,
    ) -> None:
        self._mac_key: bytes = secrets.token_bytes(32)
        self._lock = threading.RLock()
        self._approver_token_hash: str = (
            _approver_token_hash
            if _approver_token_hash is not None
            else hashlib.sha256(secrets.token_bytes(32)).hexdigest()
        )
        self._clock = clock
        self._high_water_ts: float = 0.0
        self._max_active_tasks = _validate_positive_int(max_active_tasks, "max_active_tasks", 65_536)
        self._max_terminal_history = _validate_positive_int(max_terminal_history, "max_terminal_history", 65_536)
        self._max_tasks_per_caller = _validate_positive_int(max_tasks_per_caller, "max_tasks_per_caller", 65_536)
        self._active: dict[str, _TaskRecord] = {}
        self._terminal: OrderedDict[str, _TaskRecord] = OrderedDict()

    @classmethod
    def create_with_authority(
        cls,
        *,
        clock: Callable[[], float] = time.monotonic,
        max_active_tasks: int = MAX_ACTIVE_TASKS,
        max_terminal_history: int = MAX_TERMINAL_HISTORY,
        max_tasks_per_caller: int = MAX_TASKS_PER_CALLER,
    ) -> tuple[TaskCoordinator, AuthGrantAuthority]:
        """Construct a coordinator paired with an independent `AuthGrantAuthority`.

        Only the SHA-256 digest of the approver token is stored on `TaskCoordinator`; the
        preimage lives exclusively inside `AuthGrantAuthority`, which is never given to workers.
        """
        token = secrets.token_hex(32)
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        coord = cls(
            clock=clock,
            max_active_tasks=max_active_tasks,
            max_terminal_history=max_terminal_history,
            max_tasks_per_caller=max_tasks_per_caller,
            _approver_token_hash=token_hash,
        )
        return coord, AuthGrantAuthority(coord, token)

    def __repr__(self) -> str:
        with self._lock:
            return f"TaskCoordinator(active={len(self._active)}, terminal={len(self._terminal)})"

    def _now(self) -> float:
        raw = self._clock()
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(raw) or raw < 0:
            raise TaskStateError("coordinator clock returned an invalid timestamp")
        ts = float(raw)
        if ts < self._high_water_ts:
            raise TaskStateError("coordinator clock regressed")
        self._high_water_ts = ts
        return ts

    def _hmac(self, domain: str, *parts: str) -> str:
        payload = "\x00".join((domain, *parts)).encode()
        return hmac.new(self._mac_key, payload, hashlib.sha256).hexdigest()

    def _get_record(self, task_id: str) -> _TaskRecord:
        _validate_regex(task_id, TASK_ID_RE, "task_id")
        record = self._active.get(task_id) or self._terminal.get(task_id)
        if record is None:
            raise TaskNotFoundError("unknown task_id")
        return record

    def _verify_caller_binding(self, record: _TaskRecord, caller_id: str, binding_mac: str) -> None:
        _validate_regex(caller_id, CALLER_ID_RE, "caller_id", CallerBindingError)
        if not isinstance(binding_mac, str) or not _MAC_HEX_RE.fullmatch(binding_mac):
            raise CallerBindingError("caller binding verification failed")
        expected = self._hmac(_MAC_DOMAIN, record.task_id, record.caller_id, record.nonce)
        if not (hmac.compare_digest(record.caller_id, caller_id) and hmac.compare_digest(expected, binding_mac)):
            raise CallerBindingError("caller binding verification failed")

    def _transition(self, record: _TaskRecord, target: TaskState, now_ts: float) -> None:
        if target not in LEGAL_TRANSITIONS.get(record.state, frozenset()):
            raise InvalidTransitionError(f"cannot transition task from {record.state.value} to {target.value}")
        record.state = target
        record.updated_at = now_ts
        record.transition_count += 1
        if target in TERMINAL_STATES:
            self._active.pop(record.task_id, None)
            record.pending_grant = None
            record.expires_at = None
            self._terminal[record.task_id] = record
            while len(self._terminal) > self._max_terminal_history:
                self._terminal.popitem(last=False)

    def _expire_if_overdue(self, record: _TaskRecord, now_ts: float) -> bool:
        if record.state in (TaskState.AUTH_REQUIRED, TaskState.INPUT_REQUIRED) and (
            record.expires_at is None or now_ts >= record.expires_at
        ):
            record.terminal_reason = "suspend deadline expired"
            self._transition(record, TaskState.EXPIRED, now_ts)
            return True
        return False

    def sweep_expired(self) -> int:
        """Transition all overdue suspended tasks to EXPIRED and return the count."""
        with self._lock:
            now_ts = self._now()
            return sum(1 for rec in list(self._active.values()) if self._expire_if_overdue(rec, now_ts))

    def create_task(self, caller_id: str, *, task_id: str | None = None) -> TaskBinding:
        """Create a new task in PENDING state bound to `(task_id, caller_id, nonce)`."""
        with self._lock:
            _validate_regex(caller_id, CALLER_ID_RE, "caller_id", CallerBindingError)
            now_ts = self._now()
            for rec in list(self._active.values()):
                self._expire_if_overdue(rec, now_ts)
            if len(self._active) >= self._max_active_tasks:
                raise TaskStateError(f"coordinator active task limit reached ({self._max_active_tasks})")
            if sum(1 for rec in self._active.values() if rec.caller_id == caller_id) >= self._max_tasks_per_caller:
                raise TaskStateError(f"caller active task limit reached ({self._max_tasks_per_caller})")
            if task_id is None:
                resolved_id = f"task-{secrets.token_hex(16)}"
            else:
                resolved_id = _validate_regex(task_id, TASK_ID_RE, "task_id")
                if resolved_id in self._active or resolved_id in self._terminal:
                    raise TaskStateError("task_id already exists")
            nonce = secrets.token_hex(16)
            self._active[resolved_id] = _TaskRecord(
                task_id=resolved_id,
                caller_id=caller_id,
                nonce=nonce,
                state=TaskState.PENDING,
                created_at=now_ts,
                updated_at=now_ts,
            )
            return TaskBinding(
                task_id=resolved_id,
                caller_id=caller_id,
                binding_mac=self._hmac(_MAC_DOMAIN, resolved_id, caller_id, nonce),
            )

    def start_task(self, task_id: str, caller_id: str, binding_mac: str) -> TaskState:
        """Transition a PENDING task to RUNNING after verifying caller binding."""
        with self._lock:
            now_ts = self._now()
            record = self._get_record(task_id)
            self._verify_caller_binding(record, caller_id, binding_mac)
            self._transition(record, TaskState.RUNNING, now_ts)
            return record.state

    def suspend_for_auth(
        self, task_id: str, caller_id: str, binding_mac: str, *, scope: str, reason: str, ttl_seconds: int
    ) -> SuspendMetadata:
        """Suspend a RUNNING task into AUTH_REQUIRED with a bounded TTL deadline."""
        return self._suspend(task_id, caller_id, binding_mac, TaskState.AUTH_REQUIRED, scope, reason, ttl_seconds)

    def suspend_for_input(
        self,
        task_id: str,
        caller_id: str,
        binding_mac: str,
        *,
        scope: str = "user_input",
        reason: str,
        ttl_seconds: int,
    ) -> SuspendMetadata:
        """Suspend a RUNNING task into INPUT_REQUIRED with a bounded TTL deadline."""
        return self._suspend(task_id, caller_id, binding_mac, TaskState.INPUT_REQUIRED, scope, reason, ttl_seconds)

    def _suspend(
        self,
        task_id: str,
        caller_id: str,
        binding_mac: str,
        target: TaskState,
        scope: str,
        reason: str,
        ttl_seconds: int,
    ) -> SuspendMetadata:
        with self._lock:
            now_ts = self._now()
            clean_scope = _validate_regex(scope, SCOPE_RE, "scope")
            clean_reason = _validate_reason(reason)
            ttl = _validate_positive_int(ttl_seconds, "ttl_seconds", MAX_SUSPEND_TTL)
            record = self._get_record(task_id)
            self._verify_caller_binding(record, caller_id, binding_mac)
            self._transition(record, target, now_ts)
            expires_at = now_ts + float(ttl)
            record.suspend_scope, record.suspend_reason = clean_scope, clean_reason
            record.suspended_at, record.expires_at = now_ts, expires_at
            if target == TaskState.AUTH_REQUIRED:
                record.has_grant, record.pending_grant = False, None
            return SuspendMetadata(record.task_id, record.state, clean_scope, clean_reason, now_ts, expires_at, ttl)

    def _issue_auth_grant(
        self, task_id: str, *, scope: str, approver_token: str, ttl_seconds: int | None = None
    ) -> str:
        """Register a single-use grant bound to `(task_id, caller_id, nonce, scope)`."""
        with self._lock:
            if not isinstance(approver_token, str) or not approver_token:
                raise CallerBindingError("approver authorization failed")
            candidate_hash = hashlib.sha256(approver_token.encode()).hexdigest()
            if not hmac.compare_digest(self._approver_token_hash, candidate_hash):
                raise CallerBindingError("approver authorization failed")
            now_ts = self._now()
            clean_scope = _validate_regex(scope, SCOPE_RE, "scope")
            record = self._get_record(task_id)
            if self._expire_if_overdue(record, now_ts):
                raise TaskExpiredError("task suspend deadline expired")
            if record.state != TaskState.AUTH_REQUIRED:
                raise InvalidTransitionError("auth grant can only be issued for an auth_required task")
            if record.suspend_scope != clean_scope:
                raise TaskStateError("grant scope does not match suspended task scope")
            if record.expires_at is None:
                raise TaskStateError("suspended task has no expiration")
            grant_expires = record.expires_at
            if ttl_seconds is not None:
                ttl_val = _validate_positive_int(ttl_seconds, "ttl_seconds", MAX_SUSPEND_TTL)
                grant_expires = min(grant_expires, now_ts + float(ttl_val))
            grant_id = f"grant-{secrets.token_hex(16)}"
            digest = self._hmac(_GRANT_DOMAIN, record.task_id, record.caller_id, record.nonce, clean_scope, grant_id)
            record.pending_grant = _GrantRecord(grant_digest=digest, scope=clean_scope, expires_at=grant_expires)
            return grant_id

    def resume_task(self, task_id: str, caller_id: str, binding_mac: str, *, grant_id: str | None = None) -> TaskState:
        """Resume a suspended task after verifying caller binding, TTL deadline, and issued auth grant."""
        with self._lock:
            now_ts = self._now()
            record = self._get_record(task_id)
            self._verify_caller_binding(record, caller_id, binding_mac)
            if record.state not in (TaskState.AUTH_REQUIRED, TaskState.INPUT_REQUIRED):
                raise InvalidTransitionError(f"cannot resume task from state {record.state.value}")
            if self._expire_if_overdue(record, now_ts):
                raise TaskExpiredError("task suspend deadline expired")
            if record.state == TaskState.AUTH_REQUIRED:
                if not isinstance(grant_id, str) or not GRANT_ID_RE.fullmatch(grant_id):
                    raise TaskStateError("non-empty valid grant_id is required to resume from auth_required")
                grant = record.pending_grant
                if grant is None or record.suspend_scope is None or now_ts >= grant.expires_at:
                    raise TaskStateError("no active authorized grant for this task")
                candidate = self._hmac(
                    _GRANT_DOMAIN, record.task_id, record.caller_id, record.nonce, record.suspend_scope, grant_id
                )
                if not hmac.compare_digest(grant.grant_digest, candidate):
                    raise TaskStateError("grant_id verification failed")
                record.pending_grant = None
                record.has_grant = True
            elif grant_id is not None:
                raise TaskStateError("grant_id is only accepted when resuming from auth_required")
            self._transition(record, TaskState.RUNNING, now_ts)
            record.suspend_scope = record.suspend_reason = None
            record.suspended_at = record.expires_at = None
            return record.state

    def complete_task(self, task_id: str, caller_id: str, binding_mac: str) -> TaskState:
        """Transition a RUNNING task to COMPLETED."""
        with self._lock:
            now_ts = self._now()
            record = self._get_record(task_id)
            self._verify_caller_binding(record, caller_id, binding_mac)
            self._transition(record, TaskState.COMPLETED, now_ts)
            return record.state

    def fail_task(self, task_id: str, caller_id: str, binding_mac: str, *, reason: str) -> TaskState:
        """Transition a non-terminal task to FAILED."""
        return self._terminate(task_id, caller_id, binding_mac, TaskState.FAILED, reason)

    def cancel_task(self, task_id: str, caller_id: str, binding_mac: str, *, reason: str = "cancelled") -> TaskState:
        """Transition a non-terminal task to CANCELLED."""
        return self._terminate(task_id, caller_id, binding_mac, TaskState.CANCELLED, reason)

    def _terminate(self, task_id: str, caller_id: str, binding_mac: str, target: TaskState, reason: str) -> TaskState:
        with self._lock:
            now_ts = self._now()
            clean_reason = _validate_reason(reason)
            record = self._get_record(task_id)
            self._verify_caller_binding(record, caller_id, binding_mac)
            if self._expire_if_overdue(record, now_ts):
                raise TaskExpiredError("task suspend deadline expired")
            self._transition(record, target, now_ts)
            record.terminal_reason = clean_reason
            return record.state

    def snapshot_task(self, task_id: str, caller_id: str, binding_mac: str) -> dict[str, object]:
        """Return a caller-verified, JSON-serializable status dict with zero secrets or raw MAC keys."""
        with self._lock:
            now_ts = self._now()
            record = self._get_record(task_id)
            self._verify_caller_binding(record, caller_id, binding_mac)
            self._expire_if_overdue(record, now_ts)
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
