# SPDX-License-Identifier: Apache-2.0
"""Opt-in read-only threat-hunt grants, clock checks, and atomic shared budgets."""

from __future__ import annotations

import fcntl
import hmac
import math
import os
import re
import secrets
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, replace
from enum import StrEnum
from pathlib import Path, PurePosixPath
from typing import Any

from safo import hunt_policy_cmd as hcmd
from safo import hunt_policy_fs as hfs
from safo.hunt_policy_fs import PolicyStorageError as PolicyStorageError

DEFAULT_TTL_SECONDS, DEFAULT_MAX_TTL_SECONDS, HARD_MAX_TTL_SECONDS = 900, 3600, 3600
DEFAULT_MAX_WINDOW_SECONDS, HARD_MAX_WINDOW_SECONDS, MAX_LIMIT_VALUE = 900, 3600, 10**12

type ClockSample = tuple[int, float]

_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
_FIELD_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SHELL_META_RE = hcmd.SHELL_META_RE
_WILDCARDS = frozenset({".*", ".+", "?", "ALL", "ANY"})


class BudgetExceededError(ValueError):
    """Raised when settled usage exceeds a reservation or session cap."""


class OperationKind(StrEnum):
    SIEM_QUERY = "siem_query"
    EVIDENCE_PRESERVE = "evidence_preserve"
    LEDGER_READ = "ledger_read"
    LEDGER_APPEND = "ledger_append"
    STATUS_READ = "status_read"


def _int_range(value: Any, name: str, *, low: int = 1, high: int = MAX_LIMIT_VALUE) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < low or value > high:
        raise ValueError(f"{name} must be an integer in [{low}, {high}]")
    return value


def _finite_nonneg(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(float(value)) or value < 0:
        raise ValueError(f"{name} must be a finite non-negative number")
    return float(value)


def _match(value: str, pattern: re.Pattern[str], name: str, *, no_dotdot: bool = False) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value) or (no_dotdot and ".." in value):
        raise ValueError(f"invalid {name}")
    return value


def _validate_evidence_root(value: str) -> str:
    if not isinstance(value, str) or not value or _SHELL_META_RE.search(value):
        raise ValueError("invalid evidence_root")
    if value.startswith("/"):
        p = PurePosixPath(value)
        if len(p.parts) < 2 or ".." in p.parts or p.as_posix() != value:
            raise ValueError("invalid evidence_root path")
        return value
    return _match(value, _TOKEN_RE, "evidence_root", no_dotdot=True)


def _not_revoked(_session_id: str) -> bool:
    return False


def _same(got: object, want: str) -> bool:
    return isinstance(got, str) and bool(got) and hmac.compare_digest(got, want)


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    reason_code: str
    detail: str = ""


@dataclass(frozen=True)
class CallerContext:
    principal: str
    executable_path: str
    executable_digest: str
    worker_type: str
    profile_digest: str

    def validate(self) -> None:
        _match(self.principal, _TOKEN_RE, "principal", no_dotdot=True)
        _match(self.worker_type, _TOKEN_RE, "worker_type", no_dotdot=True)
        _match(self.executable_digest, _HEX64_RE, "executable_digest")
        _match(self.profile_digest, _HEX64_RE, "profile_digest")
        p = self.executable_path
        if not isinstance(p, str) or not p.startswith("/") or _SHELL_META_RE.search(p) or ".." in Path(p).parts:
            raise ValueError("invalid executable_path")


@dataclass(frozen=True)
class GrantScope:
    source_aliases: frozenset[str]
    allowed_operations: frozenset[OperationKind]
    profile_digest: str
    evidence_roots: frozenset[str] = frozenset()
    allowed_templates: frozenset[str] = frozenset()
    max_window_seconds: int = DEFAULT_MAX_WINDOW_SECONDS

    def __post_init__(self) -> None:
        ops = self.allowed_operations
        if not self.source_aliases or not ops or not all(isinstance(o, OperationKind) for o in ops):
            raise ValueError("invalid scope")
        _match(self.profile_digest, _HEX64_RE, "profile_digest")
        for item in (*self.source_aliases, *self.allowed_templates):
            _match(item, _TOKEN_RE, "scope_token", no_dotdot=True)
        for root in self.evidence_roots:
            _validate_evidence_root(root)
        _int_range(self.max_window_seconds, "max_window_seconds", high=HARD_MAX_WINDOW_SECONDS)


@dataclass(frozen=True)
class HuntGrant:
    session_id: str
    caller: CallerContext
    scope: GrantScope
    created_at: int
    expires_at: int
    monotonic_anchor: float
    revoked: bool = False
    revoked_at: int | None = None

    def __post_init__(self) -> None:
        _match(self.session_id, _TOKEN_RE, "session_id", no_dotdot=True)
        self.caller.validate()
        if not hmac.compare_digest(self.caller.profile_digest, self.scope.profile_digest):
            raise ValueError("caller profile_digest must match scope profile_digest")
        _int_range(self.created_at, "created_at")
        _int_range(self.expires_at, "expires_at")
        _int_range(self.expires_at - self.created_at, "ttl_seconds", high=HARD_MAX_TTL_SECONDS)
        _finite_nonneg(self.monotonic_anchor, "monotonic_anchor")
        if self.revoked_at is not None:
            _int_range(self.revoked_at, "revoked_at")

    @classmethod
    def issue(
        cls,
        caller: CallerContext,
        scope: GrantScope,
        *,
        opt_in: bool = False,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
        max_ttl_seconds: int = DEFAULT_MAX_TTL_SECONDS,
        session_id: str | None = None,
        now: ClockSample | None = None,
    ) -> HuntGrant:
        if opt_in is not True:
            raise ValueError("explicit opt_in=True is required")
        utc, mono = (int(time.time()), time.monotonic()) if now is None else now
        c, a = _int_range(utc, "now_utc"), _finite_nonneg(mono, "now_mono")
        mttl = _int_range(max_ttl_seconds, "max_ttl_seconds", high=HARD_MAX_TTL_SECONDS)
        ttl = _int_range(ttl_seconds, "ttl_seconds", high=mttl)
        return cls(session_id or f"hunt-{secrets.token_hex(16)}", caller, scope, c, c + ttl, a)

    def revoke(self, now_utc: int | None = None) -> HuntGrant:
        ts = int(time.time()) if now_utc is None else _int_range(now_utc, "now_utc")
        return replace(self, revoked=True, revoked_at=ts)


@dataclass(frozen=True)
class BudgetLimits:
    max_queries: int = 20
    max_total_hits: int = 10_000
    max_total_bytes: int = 20 * 1024 * 1024
    max_total_cost: int = 2_000
    max_concurrent_reads: int = 1
    max_window_seconds: int = DEFAULT_MAX_WINDOW_SECONDS
    max_query_hits: int = 500
    max_query_bytes: int = 2 * 1024 * 1024
    max_query_elapsed_seconds: int = 30
    max_query_cost: int = 100

    def __post_init__(self) -> None:
        for k, v in self.__dict__.items():
            _int_range(v, k, high=HARD_MAX_WINDOW_SECONDS if k == "max_window_seconds" else MAX_LIMIT_VALUE)


@dataclass(frozen=True)
class QueryRequest:
    source_alias: str
    template_id: str
    start_utc: int | None
    end_utc: int | None
    predicates: Mapping[str, str]
    hits: int = 500
    bytes_limit: int = 2 * 1024 * 1024
    elapsed_seconds: int = 30
    cost: int = 1


@dataclass(frozen=True)
class BudgetReservation:
    reservation_id: str
    session_id: str
    hits: int
    bytes_limit: int
    cost: int


def _check_grant_time(grant: HuntGrant, now: ClockSample | None) -> PolicyDecision | None:
    if grant.revoked:
        return PolicyDecision(False, "grant_revoked")
    try:
        u, m = (int(time.time()), time.monotonic()) if now is None else now
        utc, mono = _int_range(u, "now_utc"), _finite_nonneg(m, "now_mono")
    except (TypeError, ValueError):
        return PolicyDecision(False, "clock_invalid")
    if utc < grant.created_at or mono < grant.monotonic_anchor:
        return PolicyDecision(False, "clock_rollback")
    expired = utc >= grant.expires_at or (mono - grant.monotonic_anchor) >= (grant.expires_at - grant.created_at)
    return PolicyDecision(False, "grant_expired") if expired else None


def authorize_operation(
    grant: HuntGrant,
    caller: CallerContext,
    operation: object,
    *,
    revocation_checker: Callable[[str], bool],
    source_alias: str | None = None,
    template_id: str | None = None,
    evidence_root: str | None = None,
    command_args: Sequence[str] | None = None,
    now: ClockSample | None = None,
) -> PolicyDecision:
    if not callable(revocation_checker):
        return PolicyDecision(False, "revocation_check_required")
    try:
        if revocation_checker(grant.session_id):
            return PolicyDecision(False, "grant_revoked")
    except Exception:
        return PolicyDecision(False, "revocation_check_failed")
    if (err := _check_grant_time(grant, now)) is not None:
        return err
    exp, sc = grant.caller, grant.scope
    if not _same(caller.principal, exp.principal):
        return PolicyDecision(False, "principal_mismatch")
    if not _same(caller.worker_type, exp.worker_type):
        return PolicyDecision(False, "worker_mismatch")
    if caller.executable_path != exp.executable_path or not _same(caller.executable_digest, exp.executable_digest):
        return PolicyDecision(False, "executable_mismatch")
    if not _same(caller.profile_digest, sc.profile_digest):
        return PolicyDecision(False, "profile_mismatch")
    if not isinstance(operation, OperationKind) or operation not in sc.allowed_operations:
        return PolicyDecision(False, "operation_denied")
    if command_args is not None and (cmd_code := hcmd.check_command_args(command_args, sc.evidence_roots)) is not None:
        return PolicyDecision(False, cmd_code)
    is_q, is_p = operation == OperationKind.SIEM_QUERY, operation == OperationKind.EVIDENCE_PRESERVE
    for req_flag, val, allow, code in (
        (is_q, source_alias, sc.source_aliases, "scope_denied"),
        (is_q, template_id, sc.allowed_templates, "template_denied"),
        (is_p, evidence_root, sc.evidence_roots, "evidence_root_denied"),
    ):
        if (req_flag and not val) or (val is not None and val not in allow):
            return PolicyDecision(False, code)
    return PolicyDecision(True, "ok")


def validate_query_request(req: QueryRequest, lim: BudgetLimits, scope: GrantScope) -> PolicyDecision:
    if req.source_alias not in scope.source_aliases:
        return PolicyDecision(False, "scope_denied")
    if req.template_id not in scope.allowed_templates:
        return PolicyDecision(False, "template_denied")
    try:
        s, e = _int_range(req.start_utc, "start_utc"), _int_range(req.end_utc, "end_utc")
        _int_range(e - s, "span")
    except ValueError:
        return PolicyDecision(False, "missing_time_bounds")
    if (e - s) > min(lim.max_window_seconds, scope.max_window_seconds):
        return PolicyDecision(False, "window_exceeded")
    if not req.predicates:
        return PolicyDecision(False, "unselective_query")
    for k, v in req.predicates.items():
        if not isinstance(k, str) or not _FIELD_RE.fullmatch(k) or not isinstance(v, str):
            return PolicyDecision(False, "unselective_query")
        if not v.strip() or _SHELL_META_RE.search(v) or any(c in v for c in "*%?") or v.strip().upper() in _WILDCARDS:
            return PolicyDecision(False, "unselective_query")
    vals = (req.hits, req.bytes_limit, req.elapsed_seconds, req.cost)
    caps = (lim.max_query_hits, lim.max_query_bytes, lim.max_query_elapsed_seconds, lim.max_query_cost)
    for label, val, cap in zip(("hits", "bytes", "elapsed_seconds", "cost"), vals, caps, strict=True):
        try:
            n = _int_range(val, label)
        except ValueError:
            return PolicyDecision(False, "limit_invalid", label)
        if n > cap:
            return PolicyDecision(False, "per_query_limit_exceeded", label)
    return PolicyDecision(True, "ok")


class BudgetTracker:
    """File-locked atomic shared session and per-source budget tracker."""

    def __init__(
        self,
        state_dir: Path,
        limits: BudgetLimits,
        *,
        source_limits: BudgetLimits | None = None,
        max_active_sessions: int = hfs.MAX_ACTIVE_SESSIONS,
        max_state_bytes: int = hfs.MAX_STATE_BYTES,
    ) -> None:
        self.state_dir, self.limits, self.source_limits = state_dir, limits, source_limits or limits
        self.max_active_sessions = _int_range(max_active_sessions, "max_active_sessions", high=hfs.MAX_ACTIVE_SESSIONS)
        self.max_state_bytes = _int_range(max_state_bytes, "max_state_bytes", high=hfs.MAX_STATE_BYTES)
        dir_fd, ident = hfs.open_private_dir(state_dir)
        os.close(dir_fd)
        self._dir_identity: tuple[int, int] = ident

    @contextmanager
    def _locked_dir(self) -> Iterator[int]:
        dir_fd, _ = hfs.open_private_dir(self.state_dir, self._dir_identity)
        lock_fd = -1
        flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW
        try:
            lock_fd = os.open("budget.lock", flags, hfs.FILE_MODE, dir_fd=dir_fd)
            hfs.owner_only_file(lock_fd)
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            yield dir_fd
        finally:
            if lock_fd >= 0:
                os.close(lock_fd)
            os.close(dir_fd)

    def _load_store(self, dir_fd: int) -> dict[str, Any]:
        return hfs.load_or_migrate_store(dir_fd, max_bytes=self.max_state_bytes)

    def _save_store(self, dir_fd: int, store: dict[str, Any], *, headroom: bool = False) -> None:
        cap = self.max_state_bytes + (hfs.REVOCATION_HEADROOM_BYTES if headroom else 0)
        hfs.save_json_atomic(dir_fd, hfs.STATE_FILE, store, max_bytes=cap)

    def _get_session(self, store: dict[str, Any], session_id: str, now_utc: int | None = None) -> dict[str, Any]:
        _match(session_id, _TOKEN_RE, "session_id", no_dotdot=True)
        sessions: dict[str, Any] = store["sessions"]
        s: dict[str, Any] = sessions.setdefault(session_id, hfs.default_session_state(session_id, now_utc))
        return s

    def _get_source(self, store: dict[str, Any], source_alias: str) -> dict[str, Any]:
        _match(source_alias, _TOKEN_RE, "source_alias", no_dotdot=True)
        sources: dict[str, Any] = store["sources"]
        src_s: dict[str, Any] = sources.setdefault(source_alias, hfs.default_source_state(source_alias))
        return src_s

    def _release_remaining_sources(self, store: dict[str, Any], s: dict[str, Any]) -> None:
        for res in s["reservations"].values():
            if isinstance(src := res.get("source_alias"), str):
                src_s = self._get_source(store, src)
                src_s["in_flight"] = max(0, src_s["in_flight"] - 1)

    def is_revoked(self, session_id: str) -> bool:
        with self._locked_dir() as dir_fd:
            return bool(self._get_session(self._load_store(dir_fd), session_id)["revoked"])

    def authorize_operation(self, grant: HuntGrant, caller: CallerContext, op: object, **kw: Any) -> PolicyDecision:
        return authorize_operation(grant, caller, op, revocation_checker=self.is_revoked, **kw)

    def reserve(
        self, grant: HuntGrant, caller: CallerContext, r: QueryRequest, now: ClockSample | None = None
    ) -> tuple[PolicyDecision, BudgetReservation | None]:
        lim, slim = self.limits, self.source_limits
        src, tmpl, q, rc = r.source_alias, r.template_id, OperationKind.SIEM_QUERY, _not_revoked
        with self._locked_dir() as dir_fd:
            store = self._load_store(dir_fd)
            now_utc = (
                int(time.time()) if now is None or isinstance(now[0], bool) or not isinstance(now[0], int) else now[0]
            )
            hfs.prune_expired_sessions(store, now_utc)
            active_sessions = sum(1 for item in store["sessions"].values() if not item["revoked"])
            if grant.session_id not in store["sessions"] and active_sessions >= self.max_active_sessions:
                return PolicyDecision(False, "session_capacity_exhausted"), None
            s = self._get_session(store, grant.session_id, now_utc)
            if s["revoked"]:
                return PolicyDecision(False, "grant_revoked"), None
            d = authorize_operation(
                grant, caller, q, revocation_checker=rc, source_alias=src, template_id=tmpl, now=now
            )
            if not d.allowed:
                return d, None
            if not (valid := validate_query_request(r, lim, grant.scope)).allowed:
                return valid, None
            src_s = self._get_source(store, src)
            adds = (1, r.hits, r.bytes_limit, r.cost)
            if s["in_flight"] >= lim.max_concurrent_reads:
                return PolicyDecision(False, "concurrency_exhausted"), None
            if src_s["in_flight"] >= slim.max_concurrent_reads:
                return PolicyDecision(False, "source_concurrency_exhausted"), None
            caps = (lim.max_queries, lim.max_total_hits, lim.max_total_bytes, lim.max_total_cost)
            if any(s[k] + a > c for k, a, c in zip(hfs.COUNTERS[:4], adds, caps, strict=True)):
                return PolicyDecision(False, "budget_exhausted"), None
            scaps = (slim.max_queries, slim.max_total_hits, slim.max_total_bytes, slim.max_total_cost)
            if any(src_s[k] + a > c for k, a, c in zip(hfs.COUNTERS[:4], adds, scaps, strict=True)):
                return PolicyDecision(False, "source_budget_exhausted"), None
            rid = f"res-{secrets.token_hex(12)}"
            for k, a in zip(hfs.COUNTERS[:4], adds, strict=True):
                s[k] += a
                src_s[k] += a
            s["in_flight"], src_s["in_flight"], s["updated_at_utc"] = (
                s["in_flight"] + 1,
                src_s["in_flight"] + 1,
                now_utc,
            )
            s["reservations"][rid] = {"hits": r.hits, "bytes": r.bytes_limit, "cost": r.cost, "source_alias": src}
            self._save_store(dir_fd, store)
            return PolicyDecision(True, "ok"), BudgetReservation(rid, grant.session_id, r.hits, r.bytes_limit, r.cost)

    def check_in_flight(self, grant: HuntGrant, res_id: str, now: ClockSample | None = None) -> PolicyDecision:
        with self._locked_dir() as dir_fd:
            s = self._get_session(self._load_store(dir_fd), grant.session_id)
            if s["revoked"]:
                return PolicyDecision(False, "grant_revoked")
            err, ok = _check_grant_time(grant, now), res_id in s["reservations"]
            return err if err is not None else PolicyDecision(ok, "ok" if ok else "reservation_inactive")

    def settle(self, session_id: str, res_id: str, actual: Mapping[str, int] | None = None) -> None:
        if actual and not set(actual).issubset(hfs.RES_METRIC_KEYS):
            raise ValueError("unknown settlement field")
        parsed = {k: _int_range(v, f"actual_{k}", low=0) for k, v in (actual or {}).items()}
        lim = self.limits
        caps = {"hits": lim.max_total_hits, "bytes": lim.max_total_bytes, "cost": lim.max_total_cost}
        with self._locked_dir() as dir_fd:
            store = self._load_store(dir_fd)
            s = self._get_session(store, session_id)
            if (res := s["reservations"].pop(res_id, None)) is None:
                return
            src = res.get("source_alias")
            src_s = self._get_source(store, src) if isinstance(src, str) else None
            exceeded = False
            for k, val in parsed.items():
                new_total = s[f"{k}_used"] - res[k] + val
                exceeded = exceeded or val > res[k] or new_total > caps[k]
                s[f"{k}_used"] = max(0, new_total)
                if src_s is not None:
                    src_s[f"{k}_used"] = max(0, src_s[f"{k}_used"] - res[k] + val)
            if src_s is not None:
                src_s["in_flight"] = max(0, src_s["in_flight"] - 1)
            if exceeded:
                ts = int(time.time())
                self._release_remaining_sources(store, s)
                s.update(revoked=True, revoked_at=ts, updated_at_utc=ts, in_flight=0, reservations={})
                self._save_store(dir_fd, store, headroom=True)
                raise BudgetExceededError("actual usage exceeded reserved or configured session cap")
            s["in_flight"], s["updated_at_utc"] = len(s["reservations"]), int(time.time())
            self._save_store(dir_fd, store, headroom=True)

    def revoke(self, session_id: str, now_utc: int | None = None) -> None:
        ts = int(time.time()) if now_utc is None else _int_range(now_utc, "now_utc")
        with self._locked_dir() as dir_fd:
            store = self._load_store(dir_fd)
            s = self._get_session(store, session_id, ts)
            self._release_remaining_sources(store, s)
            s.update(revoked=True, revoked_at=ts, updated_at_utc=ts, in_flight=0, reservations={})
            self._save_store(dir_fd, store, headroom=True)

    def snapshot(self, session_id: str) -> dict[str, Any]:
        with self._locked_dir() as dir_fd:
            return dict(self._get_session(self._load_store(dir_fd), session_id))

    def source_snapshot(self, source_alias: str) -> dict[str, Any]:
        with self._locked_dir() as dir_fd:
            return dict(self._get_source(self._load_store(dir_fd), source_alias))
