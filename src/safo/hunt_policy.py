# SPDX-License-Identifier: Apache-2.0
"""Opt-in read-only threat-hunt grants, clock checks, and atomic shared budgets."""

from __future__ import annotations

import errno
import fcntl
import hmac
import json
import math
import os
import re
import secrets
import stat
import time
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, replace
from enum import StrEnum
from pathlib import Path
from typing import Any

from safo import bounded

DEFAULT_TTL_SECONDS, DEFAULT_MAX_TTL_SECONDS, HARD_MAX_TTL_SECONDS = 900, 3600, 14400
DEFAULT_MAX_WINDOW_SECONDS, HARD_MAX_WINDOW_SECONDS, MAX_LIMIT_VALUE = 900, 3600, 10**12

type ClockSample = tuple[int, float]

_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
_FIELD_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SHELL_META_RE = re.compile(r"[;|&`$()<>\r\n\x00]")
_FORBIDDEN_VERB_RE = re.compile(
    r"^(?:rm|mv|cp|chmod|chown|chgrp|dd|tee|truncate|iptables|nft|ufw|firewall-cmd|"
    r"systemctl|service|kill|pkill|killall|sh|bash|zsh|dash|python3?|perl|ruby|awk|sed|curl|wget)$"
)
_COUNTERS = ("queries_used", "hits_used", "bytes_used", "cost_used", "in_flight")
_WILDCARDS = frozenset({".*", ".+", "?", "ALL", "ANY"})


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
    profile_digest: str | None = None

    def validate(self) -> None:
        _match(self.principal, _TOKEN_RE, "principal", no_dotdot=True)
        _match(self.worker_type, _TOKEN_RE, "worker_type", no_dotdot=True)
        _match(self.executable_digest, _HEX64_RE, "executable_digest")
        p = self.executable_path
        if not isinstance(p, str) or not p.startswith("/") or _SHELL_META_RE.search(p) or ".." in Path(p).parts:
            raise ValueError("invalid executable_path")
        if self.profile_digest is not None:
            _match(self.profile_digest, _HEX64_RE, "profile_digest")


@dataclass(frozen=True)
class GrantScope:
    source_aliases: frozenset[str]
    allowed_operations: frozenset[OperationKind]
    profile_digest: str
    evidence_roots: frozenset[str] = frozenset()
    allowed_templates: frozenset[str] = frozenset()
    max_window_seconds: int = DEFAULT_MAX_WINDOW_SECONDS

    def __post_init__(self) -> None:
        if not self.source_aliases or not self.allowed_operations:
            raise ValueError("empty scope")
        if not all(isinstance(o, OperationKind) for o in self.allowed_operations):
            raise ValueError("invalid allowed_operations")
        _match(self.profile_digest, _HEX64_RE, "profile_digest")
        for item in (*self.source_aliases, *self.evidence_roots, *self.allowed_templates):
            _match(item, _TOKEN_RE, "scope_token", no_dotdot=True)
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
    if utc >= grant.expires_at or (mono - grant.monotonic_anchor) >= (grant.expires_at - grant.created_at):
        return PolicyDecision(False, "grant_expired")
    return None


def authorize_operation(
    grant: HuntGrant,
    caller: CallerContext,
    operation: object,
    *,
    source_alias: str | None = None,
    template_id: str | None = None,
    command_args: Sequence[str] | None = None,
    now: ClockSample | None = None,
) -> PolicyDecision:
    if (err := _check_grant_time(grant, now)) is not None:
        return err
    exp = grant.caller
    if not hmac.compare_digest(caller.principal, exp.principal):
        return PolicyDecision(False, "principal_mismatch")
    if not hmac.compare_digest(caller.worker_type, exp.worker_type):
        return PolicyDecision(False, "worker_mismatch")
    ep, ed = caller.executable_path, caller.executable_digest
    if ep != exp.executable_path or not hmac.compare_digest(ed, exp.executable_digest):
        return PolicyDecision(False, "executable_mismatch")
    if caller.profile_digest is not None and not hmac.compare_digest(caller.profile_digest, grant.scope.profile_digest):
        return PolicyDecision(False, "profile_mismatch")
    if not isinstance(operation, OperationKind) or operation not in grant.scope.allowed_operations:
        return PolicyDecision(False, "operation_denied")
    for arg in command_args or ():
        if not isinstance(arg, str) or _SHELL_META_RE.search(arg):
            return PolicyDecision(False, "shell_metachar_denied")
        if _FORBIDDEN_VERB_RE.fullmatch(Path(arg).name):
            return PolicyDecision(False, "mutation_command_denied")
    bad_src = source_alias is not None and source_alias not in grant.scope.source_aliases
    if (operation == OperationKind.SIEM_QUERY and source_alias is None) or bad_src:
        return PolicyDecision(False, "scope_denied")
    if template_id is not None and template_id not in grant.scope.allowed_templates:
        return PolicyDecision(False, "template_denied")
    return PolicyDecision(True, "ok")


def validate_query_request(req: QueryRequest, lim: BudgetLimits, scope: GrantScope) -> PolicyDecision:
    if req.source_alias not in scope.source_aliases:
        return PolicyDecision(False, "scope_denied")
    if req.template_id not in scope.allowed_templates:
        return PolicyDecision(False, "template_denied")
    try:
        s, e = _int_range(req.start_utc, "start_utc"), _int_range(req.end_utc, "end_utc")
        if e <= s:
            return PolicyDecision(False, "missing_time_bounds")
    except ValueError:
        return PolicyDecision(False, "missing_time_bounds")
    if (e - s) > min(lim.max_window_seconds, scope.max_window_seconds):
        return PolicyDecision(False, "window_exceeded")
    if not req.predicates:
        return PolicyDecision(False, "unselective_query")
    for k, v in req.predicates.items():
        if not isinstance(k, str) or not _FIELD_RE.fullmatch(k) or not isinstance(v, str):
            return PolicyDecision(False, "unselective_query")
        if not v.strip() or _SHELL_META_RE.search(v) or "*" in v or "%" in v or v.strip() in _WILDCARDS:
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


def _owner_only(st: os.stat_result, *, is_dir: bool = False) -> None:
    if not (stat.S_ISDIR(st.st_mode) if is_dir else stat.S_ISREG(st.st_mode)):
        raise (OSError(errno.ENOTDIR, "not a dir") if is_dir else bounded.NotRegularFileError(errno.EINVAL, "not reg"))
    if st.st_uid != os.geteuid() or (stat.S_IMODE(st.st_mode) & 0o077) != 0:
        raise PermissionError("path must be owner-only")


class BudgetTracker:
    """File-locked atomic shared budget tracker under a mode-0700 state directory."""

    def __init__(self, state_dir: Path, limits: BudgetLimits) -> None:
        self.state_dir, self.limits = state_dir, limits
        self._ensure_dir()

    def _ensure_dir(self) -> None:
        if self.state_dir.is_symlink():
            raise OSError(errno.ELOOP, "state_dir must not be a symlink")
        if not self.state_dir.exists():
            self.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(self.state_dir, 0o700)
        _owner_only(os.lstat(self.state_dir), is_dir=True)

    @contextmanager
    def _locked(self, session_id: str) -> Iterator[tuple[Path, dict[str, Any]]]:
        _match(session_id, _TOKEN_RE, "session_id", no_dotdot=True)
        self._ensure_dir()
        state_path = self.state_dir / f"{session_id}.budget.json"
        fd = os.open(self.state_dir / f"{session_id}.budget.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            _owner_only(os.fstat(fd))
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield state_path, self._load(state_path, session_id)
        finally:
            os.close(fd)

    def _load(self, state_path: Path, session_id: str) -> dict[str, Any]:
        try:
            fd = os.open(state_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            s: dict[str, Any] = dict.fromkeys(_COUNTERS, 0)
            return s | {"session_id": session_id, "revoked": False, "revoked_at": None, "reservations": {}}
        with os.fdopen(fd, "rb") as handle:
            _owner_only(os.fstat(handle.fileno()))
            data = bounded.loads(handle.read(bounded.MAX_BYTES + 1))
        if not isinstance(data, dict) or data.get("session_id") != session_id:
            raise ValueError("corrupt budget state")
        if not isinstance(data.get("revoked"), bool) or not isinstance(data.get("reservations"), dict):
            raise ValueError("corrupt budget state")
        for key in _COUNTERS:
            _int_range(data.get(key), key, low=0)
        return data

    def _save(self, state_path: Path, state: dict[str, Any]) -> None:
        payload = json.dumps(state, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        tmp = self.state_dir / f".{state_path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
        try:
            with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as h:
                h.write(payload)
                h.flush()
                os.fsync(h.fileno())
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        os.replace(tmp, state_path)

    def reserve(
        self, grant: HuntGrant, caller: CallerContext, r: QueryRequest, now: ClockSample | None = None
    ) -> tuple[PolicyDecision, BudgetReservation | None]:
        lim, src, tmpl, q = self.limits, r.source_alias, r.template_id, OperationKind.SIEM_QUERY
        with self._locked(grant.session_id) as (path, s):
            if s["revoked"]:
                return PolicyDecision(False, "grant_revoked"), None
            if not (auth := authorize_operation(grant, caller, q, source_alias=src, template_id=tmpl, now=now)).allowed:
                return auth, None
            if not (valid := validate_query_request(r, lim, grant.scope)).allowed:
                return valid, None
            if s["in_flight"] >= lim.max_concurrent_reads:
                return PolicyDecision(False, "concurrency_exhausted"), None
            adds = (1, r.hits, r.bytes_limit, r.cost)
            caps = (lim.max_queries, lim.max_total_hits, lim.max_total_bytes, lim.max_total_cost)
            if any(s[k] + a > c for k, a, c in zip(_COUNTERS[:4], adds, caps, strict=True)):
                return PolicyDecision(False, "budget_exhausted"), None
            rid = f"res-{secrets.token_hex(12)}"
            for k, a in zip(_COUNTERS[:4], adds, strict=True):
                s[k] += a
            s["in_flight"] += 1
            s["reservations"][rid] = {"hits": r.hits, "bytes": r.bytes_limit, "cost": r.cost}
            self._save(path, s)
            return PolicyDecision(True, "ok"), BudgetReservation(rid, grant.session_id, r.hits, r.bytes_limit, r.cost)

    def check_in_flight(self, grant: HuntGrant, res_id: str, now: ClockSample | None = None) -> PolicyDecision:
        with self._locked(grant.session_id) as (_, s):
            if s["revoked"]:
                return PolicyDecision(False, "grant_revoked")
            err, ok = _check_grant_time(grant, now), res_id in s["reservations"]
            return err if err is not None else PolicyDecision(ok, "ok" if ok else "reservation_inactive")

    def settle(self, session_id: str, res_id: str, actual: Mapping[str, int] | None = None) -> None:
        with self._locked(session_id) as (path, s):
            if (res := s["reservations"].pop(res_id, None)) is None:
                return
            s["in_flight"] = max(0, s["in_flight"] - 1)
            for k, v in (actual or {}).items():
                if k in res:
                    s[f"{k}_used"] = max(0, s[f"{k}_used"] - res[k] + _int_range(v, f"actual_{k}", low=0))
            self._save(path, s)

    def revoke(self, session_id: str, now_utc: int | None = None) -> None:
        ts = int(time.time()) if now_utc is None else _int_range(now_utc, "now_utc")
        with self._locked(session_id) as (path, s):
            s.update(revoked=True, revoked_at=ts, in_flight=0, reservations={})
            self._save(path, s)

    def snapshot(self, session_id: str) -> dict[str, Any]:
        with self._locked(session_id) as (_, state):
            return dict(state)
