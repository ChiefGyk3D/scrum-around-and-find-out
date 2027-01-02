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
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, replace
from enum import StrEnum
from pathlib import Path
from typing import Any

from safo import bounded

DEFAULT_TTL_SECONDS, DEFAULT_MAX_TTL_SECONDS, HARD_MAX_TTL_SECONDS = 900, 3600, 3600
DEFAULT_MAX_WINDOW_SECONDS, HARD_MAX_WINDOW_SECONDS, MAX_LIMIT_VALUE = 900, 3600, 10**12

type ClockSample = tuple[int, float]

_DIR_MODE, _FILE_MODE = stat.S_IRWXU, stat.S_IRUSR | stat.S_IWUSR
_FORBIDDEN_PERM = stat.S_IRWXG | stat.S_IRWXO | stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX

_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
_FIELD_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SHELL_META_RE = re.compile(r"[;|&`$()<>\x00-\x1f\x7f]")
_TRUSTED_BIN_DIRS = frozenset({"/usr/bin", "/bin"})
_SEARCH_FLAGS = "-n -i -F -c -l -m --fixed-strings --ignore-case --line-number --count --files-with-matches --max-count"
_CMD_FLAG_TABLE = (
    f"grep:{_SEARCH_FLAGS} -E -H|zgrep:{_SEARCH_FLAGS} -E -H|rg:{_SEARCH_FLAGS} --no-heading|"
    "ls:-l -a -d -1 -h|stat:-c --format|sha256sum:-b -t|head:-n -c --lines --bytes|tail:-n -c --lines --bytes|"
    "wc:-l -c -w --lines --bytes --words|cat:-n -v --number|file:-b -i --brief --mime|ps:-e -f -o --no-headers|"
    "ss:-t -u -l -n -p -a|journalctl:-u -n --since --until --no-pager --utc -o|id:-u -g -n|"
    "uname:-a -r -m -s|date:-u --utc"
)
_ALLOWED_CMD_FLAGS = {k: frozenset(v.split()) for pair in _CMD_FLAG_TABLE.split("|") for k, v in (pair.split(":", 1),)}
_VAL_SPEC = "-m --max-count -c --format -n --lines --bytes -o -u --since --until"
_VALUE_FLAGS = frozenset(_VAL_SPEC.split())
_COUNTERS = ("queries_used", "hits_used", "bytes_used", "cost_used", "in_flight")
_RES_KEYS, _WILDCARDS = frozenset(("hits", "bytes", "cost")), frozenset((".*", ".+", "?", "ALL", "ANY"))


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


def _check_command_args(args: Sequence[str]) -> PolicyDecision | None:
    if not args:
        return PolicyDecision(False, "command_not_allowlisted")
    if any(not isinstance(a, str) or not a or _SHELL_META_RE.search(a) for a in args):
        return PolicyDecision(False, "shell_metachar_denied")
    if any(".." in Path(a).parts for a in args):
        return PolicyDecision(False, "path_traversal_denied")
    cmd, p = args[0], Path(args[0])
    if "/" in cmd and (str(p.parent) not in _TRUSTED_BIN_DIRS or cmd != f"{p.parent}/{p.name}"):
        return PolicyDecision(False, "command_path_denied")
    if (allowed := _ALLOWED_CMD_FLAGS.get(p.name if "/" in cmd else cmd)) is None:
        return PolicyDecision(False, "command_not_allowlisted")
    for arg in args[1:]:
        if arg == "--":
            break
        flag = arg.split("=", 1)[0]
        if arg.startswith("-") and (flag not in allowed or ("=" in arg and flag not in _VALUE_FLAGS)):
            return PolicyDecision(False, "flag_not_allowlisted")
    return None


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
    if command_args is not None and (cmd_err := _check_command_args(command_args)) is not None:
        return cmd_err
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


def _owner_only_file(fd: int) -> None:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise bounded.NotRegularFileError(errno.EINVAL, "expected regular file")
    if st.st_nlink != 1 or st.st_uid != os.geteuid() or (stat.S_IMODE(st.st_mode) & _FORBIDDEN_PERM) != 0:
        raise PermissionError("file must be single-link owner-only without special bits")


def _open_private_dir(path: Path) -> int:
    if not path.exists() and not path.is_symlink():
        path.mkdir(mode=_DIR_MODE, parents=True, exist_ok=True)
    dir_fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        st = os.fstat(dir_fd)
        if st.st_uid != os.geteuid() or (stat.S_IMODE(st.st_mode) & _FORBIDDEN_PERM) != 0:
            raise PermissionError("state_dir must be owner-only without special bits")
        os.fchmod(dir_fd, _DIR_MODE)
    except BaseException:
        os.close(dir_fd)
        raise
    return dir_fd


def _validate_state(data: Any, session_id: str) -> dict[str, Any]:
    if not isinstance(data, dict) or data.get("session_id") != session_id:
        raise ValueError("corrupt budget state")
    if not isinstance(data.get("revoked"), bool) or not isinstance(data.get("reservations"), dict):
        raise ValueError("corrupt budget state")
    for key in _COUNTERS:
        _int_range(data.get(key), key, low=0)
    res_map = data["reservations"]
    if len(res_map) != data["in_flight"] or data["in_flight"] > data["queries_used"]:
        raise ValueError("corrupt budget state")
    sums = dict.fromkeys(_RES_KEYS, 0)
    for rk, rv in res_map.items():
        _match(rk, _TOKEN_RE, "reservation_id", no_dotdot=True)
        if not isinstance(rv, dict) or set(rv) != _RES_KEYS:
            raise ValueError("corrupt budget state")
        sums = {k: sums[k] + _int_range(rv[k], k, low=0) for k in _RES_KEYS}
    if any(sums[k] > data[f"{k}_used"] for k in _RES_KEYS):
        raise ValueError("corrupt budget state")
    return data


class BudgetTracker:
    """File-locked atomic shared budget tracker under a mode-0700 state directory."""

    def __init__(self, state_dir: Path, limits: BudgetLimits) -> None:
        self.state_dir, self.limits = state_dir, limits
        os.close(_open_private_dir(state_dir))

    @contextmanager
    def _locked(self, session_id: str) -> Iterator[tuple[int, str, dict[str, Any]]]:
        _match(session_id, _TOKEN_RE, "session_id", no_dotdot=True)
        dir_fd, lock_fd = _open_private_dir(self.state_dir), -1
        flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW
        try:
            lock_fd = os.open(f"{session_id}.budget.lock", flags, _FILE_MODE, dir_fd=dir_fd)
            _owner_only_file(lock_fd)
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            yield dir_fd, f"{session_id}.budget.json", self._load(dir_fd, f"{session_id}.budget.json", session_id)
        finally:
            if lock_fd >= 0:
                os.close(lock_fd)
            os.close(dir_fd)

    def _load(self, dir_fd: int, state_name: str, session_id: str) -> dict[str, Any]:
        try:
            fd = os.open(state_name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
        except FileNotFoundError:
            s: dict[str, Any] = dict.fromkeys(_COUNTERS, 0)
            return s | {"session_id": session_id, "revoked": False, "revoked_at": None, "reservations": {}}
        with os.fdopen(fd, "rb") as handle:
            _owner_only_file(handle.fileno())
            return _validate_state(bounded.loads(handle.read(bounded.MAX_BYTES + 1)), session_id)

    def _save(self, dir_fd: int, state_name: str, state: dict[str, Any]) -> None:
        payload = json.dumps(state, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        tmp = f".{state_name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, _FILE_MODE, dir_fd=dir_fd)
        try:
            with os.fdopen(fd, "wb") as h:
                h.write(payload)
                h.flush()
                os.fsync(h.fileno())
        except BaseException:
            os.unlink(tmp, dir_fd=dir_fd)
            raise
        os.replace(tmp, state_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)

    def is_revoked(self, session_id: str) -> bool:
        with self._locked(session_id) as (_, _, s):
            return bool(s["revoked"])

    def authorize_operation(self, grant: HuntGrant, caller: CallerContext, op: object, **kw: Any) -> PolicyDecision:
        return authorize_operation(grant, caller, op, revocation_checker=self.is_revoked, **kw)

    def reserve(
        self, grant: HuntGrant, caller: CallerContext, r: QueryRequest, now: ClockSample | None = None
    ) -> tuple[PolicyDecision, BudgetReservation | None]:
        lim, src, tmpl, q, rc = self.limits, r.source_alias, r.template_id, OperationKind.SIEM_QUERY, _not_revoked
        with self._locked(grant.session_id) as (dir_fd, name, s):
            if s["revoked"]:
                return PolicyDecision(False, "grant_revoked"), None
            d = authorize_operation(
                grant, caller, q, revocation_checker=rc, source_alias=src, template_id=tmpl, now=now
            )
            if not d.allowed:
                return d, None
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
            self._save(dir_fd, name, s)
            return PolicyDecision(True, "ok"), BudgetReservation(rid, grant.session_id, r.hits, r.bytes_limit, r.cost)

    def check_in_flight(self, grant: HuntGrant, res_id: str, now: ClockSample | None = None) -> PolicyDecision:
        with self._locked(grant.session_id) as (_, _, s):
            if s["revoked"]:
                return PolicyDecision(False, "grant_revoked")
            err, ok = _check_grant_time(grant, now), res_id in s["reservations"]
            return err if err is not None else PolicyDecision(ok, "ok" if ok else "reservation_inactive")

    def settle(self, session_id: str, res_id: str, actual: Mapping[str, int] | None = None) -> None:
        if actual and not set(actual).issubset(_RES_KEYS):
            raise ValueError("unknown settlement field")
        parsed = {k: _int_range(v, f"actual_{k}", low=0) for k, v in (actual or {}).items()}
        lim = self.limits
        caps = {"hits": lim.max_total_hits, "bytes": lim.max_total_bytes, "cost": lim.max_total_cost}
        with self._locked(session_id) as (dir_fd, name, s):
            if (res := s["reservations"].pop(res_id, None)) is None:
                return
            exceeded = False
            for k, val in parsed.items():
                new_total = s[f"{k}_used"] - res[k] + val
                exceeded = exceeded or val > res[k] or new_total > caps[k]
                s[f"{k}_used"] = max(0, new_total)
            if exceeded:
                s.update(revoked=True, revoked_at=int(time.time()), in_flight=0, reservations={})
                self._save(dir_fd, name, s)
                raise BudgetExceededError("actual usage exceeded reserved or configured session cap")
            s["in_flight"] = len(s["reservations"])
            self._save(dir_fd, name, s)

    def revoke(self, session_id: str, now_utc: int | None = None) -> None:
        ts = int(time.time()) if now_utc is None else _int_range(now_utc, "now_utc")
        with self._locked(session_id) as (dir_fd, name, s):
            s.update(revoked=True, revoked_at=ts, in_flight=0, reservations={})
            self._save(dir_fd, name, s)

    def snapshot(self, session_id: str) -> dict[str, Any]:
        with self._locked(session_id) as (_, _, state):
            return dict(state)
