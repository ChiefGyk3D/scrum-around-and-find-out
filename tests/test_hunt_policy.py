# SPDX-License-Identifier: Apache-2.0
"""Revert-proof R2 and R3 policy tests for src/safo/hunt_policy.py."""

from __future__ import annotations

import math
import multiprocessing
import os
import stat
from pathlib import Path
from typing import Any

import pytest

from safo import bounded
from safo import hunt_policy as hp

PROFILE_DIGEST = "a" * 64
EXEC_DIGEST = "b" * 64
EXEC_PATH = "/usr/local/bin/safo-hunt"
BASE_UTC = 1_760_000_000
BASE_MONO = 1000.0


def _caller(**overrides: Any) -> hp.CallerContext:
    kwargs: dict[str, Any] = {
        "principal": "analyst-1",
        "executable_path": EXEC_PATH,
        "executable_digest": EXEC_DIGEST,
        "worker_type": "hunt-reader",
        "profile_digest": PROFILE_DIGEST,
    }
    kwargs.update(overrides)
    return hp.CallerContext(**kwargs)


def _scope(**overrides: Any) -> hp.GrantScope:
    kwargs: dict[str, Any] = {
        "source_aliases": frozenset({"siem-prod-ro", "edr-ro"}),
        "allowed_operations": frozenset(hp.OperationKind),
        "profile_digest": PROFILE_DIGEST,
        "evidence_roots": frozenset({"ev-root-1"}),
        "allowed_templates": frozenset({"auth-failures-v1", "dns-beacons-v1"}),
        "max_window_seconds": 900,
    }
    kwargs.update(overrides)
    return hp.GrantScope(**kwargs)


def _grant(**overrides: Any) -> hp.HuntGrant:
    kwargs: dict[str, Any] = {
        "caller": _caller(),
        "scope": _scope(),
        "opt_in": True,
        "ttl_seconds": 900,
        "max_ttl_seconds": 3600,
        "session_id": "hunt-session-001",
        "now": (BASE_UTC, BASE_MONO),
    }
    kwargs.update(overrides)
    return hp.HuntGrant.issue(**kwargs)


def _request(**overrides: Any) -> hp.QueryRequest:
    kwargs: dict[str, Any] = {
        "source_alias": "siem-prod-ro",
        "template_id": "auth-failures-v1",
        "start_utc": BASE_UTC - 600,
        "end_utc": BASE_UTC,
        "predicates": {"user_alias": "user-a", "event_type": "auth_fail"},
        "hits": 100,
        "bytes_limit": 65_536,
        "elapsed_seconds": 15,
        "cost": 5,
    }
    kwargs.update(overrides)
    return hp.QueryRequest(**kwargs)


def _race_worker(
    state_dir_str: str,
    limits: hp.BudgetLimits,
    grant: hp.HuntGrant,
    caller: hp.CallerContext,
    req: hp.QueryRequest,
    barrier: Any,
    out_queue: Any,
) -> None:
    tracker = hp.BudgetTracker(Path(state_dir_str), limits)
    barrier.wait(timeout=10)
    decision, reservation = tracker.reserve(grant, caller, req, now=(BASE_UTC + 10, BASE_MONO + 10.0))
    out_queue.put((decision.allowed, decision.reason_code, reservation.reservation_id if reservation else None))


# --- Positive controls ---


def test_positive_control_admits_scoped_reads_and_atomic_budget(tmp_path: Path) -> None:
    grant = _grant()
    caller = _caller()
    now = (BASE_UTC + 60, BASE_MONO + 60.0)

    for op in hp.OperationKind:
        src = "siem-prod-ro" if op == hp.OperationKind.SIEM_QUERY else None
        tmpl = "auth-failures-v1" if op == hp.OperationKind.SIEM_QUERY else None
        dec = hp.authorize_operation(grant, caller, op, source_alias=src, template_id=tmpl, now=now)
        assert dec.allowed, (op, dec)
        assert dec.reason_code == "ok"

    state_dir = tmp_path / "hunt-state"
    tracker = hp.BudgetTracker(state_dir, hp.BudgetLimits())
    dec, res = tracker.reserve(grant, caller, _request(), now=now)
    assert dec.allowed and res is not None
    assert stat.S_IMODE(os.lstat(state_dir).st_mode) == 0o700
    assert stat.S_IMODE(os.lstat(state_dir / f"{grant.session_id}.budget.json").st_mode) == 0o600
    assert stat.S_IMODE(os.lstat(state_dir / f"{grant.session_id}.budget.lock").st_mode) == 0o600

    assert tracker.check_in_flight(grant, res.reservation_id, now=(BASE_UTC + 65, BASE_MONO + 65.0)).allowed
    tracker.settle(grant.session_id, res.reservation_id, actual={"hits": 42, "bytes": 4096, "cost": 2})
    snap = tracker.snapshot(grant.session_id)
    assert snap["queries_used"] == 1
    assert snap["hits_used"] == 42
    assert snap["bytes_used"] == 4096
    assert snap["cost_used"] == 2
    assert snap["in_flight"] == 0
    assert not tracker.check_in_flight(grant, res.reservation_id, now=(BASE_UTC + 70, BASE_MONO + 70.0)).allowed


# --- Grant issuance fail-closed validation ---


def test_grant_requires_explicit_opt_in_and_bounded_ttl() -> None:
    with pytest.raises(ValueError, match="opt_in"):
        _grant(opt_in=False)
    truthy_int: Any = 1
    with pytest.raises(ValueError, match="opt_in"):
        _grant(opt_in=truthy_int)
    for bad_ttl in (0, -1, 3601, True, False):
        with pytest.raises(ValueError):
            _grant(ttl_seconds=bad_ttl)
    with pytest.raises(ValueError):
        _grant(ttl_seconds=14401, max_ttl_seconds=14401)
    # 4h hard ceiling allowed when explicitly raised by site config
    four_hour = _grant(ttl_seconds=hp.HARD_MAX_TTL_SECONDS, max_ttl_seconds=hp.HARD_MAX_TTL_SECONDS)
    assert four_hour.expires_at - four_hour.created_at == hp.HARD_MAX_TTL_SECONDS


@pytest.mark.parametrize(
    "bad_caller",
    [
        {"principal": ""},
        {"principal": "../root"},
        {"worker_type": "bad;worker"},
        {"executable_path": "relative/safo-hunt"},
        {"executable_path": "/usr/bin/../bin/safo-hunt"},
        {"executable_path": "/usr/bin/safo;rm"},
        {"executable_digest": "not-a-sha256"},
        {"profile_digest": "z" * 64},
    ],
)
def test_grant_rejects_malformed_caller_identity(bad_caller: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        _grant(caller=_caller(**bad_caller))


def test_scope_rejects_empty_or_non_enum_operations() -> None:
    with pytest.raises(ValueError):
        _scope(source_aliases=frozenset())
    with pytest.raises(ValueError):
        _scope(allowed_operations=frozenset())
    bad_ops: Any = frozenset({"write"})
    with pytest.raises(ValueError):
        _scope(allowed_operations=bad_ops)
    with pytest.raises(ValueError):
        _scope(source_aliases=frozenset({"siem*"}))


# --- R2 negatives: identity binding, replay, expiration, clock rollback, writes, shell chaining ---


def test_r2_denies_substituted_principal_worker_executable_and_profile() -> None:
    grant = _grant()
    now = (BASE_UTC + 10, BASE_MONO + 10.0)

    d_principal = hp.authorize_operation(grant, _caller(principal="other-user"), hp.OperationKind.STATUS_READ, now=now)
    assert not d_principal.allowed and d_principal.reason_code == "principal_mismatch"

    d_worker = hp.authorize_operation(
        grant, _caller(worker_type="general-coder"), hp.OperationKind.STATUS_READ, now=now
    )
    assert not d_worker.allowed and d_worker.reason_code == "worker_mismatch"

    d_path = hp.authorize_operation(
        grant, _caller(executable_path="/tmp/fake-hunt"), hp.OperationKind.STATUS_READ, now=now
    )
    assert not d_path.allowed and d_path.reason_code == "executable_mismatch"

    d_digest = hp.authorize_operation(grant, _caller(executable_digest="c" * 64), hp.OperationKind.STATUS_READ, now=now)
    assert not d_digest.allowed and d_digest.reason_code == "executable_mismatch"

    d_prof = hp.authorize_operation(grant, _caller(profile_digest="d" * 64), hp.OperationKind.STATUS_READ, now=now)
    assert not d_prof.allowed and d_prof.reason_code == "profile_mismatch"


def test_r2_denies_replay_after_revocation_and_expiration(tmp_path: Path) -> None:
    grant = _grant(ttl_seconds=60)
    caller = _caller()
    tracker = hp.BudgetTracker(tmp_path / "state", hp.BudgetLimits())

    # Reserve before revocation, then revoke in shared state
    dec, res = tracker.reserve(grant, caller, _request(), now=(BASE_UTC + 5, BASE_MONO + 5.0))
    assert dec.allowed and res is not None

    # Grant-object revocation blocks immediately
    revoked_grant = grant.revoke(now_utc=BASE_UTC + 6)
    d_rev_obj = hp.authorize_operation(
        revoked_grant, caller, hp.OperationKind.STATUS_READ, now=(BASE_UTC + 7, BASE_MONO + 7.0)
    )
    assert not d_rev_obj.allowed and d_rev_obj.reason_code == "grant_revoked"

    # Shared-state revocation blocks even an un-revoked grant copy on both in-flight check and new reserve
    tracker.revoke(grant.session_id, now_utc=BASE_UTC + 8)
    d_inflight = tracker.check_in_flight(grant, res.reservation_id, now=(BASE_UTC + 9, BASE_MONO + 9.0))
    assert not d_inflight.allowed and d_inflight.reason_code == "grant_revoked"
    d_new, new_res = tracker.reserve(grant, caller, _request(), now=(BASE_UTC + 9, BASE_MONO + 9.0))
    assert not d_new.allowed and d_new.reason_code == "grant_revoked" and new_res is None

    # Expiration via UTC deadline
    d_utc_exp = hp.authorize_operation(
        grant, caller, hp.OperationKind.STATUS_READ, now=(BASE_UTC + 60, BASE_MONO + 10.0)
    )
    assert not d_utc_exp.allowed and d_utc_exp.reason_code == "grant_expired"

    # Expiration via monotonic clock even when UTC has not reached expires_at
    d_mono_exp = hp.authorize_operation(
        grant, caller, hp.OperationKind.STATUS_READ, now=(BASE_UTC + 10, BASE_MONO + 60.0)
    )
    assert not d_mono_exp.allowed and d_mono_exp.reason_code == "grant_expired"


def test_r2_denies_clock_rollback_and_invalid_clocks() -> None:
    grant = _grant()
    caller = _caller()

    d_utc_back = hp.authorize_operation(
        grant, caller, hp.OperationKind.STATUS_READ, now=(BASE_UTC - 1, BASE_MONO + 1.0)
    )
    assert not d_utc_back.allowed and d_utc_back.reason_code == "clock_rollback"

    d_mono_back = hp.authorize_operation(
        grant, caller, hp.OperationKind.STATUS_READ, now=(BASE_UTC + 1, BASE_MONO - 0.1)
    )
    assert not d_mono_back.allowed and d_mono_back.reason_code == "clock_rollback"

    bad_clocks: list[Any] = [
        (BASE_UTC + 1, math.nan),
        (BASE_UTC + 1, math.inf),
        (BASE_UTC + 1, -1.0),
        (True, BASE_MONO + 1.0),
    ]
    for bad_now in bad_clocks:
        d_bad = hp.authorize_operation(grant, caller, hp.OperationKind.STATUS_READ, now=bad_now)
        assert not d_bad.allowed and d_bad.reason_code == "clock_invalid"


@pytest.mark.parametrize(
    "bad_op",
    ["write", "delete", "contain", "block", "rule_deploy", "service_restart", "shell", None, 123],
)
def test_r2_denies_write_and_non_allowlisted_operations(bad_op: object) -> None:
    grant = _grant(scope=_scope(allowed_operations=frozenset({hp.OperationKind.STATUS_READ})))
    caller = _caller()
    now = (BASE_UTC + 5, BASE_MONO + 5.0)

    dec = hp.authorize_operation(grant, caller, bad_op, now=now)
    assert not dec.allowed and dec.reason_code == "operation_denied"

    # Even a valid OperationKind outside this grant's scope is denied
    dec_extra = hp.authorize_operation(grant, caller, hp.OperationKind.EVIDENCE_PRESERVE, now=now)
    assert not dec_extra.allowed and dec_extra.reason_code == "operation_denied"


@pytest.mark.parametrize(
    "args,expected_code",
    [
        (["query", "; rm -rf /"], "shell_metachar_denied"),
        (["query", "&& echo pwn"], "shell_metachar_denied"),
        (["query", "| cat /etc/passwd"], "shell_metachar_denied"),
        (["query", "$(id)"], "shell_metachar_denied"),
        (["query", "`id`"], "shell_metachar_denied"),
        (["query", "> /tmp/out"], "shell_metachar_denied"),
        (["query", "line1\nline2"], "shell_metachar_denied"),
        (["query", "arg\x00evil"], "shell_metachar_denied"),
        (["rm", "-f", "file"], "mutation_command_denied"),
        (["/usr/bin/systemctl", "restart", "sshd"], "mutation_command_denied"),
        (["iptables", "-A", "INPUT"], "mutation_command_denied"),
        (["/bin/bash", "-c", "true"], "mutation_command_denied"),
        (["python3", "-c", "print(1)"], "mutation_command_denied"),
    ],
)
def test_r2_denies_shell_metacharacters_and_mutation_commands(args: list[str], expected_code: str) -> None:
    grant = _grant()
    dec = hp.authorize_operation(
        grant, _caller(), hp.OperationKind.STATUS_READ, command_args=args, now=(BASE_UTC + 5, BASE_MONO + 5.0)
    )
    assert not dec.allowed and dec.reason_code == expected_code


# --- R3 negatives: time bounds, window, selectivity, limits, exhaustion, concurrency race ---


@pytest.mark.parametrize(
    "bad_bounds",
    [
        {"start_utc": None, "end_utc": BASE_UTC},
        {"start_utc": BASE_UTC - 60, "end_utc": None},
        {"start_utc": BASE_UTC, "end_utc": BASE_UTC},
        {"start_utc": BASE_UTC, "end_utc": BASE_UTC - 1},
        {"start_utc": 0, "end_utc": 60},
        {"start_utc": -10, "end_utc": 60},
        {"start_utc": True, "end_utc": BASE_UTC},
    ],
)
def test_r3_rejects_missing_or_invalid_time_bounds_before_transport(bad_bounds: dict[str, Any]) -> None:
    dec = hp.validate_query_request(_request(**bad_bounds), hp.BudgetLimits(), _scope())
    assert not dec.allowed and dec.reason_code == "missing_time_bounds"


def test_r3_rejects_oversized_time_window() -> None:
    req = _request(start_utc=BASE_UTC - 901, end_utc=BASE_UTC)
    dec = hp.validate_query_request(req, hp.BudgetLimits(max_window_seconds=900), _scope(max_window_seconds=900))
    assert not dec.allowed and dec.reason_code == "window_exceeded"

    # Tighter scope window still enforced when BudgetLimits is larger
    dec_scope = hp.validate_query_request(
        _request(start_utc=BASE_UTC - 301, end_utc=BASE_UTC),
        hp.BudgetLimits(max_window_seconds=900),
        _scope(max_window_seconds=300),
    )
    assert not dec_scope.allowed and dec_scope.reason_code == "window_exceeded"


@pytest.mark.parametrize(
    "bad_preds",
    [
        {},
        {"user_alias": "*"},
        {"user_alias": "user-*"},
        {"user_alias": "%"},
        {"user_alias": ".*"},
        {"user_alias": ".+"},
        {"user_alias": "?"},
        {"user_alias": "ALL"},
        {"user_alias": "ANY"},
        {"user_alias": "   "},
        {"user_alias": "user-a; DROP TABLE"},
        {"*": "user-a"},
        {"1bad_field": "user-a"},
    ],
)
def test_r3_rejects_wildcard_and_unselective_queries_before_transport(
    tmp_path: Path, bad_preds: dict[str, str]
) -> None:
    tracker = hp.BudgetTracker(tmp_path / "state", hp.BudgetLimits())
    transport_called = False
    dec, res = tracker.reserve(_grant(), _caller(), _request(predicates=bad_preds), now=(BASE_UTC + 5, BASE_MONO + 5.0))
    if dec.allowed:
        transport_called = True
    assert not dec.allowed and dec.reason_code == "unselective_query" and res is None
    assert not transport_called
    assert tracker.snapshot("hunt-session-001")["queries_used"] == 0


def test_r3_rejects_malformed_and_per_query_excess_limits() -> None:
    bad_vals: list[Any] = [0, -5, True, False, 1.5, math.nan, math.inf, "10"]
    for field_name in (
        "max_queries",
        "max_total_hits",
        "max_total_bytes",
        "max_total_cost",
        "max_concurrent_reads",
        "max_window_seconds",
        "max_query_hits",
        "max_query_bytes",
        "max_query_elapsed_seconds",
        "max_query_cost",
    ):
        for bad_val in bad_vals:
            kwargs: dict[str, Any] = {field_name: bad_val}
            with pytest.raises(ValueError):
                hp.BudgetLimits(**kwargs)

    lim = hp.BudgetLimits(max_query_hits=50, max_query_bytes=1024, max_query_elapsed_seconds=10, max_query_cost=5)
    scope = _scope()
    for field_name, bad_val, code in (
        ("hits", 51, "per_query_limit_exceeded"),
        ("bytes_limit", 1025, "per_query_limit_exceeded"),
        ("elapsed_seconds", 11, "per_query_limit_exceeded"),
        ("cost", 6, "per_query_limit_exceeded"),
        ("hits", 0, "limit_invalid"),
        ("cost", -1, "limit_invalid"),
        ("bytes_limit", True, "limit_invalid"),
    ):
        base_req: dict[str, Any] = {"hits": 10, "bytes_limit": 512, "elapsed_seconds": 5, "cost": 1}
        base_req[field_name] = bad_val
        dec = hp.validate_query_request(_request(**base_req), lim, scope)
        assert not dec.allowed and dec.reason_code == code


def test_r3_enforces_shared_budget_exhaustion_and_concurrency(tmp_path: Path) -> None:
    grant = _grant()
    caller = _caller()
    now = (BASE_UTC + 10, BASE_MONO + 10.0)

    # Concurrency cap (1 in-flight at a time)
    tracker = hp.BudgetTracker(tmp_path / "conc", hp.BudgetLimits(max_queries=5, max_concurrent_reads=1))
    d1, r1 = tracker.reserve(grant, caller, _request(hits=10, bytes_limit=100, cost=1), now=now)
    assert d1.allowed and r1 is not None
    d2, r2 = tracker.reserve(grant, caller, _request(hits=10, bytes_limit=100, cost=1), now=now)
    assert not d2.allowed and d2.reason_code == "concurrency_exhausted" and r2 is None
    tracker.settle(grant.session_id, r1.reservation_id)
    d3, r3 = tracker.reserve(grant, caller, _request(hits=10, bytes_limit=100, cost=1), now=now)
    assert d3.allowed and r3 is not None

    # Exhaustion across queries, hits, bytes, and cost
    cases = (
        (
            "queries",
            hp.BudgetLimits(max_queries=1, max_concurrent_reads=2),
            _request(hits=1, bytes_limit=1, cost=1),
            _request(hits=1, bytes_limit=1, cost=1),
        ),
        (
            "hits",
            hp.BudgetLimits(max_total_hits=100, max_concurrent_reads=2),
            _request(hits=60, bytes_limit=1, cost=1),
            _request(hits=41, bytes_limit=1, cost=1),
        ),
        (
            "bytes",
            hp.BudgetLimits(max_total_bytes=1000, max_concurrent_reads=2),
            _request(hits=1, bytes_limit=600, cost=1),
            _request(hits=1, bytes_limit=401, cost=1),
        ),
        (
            "cost",
            hp.BudgetLimits(max_total_cost=10, max_concurrent_reads=2),
            _request(hits=1, bytes_limit=1, cost=6),
            _request(hits=1, bytes_limit=1, cost=5),
        ),
    )
    for label, lim, req1, req2 in cases:
        t = hp.BudgetTracker(tmp_path / f"exh-{label}", lim)
        ok_dec, ok_res = t.reserve(grant, caller, req1, now=now)
        assert ok_dec.allowed and ok_res is not None, label
        deny_dec, deny_res = t.reserve(grant, caller, req2, now=now)
        assert not deny_dec.allowed and deny_dec.reason_code == "budget_exhausted" and deny_res is None, label


def test_r3_concurrent_race_for_last_slot_strictly_one_winner(tmp_path: Path) -> None:
    ctx = multiprocessing.get_context("spawn")
    state_dir = tmp_path / "race-state"
    limits = hp.BudgetLimits(max_queries=1, max_concurrent_reads=2)
    grant = _grant(session_id="hunt-race-001")
    caller = _caller()
    req = _request(hits=10, bytes_limit=1024, cost=1)

    # Pre-initialize state dir before racing
    hp.BudgetTracker(state_dir, limits)
    barrier = ctx.Barrier(2)
    out_queue: Any = ctx.Queue()
    procs = [
        ctx.Process(target=_race_worker, args=(str(state_dir), limits, grant, caller, req, barrier, out_queue))
        for _ in range(2)
    ]
    for proc in procs:
        proc.start()
    for proc in procs:
        proc.join(timeout=15)
        assert proc.exitcode == 0

    results = [out_queue.get(timeout=5), out_queue.get(timeout=5)]
    winners = [r for r in results if r[0]]
    losers = [r for r in results if not r[0]]
    assert len(winners) == 1
    assert len(losers) == 1
    assert losers[0][1] == "budget_exhausted"
    assert hp.BudgetTracker(state_dir, limits).snapshot(grant.session_id)["queries_used"] == 1


def test_budget_tracker_refuses_unsafe_storage_and_corrupt_state(tmp_path: Path) -> None:
    # Group-readable directory rejected
    wide_dir = tmp_path / "wide"
    wide_dir.mkdir(mode=0o740)
    os.chmod(wide_dir, 0o740)
    with pytest.raises(PermissionError):
        hp.BudgetTracker(wide_dir, hp.BudgetLimits())

    # Symlinked directory rejected
    real_dir = tmp_path / "real"
    real_dir.mkdir(mode=0o700)
    link_dir = tmp_path / "link"
    link_dir.symlink_to(real_dir)
    with pytest.raises(OSError):
        hp.BudgetTracker(link_dir, hp.BudgetLimits())

    # Corrupt / duplicate-key state JSON rejected fail-closed via bounded.loads
    state_dir = tmp_path / "corrupt"
    tracker = hp.BudgetTracker(state_dir, hp.BudgetLimits())
    state_file = state_dir / "hunt-session-001.budget.json"
    state_file.write_text('{"session_id":"hunt-session-001","revoked":false,"revoked":true}', encoding="utf-8")
    os.chmod(state_file, 0o600)
    with pytest.raises(bounded.DuplicateKeyError):
        tracker.snapshot("hunt-session-001")

    # FIFO as state file rejected without blocking
    fifo_dir = tmp_path / "fifo"
    fifo_tracker = hp.BudgetTracker(fifo_dir, hp.BudgetLimits())
    os.mkfifo(fifo_dir / "hunt-session-001.budget.json", 0o600)
    with pytest.raises(bounded.NotRegularFileError):
        fifo_tracker.snapshot("hunt-session-001")
