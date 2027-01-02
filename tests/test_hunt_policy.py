# SPDX-License-Identifier: Apache-2.0
"""Revert-proof R2 and R3 policy tests for src/safo/hunt_policy.py."""

from __future__ import annotations

import json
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
DIR_MODE = stat.S_IRWXU
FILE_MODE = stat.S_IRUSR | stat.S_IWUSR
GROUP_READ_DIR_MODE = stat.S_IRWXU | stat.S_IRGRP
SETGID_DIR_MODE = stat.S_IRWXU | stat.S_ISGID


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
        "evidence_roots": frozenset({"ev-root-1", "/var/log/hunt"}),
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


def _no_revoke(_session_id: str) -> bool:
    return False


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
        ev_root = "ev-root-1" if op == hp.OperationKind.EVIDENCE_PRESERVE else None
        dec = hp.authorize_operation(
            grant,
            caller,
            op,
            revocation_checker=_no_revoke,
            source_alias=src,
            template_id=tmpl,
            evidence_root=ev_root,
            now=now,
        )
        assert dec.allowed, (op, dec)
        assert dec.reason_code == "ok"

    for good_cmd in (
        ["/usr/bin/grep", "-n", "error", "/var/log/hunt/app.log"],
        ["/bin/ls", "-l", "/var/log/hunt"],
        ["/usr/bin/rg", "--max-count=10", "pattern", "/var/log/hunt/app.log"],
        ["/usr/bin/grep", "-n", "--", "-literal-pattern", "/var/log/hunt/app.log"],
        ["/usr/bin/id", "-u"],
    ):
        cmd_dec = hp.authorize_operation(
            grant, caller, hp.OperationKind.STATUS_READ, revocation_checker=_no_revoke, command_args=good_cmd, now=now
        )
        assert cmd_dec.allowed and cmd_dec.reason_code == "ok", good_cmd

    state_dir = tmp_path / "hunt-state"
    tracker = hp.BudgetTracker(state_dir, hp.BudgetLimits())
    dec, res = tracker.reserve(grant, caller, _request(), now=now)
    assert dec.allowed and res is not None
    assert stat.S_IMODE(os.lstat(state_dir).st_mode) == DIR_MODE
    assert stat.S_IMODE(os.lstat(state_dir / "budget-state.json").st_mode) == FILE_MODE
    assert stat.S_IMODE(os.lstat(state_dir / "budget.lock").st_mode) == FILE_MODE

    assert tracker.check_in_flight(grant, res.reservation_id, now=(BASE_UTC + 65, BASE_MONO + 65.0)).allowed
    tracker.settle(grant.session_id, res.reservation_id, actual={"hits": 42, "bytes": 4096, "cost": 2})
    snap = tracker.snapshot(grant.session_id)
    assert snap["queries_used"] == 1
    assert snap["hits_used"] == 42
    assert snap["bytes_used"] == 4096
    assert snap["cost_used"] == 2
    assert snap["in_flight"] == 0
    assert not tracker.check_in_flight(grant, res.reservation_id, now=(BASE_UTC + 70, BASE_MONO + 70.0)).allowed


# --- Grant issuance fail-closed validation (incl. Med #2 60m hard TTL ceiling) ---


def test_grant_requires_explicit_opt_in_and_60m_hard_ttl_ceiling() -> None:
    assert hp.HARD_MAX_TTL_SECONDS == 3600
    with pytest.raises(ValueError, match="opt_in"):
        _grant(opt_in=False)
    truthy_int: Any = 1
    with pytest.raises(ValueError, match="opt_in"):
        _grant(opt_in=truthy_int)
    for bad_ttl in (0, -1, 3601, True, False):
        with pytest.raises(ValueError):
            _grant(ttl_seconds=bad_ttl)
    with pytest.raises(ValueError):
        _grant(ttl_seconds=3601, max_ttl_seconds=3601)
    one_hour = _grant(ttl_seconds=hp.HARD_MAX_TTL_SECONDS, max_ttl_seconds=hp.HARD_MAX_TTL_SECONDS)
    assert one_hour.expires_at - one_hour.created_at == 3600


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
        {"profile_digest": ""},
        {"profile_digest": "z" * 64},
        {"profile_digest": "f" * 64},  # mismatches scope.profile_digest
    ],
)
def test_grant_rejects_malformed_or_mismatched_caller_identity(bad_caller: dict[str, Any]) -> None:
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


# --- R2 negatives: H1 persistent revocation, H2 mandatory profile_digest, High #3 scope, H3 allowlist ---


def test_r2_denies_substituted_identity_and_missing_or_empty_profile_digest() -> None:
    grant = _grant()
    now = (BASE_UTC + 10, BASE_MONO + 10.0)

    # Mandatory profile_digest field on CallerContext (no None default)
    missing_kwargs: dict[str, Any] = {
        "principal": "analyst-1",
        "executable_path": EXEC_PATH,
        "executable_digest": EXEC_DIGEST,
        "worker_type": "hunt-reader",
    }
    with pytest.raises(TypeError):
        hp.CallerContext(**missing_kwargs)

    d_principal = hp.authorize_operation(
        grant, _caller(principal="other-user"), hp.OperationKind.STATUS_READ, revocation_checker=_no_revoke, now=now
    )
    assert not d_principal.allowed and d_principal.reason_code == "principal_mismatch"

    d_worker = hp.authorize_operation(
        grant,
        _caller(worker_type="general-coder"),
        hp.OperationKind.STATUS_READ,
        revocation_checker=_no_revoke,
        now=now,
    )
    assert not d_worker.allowed and d_worker.reason_code == "worker_mismatch"

    d_path = hp.authorize_operation(
        grant,
        _caller(executable_path="/tmp/fake-hunt"),
        hp.OperationKind.STATUS_READ,
        revocation_checker=_no_revoke,
        now=now,
    )
    assert not d_path.allowed and d_path.reason_code == "executable_mismatch"

    d_digest = hp.authorize_operation(
        grant, _caller(executable_digest="c" * 64), hp.OperationKind.STATUS_READ, revocation_checker=_no_revoke, now=now
    )
    assert not d_digest.allowed and d_digest.reason_code == "executable_mismatch"

    for bad_prof in ("", None, "d" * 64):
        d_prof = hp.authorize_operation(
            grant,
            _caller(profile_digest=bad_prof),
            hp.OperationKind.STATUS_READ,
            revocation_checker=_no_revoke,
            now=now,
        )
        assert not d_prof.allowed and d_prof.reason_code == "profile_mismatch"


def test_r2_1_authorize_operation_requires_callable_revocation_checker() -> None:
    grant = _grant()
    caller = _caller()
    now = (BASE_UTC + 5, BASE_MONO + 5.0)

    # Omitting revocation_checker fails at call boundary (TypeError)
    missing_rc: Any = hp.authorize_operation
    with pytest.raises(TypeError):
        missing_rc(grant, caller, hp.OperationKind.STATUS_READ, now=now)

    # Non-callable revocation_checker fails closed
    for bad_checker in (None, "not-callable", False):
        bad_any: Any = bad_checker
        d_nc = hp.authorize_operation(grant, caller, hp.OperationKind.STATUS_READ, revocation_checker=bad_any, now=now)
        assert not d_nc.allowed and d_nc.reason_code == "revocation_check_required"

    # Raising revocation_checker fails closed
    def _broken_checker(_sid: str) -> bool:
        raise OSError("state store unreachable")

    d_err = hp.authorize_operation(
        grant, caller, hp.OperationKind.STATUS_READ, revocation_checker=_broken_checker, now=now
    )
    assert not d_err.allowed and d_err.reason_code == "revocation_check_failed"


def test_r2_h1_persistent_revocation_blocks_original_grant_across_trackers(tmp_path: Path) -> None:
    grant = _grant(ttl_seconds=60)
    caller = _caller()
    state_dir = tmp_path / "state"
    tracker_a = hp.BudgetTracker(state_dir, hp.BudgetLimits())
    tracker_b = hp.BudgetTracker(state_dir, hp.BudgetLimits())

    dec, res = tracker_a.reserve(grant, caller, _request(), now=(BASE_UTC + 5, BASE_MONO + 5.0))
    assert dec.allowed and res is not None
    assert tracker_b.authorize_operation(
        grant, caller, hp.OperationKind.STATUS_READ, now=(BASE_UTC + 6, BASE_MONO + 6.0)
    ).allowed

    # Revoke via tracker_a; ORIGINAL grant object fails closed immediately on tracker_b and revocation_checker
    tracker_a.revoke(grant.session_id, now_utc=BASE_UTC + 8)
    assert tracker_b.is_revoked(grant.session_id)

    d_auth_b = tracker_b.authorize_operation(
        grant, caller, hp.OperationKind.STATUS_READ, now=(BASE_UTC + 9, BASE_MONO + 9.0)
    )
    assert not d_auth_b.allowed and d_auth_b.reason_code == "grant_revoked"

    d_auth_cb = hp.authorize_operation(
        grant,
        caller,
        hp.OperationKind.STATUS_READ,
        now=(BASE_UTC + 9, BASE_MONO + 9.0),
        revocation_checker=tracker_b.is_revoked,
    )
    assert not d_auth_cb.allowed and d_auth_cb.reason_code == "grant_revoked"

    d_inflight = tracker_b.check_in_flight(grant, res.reservation_id, now=(BASE_UTC + 9, BASE_MONO + 9.0))
    assert not d_inflight.allowed and d_inflight.reason_code == "grant_revoked"

    d_new, new_res = tracker_b.reserve(grant, caller, _request(), now=(BASE_UTC + 9, BASE_MONO + 9.0))
    assert not d_new.allowed and d_new.reason_code == "grant_revoked" and new_res is None

    # Grant-object revocation and UTC / monotonic expiration
    revoked_grant = grant.revoke(now_utc=BASE_UTC + 6)
    d_rev_obj = hp.authorize_operation(
        revoked_grant,
        caller,
        hp.OperationKind.STATUS_READ,
        revocation_checker=_no_revoke,
        now=(BASE_UTC + 7, BASE_MONO + 7.0),
    )
    assert not d_rev_obj.allowed and d_rev_obj.reason_code == "grant_revoked"

    d_utc_exp = hp.authorize_operation(
        grant,
        caller,
        hp.OperationKind.STATUS_READ,
        revocation_checker=_no_revoke,
        now=(BASE_UTC + 60, BASE_MONO + 10.0),
    )
    assert not d_utc_exp.allowed and d_utc_exp.reason_code == "grant_expired"

    d_mono_exp = hp.authorize_operation(
        grant,
        caller,
        hp.OperationKind.STATUS_READ,
        revocation_checker=_no_revoke,
        now=(BASE_UTC + 10, BASE_MONO + 60.0),
    )
    assert not d_mono_exp.allowed and d_mono_exp.reason_code == "grant_expired"


def test_r2_enforces_template_id_and_evidence_root_scope() -> None:
    grant = _grant()
    caller = _caller()
    now = (BASE_UTC + 5, BASE_MONO + 5.0)

    d_no_src = hp.authorize_operation(
        grant,
        caller,
        hp.OperationKind.SIEM_QUERY,
        revocation_checker=_no_revoke,
        source_alias=None,
        template_id="auth-failures-v1",
        now=now,
    )
    assert not d_no_src.allowed and d_no_src.reason_code == "scope_denied"

    d_no_tmpl = hp.authorize_operation(
        grant,
        caller,
        hp.OperationKind.SIEM_QUERY,
        revocation_checker=_no_revoke,
        source_alias="siem-prod-ro",
        template_id=None,
        now=now,
    )
    assert not d_no_tmpl.allowed and d_no_tmpl.reason_code == "template_denied"

    d_bad_tmpl = hp.authorize_operation(
        grant,
        caller,
        hp.OperationKind.SIEM_QUERY,
        revocation_checker=_no_revoke,
        source_alias="siem-prod-ro",
        template_id="unapproved-v1",
        now=now,
    )
    assert not d_bad_tmpl.allowed and d_bad_tmpl.reason_code == "template_denied"

    d_no_root = hp.authorize_operation(
        grant, caller, hp.OperationKind.EVIDENCE_PRESERVE, revocation_checker=_no_revoke, evidence_root=None, now=now
    )
    assert not d_no_root.allowed and d_no_root.reason_code == "evidence_root_denied"

    d_bad_root = hp.authorize_operation(
        grant,
        caller,
        hp.OperationKind.EVIDENCE_PRESERVE,
        revocation_checker=_no_revoke,
        evidence_root="other-root",
        now=now,
    )
    assert not d_bad_root.allowed and d_bad_root.reason_code == "evidence_root_denied"


def test_r2_denies_clock_rollback_and_invalid_clocks() -> None:
    grant = _grant()
    caller = _caller()

    d_utc_back = hp.authorize_operation(
        grant, caller, hp.OperationKind.STATUS_READ, revocation_checker=_no_revoke, now=(BASE_UTC - 1, BASE_MONO + 1.0)
    )
    assert not d_utc_back.allowed and d_utc_back.reason_code == "clock_rollback"

    d_mono_back = hp.authorize_operation(
        grant, caller, hp.OperationKind.STATUS_READ, revocation_checker=_no_revoke, now=(BASE_UTC + 1, BASE_MONO - 0.1)
    )
    assert not d_mono_back.allowed and d_mono_back.reason_code == "clock_rollback"

    bad_clocks: list[Any] = [
        (BASE_UTC + 1, math.nan),
        (BASE_UTC + 1, math.inf),
        (BASE_UTC + 1, -1.0),
        (True, BASE_MONO + 1.0),
    ]
    for bad_now in bad_clocks:
        d_bad = hp.authorize_operation(
            grant, caller, hp.OperationKind.STATUS_READ, revocation_checker=_no_revoke, now=bad_now
        )
        assert not d_bad.allowed and d_bad.reason_code == "clock_invalid"


@pytest.mark.parametrize(
    "bad_op",
    ["write", "delete", "contain", "block", "rule_deploy", "service_restart", "shell", None, 123],
)
def test_r2_denies_write_and_non_allowlisted_operations(bad_op: object) -> None:
    grant = _grant(scope=_scope(allowed_operations=frozenset({hp.OperationKind.STATUS_READ})))
    caller = _caller()
    now = (BASE_UTC + 5, BASE_MONO + 5.0)

    dec = hp.authorize_operation(grant, caller, bad_op, revocation_checker=_no_revoke, now=now)
    assert not dec.allowed and dec.reason_code == "operation_denied"

    dec_extra = hp.authorize_operation(
        grant,
        caller,
        hp.OperationKind.EVIDENCE_PRESERVE,
        revocation_checker=_no_revoke,
        evidence_root="ev-root-1",
        now=now,
    )
    assert not dec_extra.allowed and dec_extra.reason_code == "operation_denied"


@pytest.mark.parametrize(
    "args,expected_code",
    [
        ([], "command_not_allowlisted"),
        (["grep", "-n", "error", "/var/log/hunt/app.log"], "command_path_denied"),
        (["rg", "pattern", "/var/log/hunt/app.log"], "command_path_denied"),
        (["ls", "-l", "/var/log/hunt"], "command_path_denied"),
        (["/usr/bin/touch", "/var/log/hunt/file"], "command_not_allowlisted"),
        (["/usr/bin/sudo", "/bin/ls"], "command_not_allowlisted"),
        (["/usr/bin/python3.12", "-c", "pass"], "command_not_allowlisted"),
        (["/usr/bin/python3.12", "-c", "print(1)"], "shell_metachar_denied"),
        (["/bin/rm", "-rf", "/"], "command_not_allowlisted"),
        (["/usr/bin/sed", "-i", "s/a/b/", "/var/log/hunt/a"], "command_not_allowlisted"),
        (["/usr/bin/systemctl", "restart", "sshd"], "command_not_allowlisted"),
        (["/tmp/rg", "pattern", "/var/log/hunt/a"], "command_path_denied"),
        (["./rg", "pattern", "/var/log/hunt/a"], "command_path_denied"),
        (["/usr/local/bin/rg", "pattern", "/var/log/hunt/a"], "command_path_denied"),
        (["/usr/bin//grep", "pattern", "/var/log/hunt/a"], "command_path_denied"),
        (["../rg", "pattern", "/var/log/hunt/a"], "path_traversal_denied"),
        (["/bin/ls", "; rm -rf /"], "shell_metachar_denied"),
        (["/bin/ls", "&& echo pwn"], "shell_metachar_denied"),
        (["/bin/ls", "| cat /etc/passwd"], "shell_metachar_denied"),
        (["/bin/ls", "$(id)"], "shell_metachar_denied"),
        (["/bin/ls", "`id`"], "shell_metachar_denied"),
        (["/bin/ls", "> /tmp/out"], "shell_metachar_denied"),
        (["/bin/ls", "line1\nline2"], "shell_metachar_denied"),
        (["/bin/ls", "arg\x00evil"], "shell_metachar_denied"),
        (["/bin/cat", "../secret.txt"], "path_traversal_denied"),
        (["/usr/bin/rg", "secret"], "operand_required"),
        (["/usr/bin/grep", "secret"], "operand_required"),
        (["/bin/ls", "-l"], "operand_required"),
        (["/bin/cat"], "operand_required"),
        (["/usr/bin/grep", "-n", "secret", "/etc/shadow"], "operand_path_denied"),
        (["/bin/cat", "/root/.ssh/id_rsa"], "operand_path_denied"),
        (["/bin/cat", "relative.log"], "operand_path_denied"),
        (["/bin/ls", "-l", "/etc"], "operand_path_denied"),
        (["/usr/bin/grep", "-n", "secret", "--", "/etc/shadow"], "operand_path_denied"),
        (["/usr/bin/rg", "--pre=/tmp/payload", "pattern", "/var/log/hunt/a"], "flag_not_allowlisted"),
        (["/usr/bin/rg", "--pre", "/tmp/payload", "pattern", "/var/log/hunt/a"], "flag_not_allowlisted"),
        (["/usr/bin/grep", "--unknown-flag", "pat", "/var/log/hunt/a"], "flag_not_allowlisted"),
        (["/usr/bin/grep", "--line-number=1", "pat", "/var/log/hunt/a"], "flag_not_allowlisted"),
        (["/bin/ls", "-o", "out.txt"], "flag_not_allowlisted"),
        (["/usr/bin/grep", "--output=out.txt", "a", "/var/log/hunt/a"], "flag_not_allowlisted"),
        (["/usr/bin/grep", "--in-place=.bak", "a", "/var/log/hunt/a"], "flag_not_allowlisted"),
        (["/usr/bin/grep", "-exec", "sh"], "flag_not_allowlisted"),
    ],
)
def test_r2_h3_positive_command_allowlist_denies_unapproved_commands_and_flags(
    args: list[str], expected_code: str
) -> None:
    grant = _grant()
    dec = hp.authorize_operation(
        grant,
        _caller(),
        hp.OperationKind.STATUS_READ,
        revocation_checker=_no_revoke,
        command_args=args,
        now=(BASE_UTC + 5, BASE_MONO + 5.0),
    )
    assert not dec.allowed and dec.reason_code == expected_code


# --- R3 negatives: time bounds, window, H4 wildcards, limits, exhaustion, race, H5/H6 ---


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
        {"user_alias": "user-?"},
        {"user_alias": "%"},
        {"user_alias": ".*"},
        {"user_alias": ".+"},
        {"user_alias": "?"},
        {"user_alias": "ALL"},
        {"user_alias": "all"},
        {"user_alias": "ANY"},
        {"user_alias": "any"},
        {"user_alias": "AlL"},
        {"user_alias": "   "},
        {"user_alias": "user-a; DROP TABLE"},
        {"*": "user-a"},
        {"1bad_field": "user-a"},
    ],
)
def test_r3_h4_rejects_wildcard_and_unselective_queries_before_transport(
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

    tracker = hp.BudgetTracker(tmp_path / "conc", hp.BudgetLimits(max_queries=5, max_concurrent_reads=1))
    d1, r1 = tracker.reserve(grant, caller, _request(hits=10, bytes_limit=100, cost=1), now=now)
    assert d1.allowed and r1 is not None
    d2, r2 = tracker.reserve(grant, caller, _request(hits=10, bytes_limit=100, cost=1), now=now)
    assert not d2.allowed and d2.reason_code == "concurrency_exhausted" and r2 is None
    tracker.settle(grant.session_id, r1.reservation_id)
    d3, r3 = tracker.reserve(grant, caller, _request(hits=10, bytes_limit=100, cost=1), now=now)
    assert d3.allowed and r3 is not None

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


def test_r3_h6_settlement_rejects_negative_unknown_and_over_reserved_actuals(tmp_path: Path) -> None:
    grant = _grant(session_id="hunt-settle-001")
    caller = _caller()
    now = (BASE_UTC + 10, BASE_MONO + 10.0)
    tracker = hp.BudgetTracker(tmp_path / "settle", hp.BudgetLimits(max_queries=5, max_total_hits=200))

    dec, res = tracker.reserve(grant, caller, _request(hits=50, bytes_limit=1000, cost=5), now=now)
    assert dec.allowed and res is not None

    # Negative and unknown settlement inputs fail before mutating state
    with pytest.raises(ValueError):
        tracker.settle(grant.session_id, res.reservation_id, actual={"hits": -1})
    with pytest.raises(ValueError):
        tracker.settle(grant.session_id, res.reservation_id, actual={"bogus": 1})
    assert tracker.snapshot(grant.session_id)["in_flight"] == 1

    # Over-reserved actual raises BudgetExceededError, records actual usage, and revokes session fail-closed
    with pytest.raises(hp.BudgetExceededError):
        tracker.settle(grant.session_id, res.reservation_id, actual={"hits": 75, "bytes": 500, "cost": 5})

    snap = tracker.snapshot(grant.session_id)
    assert snap["revoked"] is True
    assert snap["hits_used"] == 75
    assert snap["in_flight"] == 0
    assert snap["reservations"] == {}

    d_after, r_after = tracker.reserve(grant, caller, _request(hits=1, bytes_limit=1, cost=1), now=now)
    assert not d_after.allowed and d_after.reason_code == "grant_revoked" and r_after is None


def test_r3_h5_and_f1_refuses_unsafe_storage_hardlinks_and_corrupt_reservations(tmp_path: Path) -> None:
    # Group-readable and special-bit directories rejected
    for label, mode in (("group-read", GROUP_READ_DIR_MODE), ("setgid", SETGID_DIR_MODE)):
        bad_dir = tmp_path / label
        bad_dir.mkdir(mode=DIR_MODE)
        os.chmod(bad_dir, mode)
        with pytest.raises(PermissionError):
            hp.BudgetTracker(bad_dir, hp.BudgetLimits())

    # Symlinked directory rejected
    real_dir = tmp_path / "real"
    real_dir.mkdir(mode=DIR_MODE)
    link_dir = tmp_path / "link"
    link_dir.symlink_to(real_dir)
    with pytest.raises(OSError):
        hp.BudgetTracker(link_dir, hp.BudgetLimits())

    # Hard-linked state file (st_nlink > 1) rejected
    hl_dir = tmp_path / "hardlink"
    hl_tracker = hp.BudgetTracker(hl_dir, hp.BudgetLimits())
    hl_tracker.revoke("hunt-session-001", now_utc=BASE_UTC)
    os.link(hl_dir / "budget-state.json", tmp_path / "extra-link.json")
    with pytest.raises(PermissionError):
        hl_tracker.snapshot("hunt-session-001")

    # Duplicate-key JSON rejected via bounded.loads
    dup_dir = tmp_path / "dup"
    dup_tracker = hp.BudgetTracker(dup_dir, hp.BudgetLimits())
    dup_file = dup_dir / "budget-state.json"
    dup_file.write_text('{"sessions":{},"sources":{},"sources":{}}', encoding="utf-8")
    os.chmod(dup_file, FILE_MODE)
    with pytest.raises(bounded.DuplicateKeyError):
        dup_tracker.snapshot("hunt-session-001")

    # Corrupt reservations entries rejected fail-closed on _load (H5)
    bad_states: list[dict[str, Any]] = [
        {
            "session_id": "hunt-session-001",
            "revoked": False,
            "revoked_at": None,
            "queries_used": 1,
            "hits_used": 10,
            "bytes_used": 10,
            "cost_used": 1,
            "in_flight": 0,  # mismatch with len(reservations)==1
            "reservations": {"res-1": {"hits": 10, "bytes": 10, "cost": 1}},
        },
        {
            "session_id": "hunt-session-001",
            "revoked": False,
            "revoked_at": None,
            "queries_used": 1,
            "hits_used": 10,
            "bytes_used": 10,
            "cost_used": 1,
            "in_flight": 1,
            "reservations": {"res-1": {"hits": True, "bytes": 10, "cost": 1}},  # bool instead of int
        },
        {
            "session_id": "hunt-session-001",
            "revoked": False,
            "revoked_at": None,
            "queries_used": 1,
            "hits_used": 5,  # less than reserved hits=10
            "bytes_used": 10,
            "cost_used": 1,
            "in_flight": 1,
            "reservations": {"res-1": {"hits": 10, "bytes": 10, "cost": 1}},
        },
        {
            "session_id": "hunt-session-001",
            "revoked": False,
            "revoked_at": None,
            "queries_used": 1,
            "hits_used": 10,
            "bytes_used": 10,
            "cost_used": 1,
            "in_flight": 1,
            "reservations": {"res-1": {"hits": 10, "bytes": 10}},  # missing cost key
        },
    ]
    for idx, payload in enumerate(bad_states):
        c_dir = tmp_path / f"bad-res-{idx}"
        c_tracker = hp.BudgetTracker(c_dir, hp.BudgetLimits())
        c_file = c_dir / "budget-state.json"
        c_file.write_text(json.dumps({"sessions": {"hunt-session-001": payload}, "sources": {}}), encoding="utf-8")
        os.chmod(c_file, FILE_MODE)
        with pytest.raises(ValueError):
            c_tracker.check_in_flight(_grant(), "res-1", now=(BASE_UTC + 5, BASE_MONO + 5.0))

    # FIFO as state file rejected without blocking
    fifo_dir = tmp_path / "fifo"
    fifo_tracker = hp.BudgetTracker(fifo_dir, hp.BudgetLimits())
    os.mkfifo(fifo_dir / "budget-state.json", FILE_MODE)
    with pytest.raises(bounded.NotRegularFileError):
        fifo_tracker.snapshot("hunt-session-001")


def test_copilot_storage_symlink_ancestor_dir_swap_and_parent_fsync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Thread 5120516876: symlinked ancestor above state_dir is refused
    real_parent = tmp_path / "real-parent"
    real_parent.mkdir(mode=DIR_MODE)
    link_parent = tmp_path / "link-parent"
    link_parent.symlink_to(real_parent)
    with pytest.raises(hp.PolicyStorageError):
        hp.BudgetTracker(link_parent / "state-dir", hp.BudgetLimits())

    # Thread 5120516888: replacing state_dir with a fresh 0700 directory fails closed
    pinned_dir = tmp_path / "pinned-state"
    tracker = hp.BudgetTracker(pinned_dir, hp.BudgetLimits())
    tracker.revoke("hunt-session-001", now_utc=BASE_UTC)
    assert tracker.is_revoked("hunt-session-001")

    moved_aside = tmp_path / "moved-aside"
    os.rename(pinned_dir, moved_aside)
    pinned_dir.mkdir(mode=DIR_MODE)
    with pytest.raises(hp.PolicyStorageError):
        tracker.is_revoked("hunt-session-001")

    # Thread 5120516900: os.fsync is called on parent dir_fd after os.replace
    events: list[str] = []
    real_replace = os.replace
    real_fsync = os.fsync

    def _spy_replace(*args: Any, **kwargs: Any) -> None:
        events.append("replace")
        real_replace(*args, **kwargs)

    def _spy_fsync(fd: int) -> None:
        mode = os.fstat(fd).st_mode
        events.append("fsync_dir" if stat.S_ISDIR(mode) else "fsync_file")
        real_fsync(fd)

    fsync_dir = tmp_path / "fsync-state"
    fsync_tracker = hp.BudgetTracker(fsync_dir, hp.BudgetLimits())
    monkeypatch.setattr(os, "replace", _spy_replace)
    monkeypatch.setattr(os, "fsync", _spy_fsync)
    fsync_tracker.revoke("hunt-fsync-001", now_utc=BASE_UTC)
    assert events == ["fsync_file", "replace", "fsync_dir"]


def test_copilot_shared_per_source_concurrency_and_rate_quotas_across_sessions(tmp_path: Path) -> None:
    # Thread 5120516912: two distinct sessions share per-source concurrency and query quotas
    state_dir = tmp_path / "shared-src"
    session_lim = hp.BudgetLimits(max_queries=5, max_concurrent_reads=5)
    source_lim = hp.BudgetLimits(max_queries=2, max_concurrent_reads=1)
    tracker = hp.BudgetTracker(state_dir, session_lim, source_limits=source_lim)

    grant_a = _grant(session_id="hunt-sess-a")
    grant_b = _grant(session_id="hunt-sess-b")
    caller = _caller()
    req = _request(source_alias="siem-prod-ro", hits=10, bytes_limit=1024, cost=1)
    now = (BASE_UTC + 10, BASE_MONO + 10.0)

    # Session A reserves the only concurrent slot on siem-prod-ro
    da, ra = tracker.reserve(grant_a, caller, req, now=now)
    assert da.allowed and ra is not None

    # Session B is denied by shared source concurrency cap
    db1, rb1 = tracker.reserve(grant_b, caller, req, now=now)
    assert not db1.allowed and db1.reason_code == "source_concurrency_exhausted" and rb1 is None

    # Settling Session A frees the source concurrency slot; Session B takes query 2 of 2
    tracker.settle(grant_a.session_id, ra.reservation_id, actual={"hits": 5, "bytes": 512, "cost": 1})
    db2, rb2 = tracker.reserve(grant_b, caller, req, now=now)
    assert db2.allowed and rb2 is not None
    tracker.settle(grant_b.session_id, rb2.reservation_id, actual={"hits": 5, "bytes": 512, "cost": 1})

    # Third query across sessions is denied by shared source max_queries=2
    da2, ra2 = tracker.reserve(grant_a, caller, req, now=now)
    assert not da2.allowed and da2.reason_code == "source_budget_exhausted" and ra2 is None
    assert tracker.source_snapshot("siem-prod-ro")["queries_used"] == 2
    assert tracker.source_snapshot("siem-prod-ro")["in_flight"] == 0


def test_daybreak_p1_1_refuses_escaping_symlink_under_approved_root(tmp_path: Path) -> None:
    approved_root = tmp_path / "approved-root"
    approved_root.mkdir(mode=DIR_MODE)
    outside = tmp_path / "outside"
    outside.mkdir(mode=DIR_MODE)
    secret = outside / "secret.txt"
    secret.write_text("top-secret", encoding="utf-8")
    link = approved_root / "link"
    link.symlink_to(secret)
    legit = approved_root / "app.log"
    legit.write_text("ok", encoding="utf-8")

    grant = _grant(scope=_scope(evidence_roots=frozenset({str(approved_root)})))
    now = (BASE_UTC + 5, BASE_MONO + 5.0)

    d_sym = hp.authorize_operation(
        grant,
        _caller(),
        hp.OperationKind.STATUS_READ,
        revocation_checker=_no_revoke,
        command_args=["/bin/cat", str(link)],
        now=now,
    )
    assert not d_sym.allowed and d_sym.reason_code == "operand_symlink_denied"

    d_ok = hp.authorize_operation(
        grant,
        _caller(),
        hp.OperationKind.STATUS_READ,
        revocation_checker=_no_revoke,
        command_args=["/bin/cat", str(legit)],
        now=now,
    )
    assert d_ok.allowed and d_ok.reason_code == "ok"


def test_daybreak_b1_1_and_l1_1_single_file_atomic_and_multi_source_release(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # B1-1: over-reservation settle on source-a revokes session and releases source-b in_flight slot
    state_dir = tmp_path / "multi-src"
    tracker = hp.BudgetTracker(
        state_dir,
        hp.BudgetLimits(max_queries=5, max_concurrent_reads=5),
        source_limits=hp.BudgetLimits(max_queries=5, max_concurrent_reads=1),
    )
    grant_1 = _grant(session_id="hunt-sess-1")
    grant_2 = _grant(session_id="hunt-sess-2")
    caller = _caller()
    now = (BASE_UTC + 10, BASE_MONO + 10.0)

    d_a, r_a = tracker.reserve(
        grant_1, caller, _request(source_alias="siem-prod-ro", hits=10, bytes_limit=100, cost=1), now=now
    )
    d_b, r_b = tracker.reserve(
        grant_1, caller, _request(source_alias="edr-ro", hits=10, bytes_limit=100, cost=1), now=now
    )
    assert d_a.allowed and r_a is not None and d_b.allowed and r_b is not None
    assert tracker.source_snapshot("edr-ro")["in_flight"] == 1

    with pytest.raises(hp.BudgetExceededError):
        tracker.settle(grant_1.session_id, r_a.reservation_id, actual={"hits": 25, "bytes": 100, "cost": 1})

    assert tracker.is_revoked(grant_1.session_id)
    assert tracker.source_snapshot("siem-prod-ro")["in_flight"] == 0
    assert tracker.source_snapshot("edr-ro")["in_flight"] == 0

    d_b2, r_b2 = tracker.reserve(
        grant_2, caller, _request(source_alias="edr-ro", hits=10, bytes_limit=100, cost=1), now=now
    )
    assert d_b2.allowed and r_b2 is not None

    # L1-1: single atomic os.replace; injected failure leaves both session and source unchanged
    atomic_dir = tmp_path / "atomic-fail"
    atomic_tracker = hp.BudgetTracker(atomic_dir, hp.BudgetLimits(max_queries=5, max_concurrent_reads=2))
    grant_3 = _grant(session_id="hunt-sess-3")
    req = _request(source_alias="siem-prod-ro", hits=10, bytes_limit=100, cost=1)

    replace_calls = 0
    real_replace = os.replace

    def _fail_replace(*args: Any, **kwargs: Any) -> None:
        nonlocal replace_calls
        replace_calls += 1
        raise OSError("simulated crash before replace")

    monkeypatch.setattr(os, "replace", _fail_replace)
    with pytest.raises(OSError, match="simulated crash"):
        atomic_tracker.reserve(grant_3, caller, req, now=now)
    assert replace_calls == 1

    monkeypatch.setattr(os, "replace", real_replace)
    assert atomic_tracker.snapshot(grant_3.session_id)["queries_used"] == 0
    assert atomic_tracker.source_snapshot("siem-prod-ro")["queries_used"] == 0
    assert atomic_tracker.source_snapshot("siem-prod-ro")["in_flight"] == 0


def test_daybreak_f1_1_migrates_legacy_budget_files_and_fails_closed_on_corrupt(tmp_path: Path) -> None:
    # Legacy revoked session + source files migrated atomically into budget-state.json
    mig_dir = tmp_path / "legacy-mig"
    mig_dir.mkdir(mode=DIR_MODE)
    legacy_sess = mig_dir / "hunt-old-001.budget.json"
    legacy_sess.write_text(
        json.dumps(
            {
                "session_id": "hunt-old-001",
                "revoked": True,
                "revoked_at": BASE_UTC,
                "queries_used": 2,
                "hits_used": 20,
                "bytes_used": 200,
                "cost_used": 2,
                "in_flight": 0,
                "reservations": {},
            }
        ),
        encoding="utf-8",
    )
    os.chmod(legacy_sess, FILE_MODE)
    legacy_src = mig_dir / "source.siem-prod-ro.budget.json"
    legacy_src.write_text(
        json.dumps(
            {
                "source_alias": "siem-prod-ro",
                "queries_used": 2,
                "hits_used": 20,
                "bytes_used": 200,
                "cost_used": 2,
                "in_flight": 0,
            }
        ),
        encoding="utf-8",
    )
    os.chmod(legacy_src, FILE_MODE)

    tracker = hp.BudgetTracker(mig_dir, hp.BudgetLimits())
    assert tracker.is_revoked("hunt-old-001") is True
    assert (mig_dir / "budget-state.json").exists()
    assert not legacy_sess.exists()
    assert not legacy_src.exists()
    assert tracker.source_snapshot("siem-prod-ro")["queries_used"] == 2

    # Corrupt legacy file fails closed with PolicyStorageError and is NOT deleted
    bad_dir = tmp_path / "legacy-corrupt"
    bad_dir.mkdir(mode=DIR_MODE)
    bad_legacy = bad_dir / "hunt-bad-001.budget.json"
    bad_legacy.write_text('{"session_id":"wrong-id","revoked":true}', encoding="utf-8")
    os.chmod(bad_legacy, FILE_MODE)
    bad_tracker = hp.BudgetTracker(bad_dir, hp.BudgetLimits())
    with pytest.raises(hp.PolicyStorageError):
        bad_tracker.is_revoked("hunt-bad-001")
    assert bad_legacy.exists()
    assert not (bad_dir / "budget-state.json").exists()


def test_daybreak_b1_2_prunes_expired_sessions_and_enforces_size_and_capacity_with_revoke_headroom(
    tmp_path: Path,
) -> None:
    # (a) Expired idle/revoked sessions older than HARD_MAX_TTL_SECONDS + 3600 are pruned automatically
    prune_dir = tmp_path / "prune-state"
    tracker = hp.BudgetTracker(prune_dir, hp.BudgetLimits(max_queries=5, max_concurrent_reads=2))
    tracker.revoke("hunt-stale-001", now_utc=BASE_UTC)
    assert tracker.is_revoked("hunt-stale-001")

    later = BASE_UTC + hp.HARD_MAX_TTL_SECONDS + 3601
    fresh_grant = _grant(session_id="hunt-fresh-001", now=(later, BASE_MONO + 8000.0))
    dec, res = tracker.reserve(
        fresh_grant,
        _caller(),
        _request(start_utc=later - 300, end_utc=later, hits=10, bytes_limit=100, cost=1),
        now=(later + 5, BASE_MONO + 8005.0),
    )
    assert dec.allowed and res is not None
    raw_store = bounded.loads((prune_dir / "budget-state.json").read_text(encoding="utf-8"))
    assert "hunt-stale-001" not in raw_store["sessions"]
    assert "hunt-fresh-001" in raw_store["sessions"]

    # (b) Hard pre-write size cap refuses oversized budget-state.json cleanly
    tiny_dir = tmp_path / "tiny-cap"
    tiny_tracker = hp.BudgetTracker(tiny_dir, hp.BudgetLimits(), max_state_bytes=120)
    with pytest.raises(hp.PolicyStorageError):
        tiny_tracker.reserve(
            _grant(session_id="hunt-big-001"),
            _caller(),
            _request(hits=10, bytes_limit=100, cost=1),
            now=(BASE_UTC + 5, BASE_MONO + 5.0),
        )
    assert not (tiny_dir / "budget-state.json").exists()

    # (c) Active session cap denies new sessions while revoke() succeeds and frees capacity for new grants (B1-3, B1-5)
    with pytest.raises(ValueError):
        hp.BudgetTracker(tmp_path / "bad-cap", hp.BudgetLimits(), max_active_sessions=513)

    cap_dir = tmp_path / "cap-sessions"
    cap_tracker = hp.BudgetTracker(
        cap_dir, hp.BudgetLimits(max_queries=5, max_concurrent_reads=2), max_active_sessions=1
    )
    g1 = _grant(session_id="hunt-cap-1")
    g2 = _grant(session_id="hunt-cap-2")
    d1, r1 = cap_tracker.reserve(
        g1, _caller(), _request(hits=10, bytes_limit=100, cost=1), now=(BASE_UTC + 5, BASE_MONO + 5.0)
    )
    assert d1.allowed and r1 is not None
    d2, r2 = cap_tracker.reserve(
        g2, _caller(), _request(hits=10, bytes_limit=100, cost=1), now=(BASE_UTC + 5, BASE_MONO + 5.0)
    )
    assert not d2.allowed and d2.reason_code == "session_capacity_exhausted" and r2 is None
    cap_tracker.revoke(g1.session_id, now_utc=BASE_UTC + 6)
    assert cap_tracker.is_revoked(g1.session_id) is True
    # Revoked g1 no longer counts toward active_sessions, so g2 is now admitted
    d2_after, r2_after = cap_tracker.reserve(
        g2, _caller(), _request(hits=10, bytes_limit=100, cost=1), now=(BASE_UTC + 7, BASE_MONO + 7.0)
    )
    assert d2_after.allowed and r2_after is not None

    # (d) Legacy migration enforces strict max_state_bytes without consuming revocation headroom (B1-4)
    mig_cap_dir = tmp_path / "legacy-tight"
    mig_cap_dir.mkdir(mode=DIR_MODE)
    leg_file = mig_cap_dir / "hunt-old-cap.budget.json"
    leg_file.write_text(
        json.dumps(
            {
                "session_id": "hunt-old-cap",
                "revoked": True,
                "revoked_at": BASE_UTC,
                "queries_used": 1,
                "hits_used": 10,
                "bytes_used": 100,
                "cost_used": 1,
                "in_flight": 0,
                "reservations": {},
            }
        ),
        encoding="utf-8",
    )
    os.chmod(leg_file, FILE_MODE)
    tight_mig = hp.BudgetTracker(mig_cap_dir, hp.BudgetLimits(), max_state_bytes=120)
    with pytest.raises(hp.PolicyStorageError):
        tight_mig.is_revoked("hunt-old-cap")
    assert leg_file.exists()
