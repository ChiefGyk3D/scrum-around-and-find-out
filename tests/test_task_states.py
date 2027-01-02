# SPDX-License-Identifier: Apache-2.0
"""Tests for caller-bound task state machine and bounded AUTH_REQUIRED/INPUT_REQUIRED suspend/resume."""

from __future__ import annotations

import json

import pytest

from safo.task_states import (
    LEGAL_TRANSITIONS,
    MAX_SUSPEND_TTL,
    TERMINAL_STATES,
    CallerBindingError,
    InvalidTransitionError,
    TaskCoordinator,
    TaskExpiredError,
    TaskNotFoundError,
    TaskState,
    TaskStateError,
)


def test_full_auth_suspend_resume_and_complete_lifecycle() -> None:
    coord = TaskCoordinator()
    binding = coord.create_task("worker-alpha", now=1000.0)

    snap0 = coord.snapshot_task(binding.task_id)
    assert snap0["state"] == TaskState.PENDING.value
    assert snap0["terminal"] is False
    assert snap0["transition_count"] == 0

    assert coord.start_task(binding.task_id, binding.caller_id, binding.binding_mac, now=1001.0) == TaskState.RUNNING

    meta = coord.suspend_for_auth(
        binding.task_id,
        binding.caller_id,
        scope="github:pr:merge",
        reason="owner approval required",
        ttl_seconds=120,
        now=1005.0,
    )
    assert meta.state == TaskState.AUTH_REQUIRED
    assert meta.scope == "github:pr:merge"
    assert meta.expires_at == 1125.0
    assert meta.ttl_seconds == 120

    resumed = coord.resume_task(
        binding.task_id,
        binding.caller_id,
        binding.binding_mac,
        grant_id="grant-2027-01-02-001",
        now=1050.0,
    )
    assert resumed == TaskState.RUNNING

    done = coord.complete_task(binding.task_id, binding.caller_id, binding.binding_mac, now=1060.0)
    assert done == TaskState.COMPLETED

    snap_final = coord.snapshot_task(binding.task_id)
    assert snap_final["state"] == "completed"
    assert snap_final["terminal"] is True
    assert snap_final["has_grant"] is True
    assert snap_final["transition_count"] == 4


def test_input_required_suspend_and_resume_without_grant() -> None:
    coord = TaskCoordinator()
    binding = coord.create_task("worker-beta", now=2000.0)
    coord.start_task(binding.task_id, binding.caller_id, binding.binding_mac, now=2001.0)

    meta = coord.suspend_for_input(
        binding.task_id,
        binding.caller_id,
        reason="clarify target environment",
        ttl_seconds=300,
        now=2002.0,
    )
    assert meta.state == TaskState.INPUT_REQUIRED
    assert meta.scope == "user_input"
    assert meta.expires_at == 2302.0

    state = coord.resume_task(
        binding.task_id,
        binding.caller_id,
        binding.binding_mac,
        grant_id=None,
        now=2100.0,
    )
    assert state == TaskState.RUNNING


def test_cross_caller_hijack_rejected_gap38() -> None:
    coord = TaskCoordinator()
    victim = coord.create_task("worker-victim", now=3000.0)
    attacker = coord.create_task("worker-attacker", now=3000.0)

    coord.start_task(victim.task_id, victim.caller_id, victim.binding_mac, now=3001.0)
    coord.suspend_for_auth(
        victim.task_id,
        victim.caller_id,
        scope="fido2:sign",
        reason="hardware key touch needed",
        ttl_seconds=60,
        now=3002.0,
    )

    # Revert-proof (Gap 38): another worker cannot hijack or resume victim's task_id.
    with pytest.raises(CallerBindingError):
        coord.resume_task(
            victim.task_id,
            attacker.caller_id,
            attacker.binding_mac,
            grant_id="grant-hijack",
            now=3010.0,
        )

    # Even presenting victim's MAC with attacker's caller_id fails closed.
    with pytest.raises(CallerBindingError):
        coord.resume_task(
            victim.task_id,
            attacker.caller_id,
            victim.binding_mac,
            grant_id="grant-hijack",
            now=3010.0,
        )

    # Presenting a forged MAC for victim's caller_id also fails closed.
    forged_mac = "0" * 64
    with pytest.raises(CallerBindingError):
        coord.resume_task(
            victim.task_id,
            victim.caller_id,
            forged_mac,
            grant_id="grant-hijack",
            now=3010.0,
        )

    # A different coordinator's MAC for the same (task_id, caller_id) fails closed.
    other_coord = TaskCoordinator()
    other_binding = other_coord.create_task(victim.caller_id, task_id=victim.task_id, now=3000.0)
    with pytest.raises(CallerBindingError):
        coord.resume_task(
            victim.task_id,
            victim.caller_id,
            other_binding.binding_mac,
            grant_id="grant-cross-coord",
            now=3010.0,
        )

    # Victim's task remains safely in AUTH_REQUIRED.
    assert coord.snapshot_task(victim.task_id)["state"] == TaskState.AUTH_REQUIRED.value


def test_expired_suspend_auto_transitions_to_expired_and_fails_closed() -> None:
    coord = TaskCoordinator()
    binding = coord.create_task("worker-exp", now=4000.0)
    coord.start_task(binding.task_id, binding.caller_id, binding.binding_mac, now=4001.0)
    coord.suspend_for_auth(
        binding.task_id,
        binding.caller_id,
        scope="egress:api",
        reason="lease expired check",
        ttl_seconds=30,
        now=4002.0,
    )

    # At exact boundary (4002 + 30 = 4032.0), fail closed and transition to EXPIRED.
    with pytest.raises(TaskExpiredError, match="expired"):
        coord.resume_task(
            binding.task_id,
            binding.caller_id,
            binding.binding_mac,
            grant_id="grant-late",
            now=4032.0,
        )

    snap = coord.snapshot_task(binding.task_id)
    assert snap["state"] == TaskState.EXPIRED.value
    assert snap["terminal"] is True

    # Revert-proof: once EXPIRED, the task cannot be resumed even with an earlier timestamp.
    with pytest.raises(InvalidTransitionError):
        coord.resume_task(
            binding.task_id,
            binding.caller_id,
            binding.binding_mac,
            grant_id="grant-late",
            now=4010.0,
        )


def test_auth_required_resume_refuses_missing_or_empty_grant_id() -> None:
    coord = TaskCoordinator()
    binding = coord.create_task("worker-grant", now=5000.0)
    coord.start_task(binding.task_id, binding.caller_id, binding.binding_mac, now=5001.0)
    coord.suspend_for_auth(
        binding.task_id,
        binding.caller_id,
        scope="fido2:approve",
        reason="needs grant",
        ttl_seconds=60,
        now=5002.0,
    )

    for bad_grant in (None, "", "   ", "bad grant with spaces"):
        with pytest.raises(TaskStateError, match="grant_id"):
            coord.resume_task(
                binding.task_id,
                binding.caller_id,
                binding.binding_mac,
                grant_id=bad_grant,
                now=5010.0,
            )

    # Task must still be in AUTH_REQUIRED (failed closed, did not transition).
    assert coord.snapshot_task(binding.task_id)["state"] == TaskState.AUTH_REQUIRED.value


def test_terminal_states_are_immutable() -> None:
    for state in TERMINAL_STATES:
        assert LEGAL_TRANSITIONS[state] == frozenset()

    coord = TaskCoordinator()
    # COMPLETED
    b_done = coord.create_task("w-done", now=100.0)
    coord.start_task(b_done.task_id, b_done.caller_id, b_done.binding_mac, now=101.0)
    coord.complete_task(b_done.task_id, b_done.caller_id, b_done.binding_mac, now=102.0)
    with pytest.raises(InvalidTransitionError):
        coord.cancel_task(b_done.task_id, b_done.caller_id, b_done.binding_mac, now=103.0)
    with pytest.raises(InvalidTransitionError):
        coord.fail_task(b_done.task_id, b_done.caller_id, b_done.binding_mac, reason="late", now=103.0)

    # FAILED
    b_fail = coord.create_task("w-fail", now=100.0)
    coord.fail_task(b_fail.task_id, b_fail.caller_id, b_fail.binding_mac, reason="boom", now=101.0)
    with pytest.raises(InvalidTransitionError):
        coord.start_task(b_fail.task_id, b_fail.caller_id, b_fail.binding_mac, now=102.0)

    # CANCELLED
    b_cancel = coord.create_task("w-cancel", now=100.0)
    coord.cancel_task(b_cancel.task_id, b_cancel.caller_id, b_cancel.binding_mac, now=101.0)
    with pytest.raises(InvalidTransitionError):
        coord.start_task(b_cancel.task_id, b_cancel.caller_id, b_cancel.binding_mac, now=102.0)


def test_invalid_transitions_and_ttl_bounds_rejected() -> None:
    coord = TaskCoordinator()
    binding = coord.create_task("worker-bounds", now=6000.0)

    # Cannot suspend from PENDING directly.
    with pytest.raises(InvalidTransitionError):
        coord.suspend_for_auth(
            binding.task_id,
            binding.caller_id,
            scope="s:1",
            reason="too early",
            ttl_seconds=60,
            now=6001.0,
        )

    coord.start_task(binding.task_id, binding.caller_id, binding.binding_mac, now=6001.0)

    # Invalid TTLs (zero, negative, over MAX_SUSPEND_TTL, bool).
    for bad_ttl in (0, -5, MAX_SUSPEND_TTL + 1, True):
        with pytest.raises(TaskStateError, match="ttl_seconds"):
            coord.suspend_for_auth(
                binding.task_id,
                binding.caller_id,
                scope="s:1",
                reason="bad ttl",
                ttl_seconds=bad_ttl,
                now=6002.0,
            )

    # Backdated now on resume is refused.
    coord.suspend_for_input(
        binding.task_id,
        binding.caller_id,
        reason="need choice",
        ttl_seconds=60,
        now=6010.0,
    )
    with pytest.raises(TaskStateError, match="precede"):
        coord.resume_task(
            binding.task_id,
            binding.caller_id,
            binding.binding_mac,
            now=6005.0,
        )

    # Unknown task raises TaskNotFoundError.
    with pytest.raises(TaskNotFoundError):
        coord.snapshot_task("task-does-not-exist")


def test_snapshot_and_repr_contain_zero_secrets_or_mac_keys() -> None:
    coord = TaskCoordinator()
    binding = coord.create_task("worker-snap", now=7000.0)
    coord.start_task(binding.task_id, binding.caller_id, binding.binding_mac, now=7001.0)
    coord.suspend_for_auth(
        binding.task_id,
        binding.caller_id,
        scope="fido2:lease",
        reason="confirm action",
        ttl_seconds=60,
        now=7002.0,
    )
    secret_grant = "grant-opaque-987654321"
    coord.resume_task(
        binding.task_id,
        binding.caller_id,
        binding.binding_mac,
        grant_id=secret_grant,
        now=7010.0,
    )

    snap = coord.snapshot_task(binding.task_id)
    serialized = json.dumps(snap)

    # Revert-proof: snapshot, binding repr, and coordinator repr never leak secrets or raw MAC keys.
    assert binding.binding_mac not in serialized
    assert secret_grant not in serialized
    assert coord._mac_key.hex() not in serialized
    assert binding.binding_mac not in repr(binding)
    assert coord._mac_key.hex() not in repr(coord)
