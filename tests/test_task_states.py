# SPDX-License-Identifier: Apache-2.0
"""Tests for caller-bound task state machine and bounded AUTH_REQUIRED/INPUT_REQUIRED suspend/resume."""

from __future__ import annotations

import json
import threading

import pytest

from safo.task_states import (
    LEGAL_TRANSITIONS,
    MAX_SUSPEND_TTL,
    TERMINAL_STATES,
    AuthGrantAuthority,
    CallerBindingError,
    InvalidTransitionError,
    TaskCoordinator,
    TaskExpiredError,
    TaskNotFoundError,
    TaskState,
    TaskStateError,
)


class _ManualClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def test_full_auth_suspend_resume_and_complete_lifecycle() -> None:
    clock = _ManualClock(1000.0)
    coord, authority = TaskCoordinator.create_with_authority(clock=clock)
    binding = coord.create_task("worker-alpha")

    snap0 = coord.snapshot_task(binding.task_id, binding.caller_id, binding.binding_mac)
    assert snap0["state"] == TaskState.PENDING.value
    assert snap0["terminal"] is False
    assert snap0["transition_count"] == 0

    clock.advance(1.0)
    assert coord.start_task(binding.task_id, binding.caller_id, binding.binding_mac) == TaskState.RUNNING

    clock.advance(4.0)
    meta = coord.suspend_for_auth(
        binding.task_id,
        binding.caller_id,
        binding.binding_mac,
        scope="github:pr:merge",
        reason="owner approval required",
        ttl_seconds=120,
    )
    assert meta.state == TaskState.AUTH_REQUIRED
    assert meta.scope == "github:pr:merge"
    assert meta.expires_at == 1125.0
    assert meta.ttl_seconds == 120

    grant_id = authority.issue_grant(binding.task_id, scope="github:pr:merge")
    clock.advance(45.0)
    resumed = coord.resume_task(binding.task_id, binding.caller_id, binding.binding_mac, grant_id=grant_id)
    assert resumed == TaskState.RUNNING

    clock.advance(10.0)
    done = coord.complete_task(binding.task_id, binding.caller_id, binding.binding_mac)
    assert done == TaskState.COMPLETED

    snap_final = coord.snapshot_task(binding.task_id, binding.caller_id, binding.binding_mac)
    assert snap_final["state"] == "completed"
    assert snap_final["terminal"] is True
    assert snap_final["has_grant"] is True
    assert snap_final["transition_count"] == 4


def test_input_required_suspend_and_resume_without_grant() -> None:
    clock = _ManualClock(2000.0)
    coord, _ = TaskCoordinator.create_with_authority(clock=clock)
    binding = coord.create_task("worker-beta")
    coord.start_task(binding.task_id, binding.caller_id, binding.binding_mac)

    meta = coord.suspend_for_input(
        binding.task_id,
        binding.caller_id,
        binding.binding_mac,
        reason="clarify target environment",
        ttl_seconds=300,
    )
    assert meta.state == TaskState.INPUT_REQUIRED
    assert meta.scope == "user_input"
    assert meta.expires_at == 2300.0

    clock.advance(100.0)
    state = coord.resume_task(binding.task_id, binding.caller_id, binding.binding_mac, grant_id=None)
    assert state == TaskState.RUNNING


def test_cross_caller_hijack_suspend_inspect_and_resume_rejected_gap38() -> None:
    clock = _ManualClock(3000.0)
    coord, authority = TaskCoordinator.create_with_authority(clock=clock)
    victim = coord.create_task("worker-victim")
    attacker = coord.create_task("worker-attacker")
    coord.start_task(victim.task_id, victim.caller_id, victim.binding_mac)

    # Revert-proof: attacker cannot suspend victim's running task without victim's binding MAC.
    with pytest.raises(CallerBindingError):
        coord.suspend_for_auth(
            victim.task_id,
            victim.caller_id,
            attacker.binding_mac,
            scope="fido2:sign",
            reason="hijack suspend",
            ttl_seconds=60,
        )

    coord.suspend_for_auth(
        victim.task_id,
        victim.caller_id,
        victim.binding_mac,
        scope="fido2:sign",
        reason="hardware key touch needed",
        ttl_seconds=60,
    )
    grant_id = authority.issue_grant(victim.task_id, scope="fido2:sign")

    # Revert-proof: attacker cannot inspect victim's snapshot without victim's binding MAC.
    with pytest.raises(CallerBindingError):
        coord.snapshot_task(victim.task_id, attacker.caller_id, attacker.binding_mac)
    with pytest.raises(CallerBindingError):
        coord.snapshot_task(victim.task_id, victim.caller_id, "0" * 64)

    # Revert-proof (Gap 38): another worker cannot hijack or resume victim's task_id.
    for bad_caller, bad_mac in (
        (attacker.caller_id, attacker.binding_mac),
        (attacker.caller_id, victim.binding_mac),
        (victim.caller_id, "0" * 64),
    ):
        with pytest.raises(CallerBindingError):
            coord.resume_task(victim.task_id, bad_caller, bad_mac, grant_id=grant_id)

    # A different coordinator's MAC for the same (task_id, caller_id) fails closed.
    other_coord, _ = TaskCoordinator.create_with_authority(clock=clock)
    other_binding = other_coord.create_task(victim.caller_id, task_id=victim.task_id)
    with pytest.raises(CallerBindingError):
        coord.resume_task(victim.task_id, victim.caller_id, other_binding.binding_mac, grant_id=grant_id)

    assert coord.snapshot_task(victim.task_id, victim.caller_id, victim.binding_mac)["state"] == "auth_required"


def test_worker_cannot_self_approve_without_authority() -> None:
    clock = _ManualClock(3500.0)
    coord, authority = TaskCoordinator.create_with_authority(clock=clock)
    binding = coord.create_task("worker-self")
    coord.start_task(binding.task_id, binding.caller_id, binding.binding_mac)
    coord.suspend_for_auth(
        binding.task_id,
        binding.caller_id,
        binding.binding_mac,
        scope="fido2:merge",
        reason="needs independent approval",
        ttl_seconds=60,
    )

    # Revert-proof: TaskCoordinator stores only a one-way hash; passing the hash fails closed.
    assert not hasattr(coord, "issue_auth_grant")
    assert not hasattr(coord, "_approver_token")
    forged_authority = AuthGrantAuthority(coord, coord._approver_token_hash)
    with pytest.raises(CallerBindingError, match="approver"):
        forged_authority.issue_grant(binding.task_id, scope="fido2:merge")

    # Legitimate independent authority succeeds.
    grant_id = authority.issue_grant(binding.task_id, scope="fido2:merge")
    assert coord.resume_task(binding.task_id, binding.caller_id, binding.binding_mac, grant_id=grant_id) == "running"


def test_expired_suspend_reflected_in_snapshot_and_fails_closed() -> None:
    clock = _ManualClock(4000.0)
    coord, authority = TaskCoordinator.create_with_authority(clock=clock)
    binding = coord.create_task("worker-exp")
    coord.start_task(binding.task_id, binding.caller_id, binding.binding_mac)
    coord.suspend_for_auth(
        binding.task_id,
        binding.caller_id,
        binding.binding_mac,
        scope="egress:api",
        reason="lease expired check",
        ttl_seconds=30,
    )
    grant_id = authority.issue_grant(binding.task_id, scope="egress:api")

    clock.advance(30.0)
    snap = coord.snapshot_task(binding.task_id, binding.caller_id, binding.binding_mac)
    assert snap["state"] == TaskState.EXPIRED.value
    assert snap["terminal"] is True

    with pytest.raises(InvalidTransitionError):
        coord.resume_task(binding.task_id, binding.caller_id, binding.binding_mac, grant_id=grant_id)


def test_resume_after_expiry_raises_task_expired_error() -> None:
    clock = _ManualClock(4500.0)
    coord, _ = TaskCoordinator.create_with_authority(clock=clock)
    binding = coord.create_task("worker-exp2")
    coord.start_task(binding.task_id, binding.caller_id, binding.binding_mac)
    coord.suspend_for_input(
        binding.task_id,
        binding.caller_id,
        binding.binding_mac,
        reason="wait for user",
        ttl_seconds=10,
    )
    clock.advance(10.0)
    with pytest.raises(TaskExpiredError, match="expired"):
        coord.resume_task(binding.task_id, binding.caller_id, binding.binding_mac)


def test_auth_required_refuses_forged_missing_or_replayed_grant_id() -> None:
    clock = _ManualClock(5000.0)
    coord, authority = TaskCoordinator.create_with_authority(clock=clock)
    binding = coord.create_task("worker-grant")
    coord.start_task(binding.task_id, binding.caller_id, binding.binding_mac)
    coord.suspend_for_auth(
        binding.task_id,
        binding.caller_id,
        binding.binding_mac,
        scope="fido2:approve",
        reason="needs grant",
        ttl_seconds=60,
    )

    for bad_grant in (None, "", "   ", "grant-invented-by-caller"):
        with pytest.raises(TaskStateError):
            coord.resume_task(binding.task_id, binding.caller_id, binding.binding_mac, grant_id=bad_grant)

    with pytest.raises(TaskStateError, match="scope"):
        authority.issue_grant(binding.task_id, scope="other:scope")

    grant_id = authority.issue_grant(binding.task_id, scope="fido2:approve")
    assert coord.resume_task(binding.task_id, binding.caller_id, binding.binding_mac, grant_id=grant_id) == "running"

    coord.suspend_for_auth(
        binding.task_id,
        binding.caller_id,
        binding.binding_mac,
        scope="fido2:approve",
        reason="second approval",
        ttl_seconds=60,
    )
    with pytest.raises(TaskStateError):
        coord.resume_task(binding.task_id, binding.caller_id, binding.binding_mac, grant_id=grant_id)


def test_terminal_states_immutable_eviction_and_nonce_prevents_mac_reuse() -> None:
    for state in TERMINAL_STATES:
        assert LEGAL_TRANSITIONS[state] == frozenset()

    clock = _ManualClock(100.0)
    coord, _ = TaskCoordinator.create_with_authority(
        clock=clock, max_active_tasks=4, max_terminal_history=2, max_tasks_per_caller=2
    )

    bindings = []
    for idx in range(4):
        b = coord.create_task("w-loop", task_id=f"task-{idx}")
        coord.start_task(b.task_id, b.caller_id, b.binding_mac)
        coord.complete_task(b.task_id, b.caller_id, b.binding_mac)
        bindings.append(b)

    with pytest.raises(InvalidTransitionError):
        coord.cancel_task(bindings[-1].task_id, bindings[-1].caller_id, bindings[-1].binding_mac)
    with pytest.raises(TaskNotFoundError):
        coord.snapshot_task(bindings[0].task_id, bindings[0].caller_id, bindings[0].binding_mac)

    # Revert-proof: recreating evicted task_id for same caller mints a fresh nonce so old MAC fails.
    recreated = coord.create_task("w-loop", task_id="task-0")
    assert recreated.binding_mac != bindings[0].binding_mac
    with pytest.raises(CallerBindingError):
        coord.start_task("task-0", "w-loop", bindings[0].binding_mac)

    # Per-caller active limit blocks one caller from exhausting the whole coordinator.
    coord.create_task("w-a")
    coord.create_task("w-a")
    with pytest.raises(TaskStateError, match="limit"):
        coord.create_task("w-a")


def test_invalid_transitions_ttl_bounds_and_clock_regression() -> None:
    clock = _ManualClock(6000.0)
    coord, _ = TaskCoordinator.create_with_authority(clock=clock)
    binding = coord.create_task("worker-bounds")

    with pytest.raises(InvalidTransitionError):
        coord.suspend_for_auth(
            binding.task_id, binding.caller_id, binding.binding_mac, scope="s:1", reason="too early", ttl_seconds=60
        )

    coord.start_task(binding.task_id, binding.caller_id, binding.binding_mac)

    for bad_ttl in (0, -5, MAX_SUSPEND_TTL + 1, True):
        with pytest.raises(TaskStateError, match="ttl_seconds"):
            coord.suspend_for_auth(
                binding.task_id,
                binding.caller_id,
                binding.binding_mac,
                scope="s:1",
                reason="bad ttl",
                ttl_seconds=bad_ttl,
            )

    clock.now = 5999.0
    with pytest.raises(TaskStateError, match="regressed"):
        coord.snapshot_task(binding.task_id, binding.caller_id, binding.binding_mac)


def test_snapshot_and_repr_contain_zero_secrets_or_mac_keys() -> None:
    clock = _ManualClock(7000.0)
    coord, authority = TaskCoordinator.create_with_authority(clock=clock)
    binding = coord.create_task("worker-snap")
    coord.start_task(binding.task_id, binding.caller_id, binding.binding_mac)
    coord.suspend_for_auth(
        binding.task_id,
        binding.caller_id,
        binding.binding_mac,
        scope="fido2:lease",
        reason="confirm action",
        ttl_seconds=60,
    )
    grant_id = authority.issue_grant(binding.task_id, scope="fido2:lease")
    coord.resume_task(binding.task_id, binding.caller_id, binding.binding_mac, grant_id=grant_id)

    snap = coord.snapshot_task(binding.task_id, binding.caller_id, binding.binding_mac)
    serialized = json.dumps(snap)

    # Revert-proof: snapshot, binding repr, authority repr, and coordinator repr never leak secrets.
    assert binding.binding_mac not in serialized
    assert grant_id not in serialized
    assert coord._mac_key.hex() not in serialized
    assert authority._approver_token not in serialized
    assert authority._approver_token not in str(coord.__dict__)
    assert binding.binding_mac not in repr(binding)
    assert coord._mac_key.hex() not in repr(coord)
    assert authority._approver_token not in repr(coord)
    assert authority._approver_token not in repr(authority)


def test_fail_and_cancel_at_expiry_boundary_raise_task_expired_and_sweep_expired() -> None:
    clock = _ManualClock(8000.0)
    coord, _ = TaskCoordinator.create_with_authority(clock=clock)

    b_fail = coord.create_task("worker-t1")
    coord.start_task(b_fail.task_id, b_fail.caller_id, b_fail.binding_mac)
    coord.suspend_for_input(b_fail.task_id, b_fail.caller_id, b_fail.binding_mac, reason="wait", ttl_seconds=20)

    b_cancel = coord.create_task("worker-t2")
    coord.start_task(b_cancel.task_id, b_cancel.caller_id, b_cancel.binding_mac)
    coord.suspend_for_auth(
        b_cancel.task_id, b_cancel.caller_id, b_cancel.binding_mac, scope="s:1", reason="wait", ttl_seconds=20
    )

    b_sweep = coord.create_task("worker-t3")
    coord.start_task(b_sweep.task_id, b_sweep.caller_id, b_sweep.binding_mac)
    coord.suspend_for_input(b_sweep.task_id, b_sweep.caller_id, b_sweep.binding_mac, reason="wait", ttl_seconds=20)

    clock.advance(20.0)
    with pytest.raises(TaskExpiredError, match="expired"):
        coord.fail_task(b_fail.task_id, b_fail.caller_id, b_fail.binding_mac, reason="late fail")
    assert coord.snapshot_task(b_fail.task_id, b_fail.caller_id, b_fail.binding_mac)["state"] == "expired"

    with pytest.raises(TaskExpiredError, match="expired"):
        coord.cancel_task(b_cancel.task_id, b_cancel.caller_id, b_cancel.binding_mac, reason="late cancel")
    assert coord.snapshot_task(b_cancel.task_id, b_cancel.caller_id, b_cancel.binding_mac)["state"] == "expired"

    assert coord.sweep_expired() == 1
    assert coord.sweep_expired() == 0
    assert coord.snapshot_task(b_sweep.task_id, b_sweep.caller_id, b_sweep.binding_mac)["state"] == "expired"


def test_concurrent_single_use_grant_and_per_caller_cap_thread_safety() -> None:
    clock = _ManualClock(9000.0)
    coord, authority = TaskCoordinator.create_with_authority(clock=clock, max_active_tasks=10, max_tasks_per_caller=3)
    binding = coord.create_task("worker-race")
    coord.start_task(binding.task_id, binding.caller_id, binding.binding_mac)
    coord.suspend_for_auth(
        binding.task_id, binding.caller_id, binding.binding_mac, scope="fido2:sign", reason="race", ttl_seconds=60
    )
    grant_id = authority.issue_grant(binding.task_id, scope="fido2:sign")

    n_threads = 8
    barrier = threading.Barrier(n_threads)
    results: list[str] = []
    results_lock = threading.Lock()

    def _race_resume() -> None:
        barrier.wait()
        try:
            coord.resume_task(binding.task_id, binding.caller_id, binding.binding_mac, grant_id=grant_id)
            outcome = "ok"
        except TaskStateError:
            outcome = "err"
        with results_lock:
            results.append(outcome)

    threads = [threading.Thread(target=_race_resume) for _ in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert results.count("ok") == 1
    assert results.count("err") == n_threads - 1

    # Concurrent create_task respects per-caller active cap (3 max for "worker-cap").
    cap_barrier = threading.Barrier(n_threads)
    cap_results: list[str] = []

    def _race_create() -> None:
        cap_barrier.wait()
        try:
            coord.create_task("worker-cap")
            outcome = "ok"
        except TaskStateError:
            outcome = "err"
        with results_lock:
            cap_results.append(outcome)

    cap_threads = [threading.Thread(target=_race_create) for _ in range(n_threads)]
    for t in cap_threads:
        t.start()
    for t in cap_threads:
        t.join()

    assert cap_results.count("ok") == 3
    assert cap_results.count("err") == n_threads - 3
