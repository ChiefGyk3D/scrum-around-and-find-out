# SPDX-License-Identifier: Apache-2.0
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

import pytest

from safo import audit_chain, budgets, kimi_budget
from test_key_ux import mapped_system_owners as mapped_system_owners

ISSUE = "example/demo#3"
LEASE = "a" * 32


@pytest.fixture
def state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    (tmp_path / "safo" / "budgets").mkdir(parents=True, mode=0o700)
    return tmp_path / "safo" / "budgets"


def initialize(state: Path, **limits: int) -> None:
    budgets.init_budget(
        state, scope="task", budget_id=kimi_budget.budget_id(ISSUE), limits=budgets.BudgetLimits(**limits)
    )


def test_requires_task_and_token_ceiling(state: Path) -> None:
    with pytest.raises(budgets.BudgetError, match="not initialized"), kimi_budget.reserve(ISSUE, 1, False):
        pytest.fail("unexpected reservation")
    initialize(state, max_turns=5)
    with pytest.raises(budgets.BudgetError, match="max_tokens"), kimi_budget.reserve(ISSUE, 1, False):
        pytest.fail("unexpected reservation")
    with pytest.raises(budgets.BudgetError, match="not initialized"), kimi_budget.reserve("example/demo#4", 1, False):
        pytest.fail("unexpected reservation")
    with pytest.raises(budgets.BudgetError, match="issue"):
        kimi_budget.budget_id("../../oops")


def test_projection_and_actual_usage(state: Path) -> None:
    initialize(state, max_tokens=100)
    with kimi_budget.serialized(ISSUE), kimi_budget.reserve(ISSUE, 100, False) as reservation:
        assert budgets.check_budget(state, scope="task", budget_id=kimi_budget.budget_id(ISSUE)).tripped
        reservation.sent = True
        reservation.tokens = 25
        kimi_budget.record(ISSUE, 25, False, 100, 37, LEASE)
    task = kimi_budget.budget_id(ISSUE)
    ledger = state / task / "usage.jsonl"
    detail = audit_chain.latest_matching(ledger, lambda r: True, lock_timeout=1)
    assert detail and detail["detail"]["actual_micro_usd"] == 37
    assert detail["detail"]["estimated_micro_usd"] == 100
    assert LEASE not in ledger.read_text() and ISSUE not in ledger.read_text()
    with pytest.raises(budgets.BudgetError, match="max_tokens"), kimi_budget.reserve(ISSUE, 76, False):
        pytest.fail("unexpected reservation")
    with kimi_budget.reserve(ISSUE, 75, True) as reservation:
        reservation.sent = True
        kimi_budget.record(ISSUE, 75, True, 95, None, LEASE)
    result = budgets.check_budget(state, scope="task", budget_id=task)
    assert result.tripped and result.used == {
        "tokens": 100,
        "turns": 2,
        "tool_calls": 2,
        "retries": 1,
        "wall_seconds": 0,
        "subagents": 0,
    }
    detail = audit_chain.latest_matching(ledger, lambda r: True, lock_timeout=1)
    assert detail and detail["detail"]["actual_micro_usd"] is None
    with pytest.raises(budgets.BudgetError, match="tripped"), kimi_budget.reserve(ISSUE, 1, False):
        pytest.fail("unexpected reservation")


def test_tampered_ledger_prevents_next_call(state: Path) -> None:
    initialize(state, max_tokens=100)
    with kimi_budget.reserve(ISSUE, 25, False):
        pass
    ledger = state / kimi_budget.budget_id(ISSUE) / "usage.jsonl"
    ledger.write_bytes(b"broken")
    with pytest.raises(budgets.BudgetError, match="audit"), kimi_budget.reserve(ISSUE, 25, False):
        pytest.fail("unexpected reservation")


def test_same_issue_lock_is_bounded(state: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    initialize(state, max_tokens=100)
    monkeypatch.setattr(budgets, "LOCK_TIMEOUT_SECONDS", 0.01)
    with (
        kimi_budget.serialized(ISSUE),
        pytest.raises(budgets.BudgetError, match="timed out"),
        kimi_budget.serialized(ISSUE),
    ):
        pytest.fail("overlapping attempts")


def test_concurrent_reservations_share_limit(state: Path) -> None:
    initialize(state, max_tokens=100)
    start = Barrier(2, timeout=5)

    def attempt() -> bool:
        start.wait()
        try:
            with kimi_budget.reserve(ISSUE, 60, False) as reservation:
                reservation.sent = True
        except budgets.BudgetError as exc:
            assert "exceed max_tokens" in str(exc)
            return False
        return True

    with ThreadPoolExecutor(max_workers=2) as pool:
        attempts = [pool.submit(attempt) for _ in range(2)]
        assert sorted(f.result(timeout=10) for f in attempts) == [False, True]
    result = budgets.check_budget(state, scope="task", budget_id=kimi_budget.budget_id(ISSUE))
    assert result.used["tokens"] == 60


def test_refund_before_send_preserves_other_usage(state: Path) -> None:
    initialize(state, max_tokens=100, max_retries=1)
    task = kimi_budget.budget_id(ISSUE)
    with pytest.raises(ValueError, match="refused"), kimi_budget.reserve(ISSUE, 80, True):
        result = budgets.record_usage(state, scope="task", budget_id=task, delta=budgets.BudgetDelta(tokens=10))
        assert result.tripped and result.used["tokens"] == 90
        raise ValueError("refused")
    result = budgets.check_budget(state, scope="task", budget_id=task)
    assert not result.tripped and result.used == {**dict.fromkeys(budgets.USAGE_KEYS, 0), "tokens": 10}


def test_no_refund_across_reset(state: Path) -> None:
    initialize(state, max_tokens=100)
    task = kimi_budget.budget_id(ISSUE)
    with pytest.raises(budgets.BudgetError, match="reset"), kimi_budget.reserve(ISSUE, 80, False):
        budgets.reset_budget(state, scope="task", budget_id=task, reason="new task")
        budgets.record_usage(state, scope="task", budget_id=task, delta=budgets.BudgetDelta(tokens=90))
    assert budgets.check_budget(state, scope="task", budget_id=task).used["tokens"] == 90


def test_fail_closed_before_debit(state: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    initialize(state, max_tokens=20)

    def unavailable(*args: object, **kwargs: object) -> int:
        raise OSError("untrusted content")

    monkeypatch.setattr(audit_chain, "append", unavailable)
    with pytest.raises(budgets.BudgetError, match="exceed max_tokens"), kimi_budget.reserve(ISSUE, 21, False):
        pytest.fail("unexpected reservation")
    with pytest.raises(budgets.BudgetError, match=r"^Kimi usage audit failed$"), kimi_budget.reserve(ISSUE, 20, False):
        pytest.fail("unexpected reservation")
    assert budgets.check_budget(state, scope="task", budget_id=kimi_budget.budget_id(ISSUE)).used["tokens"] == 0
