# SPDX-License-Identifier: Apache-2.0
from pathlib import Path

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
    with pytest.raises(budgets.BudgetError, match="not initialized"):
        kimi_budget.check(ISSUE, 1, False)
    initialize(state, max_turns=5)
    with pytest.raises(budgets.BudgetError, match="max_tokens"):
        kimi_budget.check(ISSUE, 1, False)
    with pytest.raises(budgets.BudgetError, match="not initialized"):
        kimi_budget.check("example/demo#4", 1, False)
    with pytest.raises(budgets.BudgetError, match="issue"):
        kimi_budget.budget_id("../../oops")


def test_projection_and_actual_usage(state: Path) -> None:
    initialize(state, max_tokens=100)
    with kimi_budget.serialized(ISSUE):
        kimi_budget.check(ISSUE, 90, False)
        kimi_budget.record(ISSUE, 25, False, 100, 37, LEASE)
    task = kimi_budget.budget_id(ISSUE)
    ledger = state / task / "usage.jsonl"
    detail = audit_chain.latest_matching(ledger, lambda r: True, lock_timeout=1)
    assert detail and detail["detail"]["actual_micro_usd"] == 37
    assert detail["detail"]["estimated_micro_usd"] == 100
    assert LEASE not in ledger.read_text() and ISSUE not in ledger.read_text()
    with pytest.raises(budgets.BudgetError, match="max_tokens"):
        kimi_budget.check(ISSUE, 76, False)
    kimi_budget.check(ISSUE, 75, True)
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
    with pytest.raises(budgets.BudgetError, match="tripped"):
        kimi_budget.check(ISSUE, 1, False)


def test_tampered_ledger_prevents_next_call(state: Path) -> None:
    initialize(state, max_tokens=100)
    kimi_budget.check(ISSUE, 25, False)
    ledger = state / kimi_budget.budget_id(ISSUE) / "usage.jsonl"
    ledger.write_bytes(b"broken")
    with pytest.raises(budgets.BudgetError, match="audit"):
        kimi_budget.check(ISSUE, 25, False)


def test_same_issue_lock_is_bounded(state: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    initialize(state, max_tokens=100)
    monkeypatch.setattr(budgets, "LOCK_TIMEOUT_SECONDS", 0.01)
    with (
        kimi_budget.serialized(ISSUE),
        pytest.raises(budgets.BudgetError, match="timed out"),
        kimi_budget.serialized(ISSUE),
    ):
        pytest.fail("overlapping attempts")


def test_fail_closed_before_debit(monkeypatch: pytest.MonkeyPatch) -> None:
    def verdict(*args: object, **kwargs: object) -> budgets.BudgetVerdict:
        return budgets.BudgetVerdict(
            verdict="warn",
            scope="task",
            budget_id=kimi_budget.budget_id(ISSUE),
            soft_warn_pct=75,
            limits=budgets.BudgetLimits(max_tokens=100).to_dict(),
            used=dict.fromkeys(budgets.USAGE_KEYS, 80),
            effective_wall_seconds=0,
            warn_reasons=(),
            trip_reasons=(),
            tripped=False,
            reset_count=0,
        )

    def unavailable(*args: object, **kwargs: object) -> int:
        raise OSError("untrusted content")

    monkeypatch.setattr(budgets, "check_budget", verdict)
    monkeypatch.setattr(budgets, "_open_state_dir", unavailable)
    with pytest.raises(budgets.BudgetError, match="exceed max_tokens"):
        kimi_budget.check(ISSUE, 21, False)
    with pytest.raises(budgets.BudgetError, match=r"^Kimi usage audit failed$"):
        kimi_budget.check(ISSUE, 20, False)
