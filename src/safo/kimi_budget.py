# SPDX-License-Identifier: Apache-2.0
"""Per-issue Kimi task limits and private spend receipts. The broker owns lease debits."""

from __future__ import annotations

import hashlib
import os
from collections.abc import Iterator
from contextlib import contextmanager

from safo import audit_chain, budgets
from safo.approvalbroker import leases
from safo.modes.budgets import default_state_dir


def budget_id(issue: str) -> str:
    """Derive a CLI-compatible task ID from the exact case-sensitive lease issue."""
    if type(issue) is not str or not leases._ISSUE.fullmatch(issue):
        raise budgets.BudgetError("invalid Kimi budget issue")
    return "kimi-" + hashlib.sha256(issue.encode()).hexdigest()[:32]


@contextmanager
def serialized(issue: str) -> Iterator[None]:
    """Hold through preflight, approval, provider call and recording, without blocking unrelated tasks."""
    with budgets._locked_state_dir(default_state_dir(os.environ) / budget_id(issue), create=True):
        yield


def _delta(tokens: int, retry: bool) -> budgets.BudgetDelta:
    if type(retry) is not bool or type(tokens) is not int or not 0 <= tokens <= budgets.METRIC_LIMIT_MAX["max_tokens"]:
        raise budgets.BudgetError("invalid Kimi usage")
    return budgets.BudgetDelta(tokens=tokens, tool_calls=1, turns=1, retries=int(retry))


def _audit(task: str, event: str, **details: object) -> None:
    # The audit chain rejects secret-shaped keys, including "tokens". Use explicit units.
    directory = default_state_dir(os.environ) / task
    try:
        os.close(budgets._open_state_dir(directory, create=True))
        audit_chain.append(
            directory / "usage.jsonl", event, "safo-kimi-run", details, lock_timeout=budgets.LOCK_TIMEOUT_SECONDS
        )
    except (OSError, audit_chain.AuditChainError):
        raise budgets.BudgetError("Kimi usage audit failed") from None


@contextmanager
def reserve(issue: str, tokens: int, retry: bool) -> Iterator[budgets.RequestReservation]:
    """Reserve worst-case usage and validate audit storage before requesting approval."""
    task = budget_id(issue)
    with budgets.reserve_request(default_state_dir(os.environ), task, _delta(tokens, retry)) as reservation:
        _audit(task, "kimi-preflight", projected_units=tokens, retry=retry)
        yield reservation


def record(issue: str, tokens: int, retry: bool, estimated: int, actual: int | None, lease_id: str) -> None:
    """Record one approved attempt. For unknown usage pass the projection and actual=None."""
    task = budget_id(issue)
    _delta(tokens, retry)
    if type(lease_id) is not str or not leases._ID.fullmatch(lease_id):
        raise budgets.BudgetError("invalid Kimi lease ID")
    for amount in (estimated,) if actual is None else (estimated, actual):
        if type(amount) is not int or not 0 <= amount <= 2**53 - 1:
            raise budgets.BudgetError("invalid Kimi spend")
    _audit(
        task,
        "kimi-usage",
        units=tokens,
        retry=retry,
        lease_sha256=hashlib.sha256(lease_id.encode()).hexdigest(),
        estimated_micro_usd=estimated,
        actual_micro_usd=actual,
    )
