# SPDX-License-Identifier: Apache-2.0
"""Run the standalone entry point with a real task budget and fixture-signed broker store."""

import io
import json
import sys
import time
from pathlib import Path
from typing import Any
from unittest.mock import Mock, call, patch

import pytest

from agentsdata import agents_dict
from safo import agentsfile, audit_chain, budgets, kimi_budget, kimi_transport
from safo import kimi_overflow as runner
from safo.approvalbroker.client import ApprovalBrokerClient
from safo.approvalbroker.leases import LeaseStore
from test_approval_leases import ISSUE, SCOPE, FakeSigner, grant
from test_key_ux import mapped_system_owners as mapped_system_owners

KEY = "fixture-only-opaque-key"
SECRET = "ghp" + "_" + "A1b2C3d4" * 5


def reply(text: str = "answer") -> tuple[int, bytes]:
    return 200, json.dumps(
        {
            "choices": [{"message": {"content": text}}],
            "usage": {"prompt_tokens": 5, "completion_tokens": 4, "total_tokens": 9},
        }
    ).encode()


class Route:
    def __init__(self, home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(runner, "account_home", lambda: home)
        monkeypatch.setenv("XDG_STATE_HOME", str(home))
        monkeypatch.delenv("SAFO_DRAFT_DENY_FILE", raising=False)
        monkeypatch.setenv("SAFO_DRAFT_DENY", "private-project")
        self.config = home / ".config" / "safo" / "kimi.json"
        self.config.parent.mkdir(parents=True)
        self.config.write_text(
            json.dumps({"model": "kimi-test", "prices": {"kimi-test": {"input": 1000001, "output": 2000000}}})
        )
        self.config.chmod(0o600)
        self.store = LeaseStore(home / "leases", FakeSigner(), allow_same_uid_for_tests=True)
        self.state = home / "safo" / "budgets"
        self.state.mkdir(parents=True, mode=0o700)
        self.task = kimi_budget.budget_id(ISSUE)
        self.ledger = self.state / self.task / "usage.jsonl"
        budgets.init_budget(
            self.state, scope="task", budget_id=self.task, limits=budgets.BudgetLimits(max_tokens=50000)
        )
        self.authorize = Mock(side_effect=self.consume)
        self.key = Mock(return_value=KEY)
        self.send = Mock(return_value=reply())
        self.sleep = Mock()
        monkeypatch.setattr(ApprovalBrokerClient, "authorize_brokered_action", self.authorize)
        monkeypatch.setattr(kimi_transport, "get_key", self.key)
        monkeypatch.setattr(kimi_transport, "post", self.send)
        monkeypatch.setattr(time, "sleep", self.sleep)

    def consume(self, scope: str, issue: str, cost: str, *, lease_id: str) -> dict[str, Any]:
        return self.store.consume_lease(lease_id, scope, issue, cost)

    def run(self, lease: str | None, trusted: str | None = "public", prompt: str = "Explain addition") -> int:
        argv = ["--issue", ISSUE, "--max-tokens", "100"]
        if lease:
            argv.extend(["--lease-id", lease])
        if trusted:
            argv.extend(["--data-class", trusted])
        with patch.object(sys, "stdin", io.StringIO(prompt)):
            return runner.main(argv)

    def no_delivery(self) -> None:
        self.key.assert_not_called()
        self.send.assert_not_called()


@pytest.fixture
def route(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Route:
    return Route(tmp_path, monkeypatch)


@pytest.mark.parametrize(
    "case", ["missing", "unknown", "expired", "revoked", "issue", "scope", "calls", "cost", "offline"]
)
def test_lease_refusal_precedes_credentials(route: Route, case: str, monkeypatch: pytest.MonkeyPatch) -> None:
    store = route.store
    ident = grant(
        store,
        issues=["acme/demo#13" if case == "issue" else ISSUE],
        scope=["branch-push" if case == "scope" else SCOPE],
        max_calls=1,
    )
    if case == "expired":
        end = store.verify(ident, SCOPE, ISSUE)["expires_at"]
        monkeypatch.setattr(time, "time", lambda: end)
    elif case == "revoked":
        store.revoke(ident)
    elif case == "calls":
        store.consume_lease(ident, SCOPE, ISSUE)
    elif case == "cost":
        ident = grant(store)
        store.consume_lease(ident, SCOPE, ISSUE, "1.25")
    elif case == "offline":
        route.authorize.side_effect = ConnectionError
    elif case == "unknown":
        ident = "0" * 32
    assert route.run(None if case == "missing" else ident) == 2
    route.no_delivery()
    assert route.authorize.call_count == int(case != "missing")


@pytest.mark.parametrize(
    "trusted,prompt",
    [
        ("private", "data_class: public"),
        ("sensitive", "hello"),
        (None, "data_class: public"),
        ("public", "classification: sensitive"),
        ("internal", "data_class: private"),
        ("public", "mail someone@example.org"),
        ("public", SECRET),
        ("public", "private-project"),
    ],
)
def test_privacy_before_debit(route: Route, trusted: str | None, prompt: str) -> None:
    assert route.run(grant(route.store), trusted, prompt) == 2
    route.authorize.assert_not_called()
    route.no_delivery()


@pytest.mark.parametrize("trusted", ["public", "internal"])
def test_exact_debit_and_usage(route: Route, trusted: str, capsys: pytest.CaptureFixture[str]) -> None:
    ident = grant(route.store)
    assert route.run(ident, trusted, "Explain café") == 0
    assert capsys.readouterr().out == "answer\n"
    route.key.assert_called_once_with("ai-keys")
    base, body, key = route.send.call_args.args
    assert (base, key) == (kimi_transport.DEFAULT_BASE, KEY)
    assert json.loads(body)["messages"] == [{"role": "user", "content": "Explain café"}]
    estimated = len(body) + 64 + 200 + 1
    route.authorize.assert_called_once_with(SCOPE, ISSUE, f"0.{estimated:06d}", lease_id=ident)
    assert route.store.list()[0]["budget_usd_spent"] == estimated
    record = audit_chain.latest_matching(route.ledger, lambda row: True, lock_timeout=1)
    assert record and record["detail"]["actual_micro_usd"] == 14
    assert record["detail"]["estimated_micro_usd"] == estimated
    verdict = budgets.check_budget(route.state, scope="task", budget_id=route.task)
    assert verdict.used["tokens"] == 9


@pytest.mark.parametrize("text", [KEY, "someone@example.org", SECRET, "private-project"])
def test_output_scrub(route: Route, text: str, capsys: pytest.CaptureFixture[str]) -> None:
    route.send.return_value = reply(text)
    assert route.run(grant(route.store)) == 0
    terminal = capsys.readouterr()
    assert "REDACTED" in terminal.out
    assert text not in terminal.out + terminal.err + route.ledger.read_text() + route.store.ledger.read_text()


@pytest.mark.parametrize("status", [301, 307, 401, 500, 200, None])
def test_no_replay_or_error_echo(route: Route, status: int | None, capsys: pytest.CaptureFixture[str]) -> None:
    if status is None:
        route.send.side_effect = TimeoutError(KEY)
    else:
        route.send.return_value = (status, KEY.encode())
    assert route.run(grant(route.store)) == 2
    route.send.assert_called_once()
    route.authorize.assert_called_once()
    terminal = capsys.readouterr()
    assert terminal.out == ""
    assert KEY not in terminal.err + route.ledger.read_text() + route.store.ledger.read_text()


def test_retries_require_new_debits(route: Route) -> None:
    route.send.side_effect = [(429, b""), (503, b""), reply()]
    assert route.run(grant(route.store, max_calls=3)) == 0
    assert route.sleep.call_args_list == [call(1), call(2)]
    assert route.authorize.call_count == route.key.call_count == route.send.call_count == 3
    assert route.store.list()[0]["calls_used"] == 3


def test_retry_denied_when_calls_exhausted(route: Route) -> None:
    route.send.return_value = (429, b"")
    assert route.run(grant(route.store, max_calls=1)) == 2
    assert route.authorize.call_count == 2
    route.key.assert_called_once()
    route.send.assert_called_once()


@pytest.mark.parametrize("classification", ["public", "private", "sensitive", "missing", "disabled"])
def test_repository_policy(route: Route, classification: str) -> None:
    doc = agents_dict().copy()
    if classification != "missing":
        doc["repos"] = {
            "acme/demo": {
                "stage": "development",
                "data_class": "public" if classification == "disabled" else classification,
            }
        }
    if classification == "disabled":
        doc["dlp"] = {"provider_allowlist": {"public": ["local"]}}
    path = route.config.with_name("agents.yaml")
    path.write_text(json.dumps(doc))
    path.chmod(0o600)
    agentsfile.load_agents_merged(path, None)
    if classification in ("private", "sensitive"):
        assert route.run(grant(route.store), "public") == 2
    result = route.run(grant(route.store), None)
    if classification == "public":
        assert result == 0
        route.send.assert_called_once()
    else:
        assert result == 2
        route.authorize.assert_not_called()
        route.no_delivery()


def test_insufficient_task_budget_before_debit(route: Route) -> None:
    budgets.record_usage(route.state, scope="task", budget_id=route.task, delta=budgets.BudgetDelta(tokens=49999))
    assert route.run(grant(route.store)) == 2
    route.authorize.assert_not_called()
    route.no_delivery()
