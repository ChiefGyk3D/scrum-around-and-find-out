# SPDX-License-Identifier: Apache-2.0
"""Run the SubQ overflow runner with a real task budget and fixture-signed broker store."""

import datetime as dt
import io
import json
import sys
import time
from pathlib import Path
from typing import Any
from unittest.mock import Mock, call, patch

import pytest

from agentsdata import agents_dict
from safo import agentsfile, audit_chain, budgets, cli, kimi_budget, subq_transport
from safo import subq_overflow as runner
from safo.approvalbroker.client import ApprovalBrokerClient
from safo.approvalbroker.leases import LeaseStore
from test_approval_leases import ISSUE, FakeSigner, grant
from test_key_ux import mapped_system_owners as mapped_system_owners

SCOPE = "subq-api-overflow"
KEY = "fixture-only-subq-opaque-key"
SECRET = "ghp" + "_" + "A1b2C3d4" * 5


def reply(text: str = "answer") -> tuple[int, bytes]:
    return 200, json.dumps(
        {
            "choices": [{"message": {"content": text}}],
            "usage": {"prompt_tokens": 5, "completion_tokens": 4, "total_tokens": 9},
        }
    ).encode()


def grant_subq(store: LeaseStore, **options: Any) -> str:
    defaults: dict[str, Any] = {"scope": [SCOPE]}
    return grant(store, **{**defaults, **options})


class Route:
    def __init__(self, home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(runner, "account_home", lambda: home)
        monkeypatch.setenv("XDG_STATE_HOME", str(home))
        monkeypatch.delenv("SAFO_DRAFT_DENY_FILE", raising=False)
        monkeypatch.setenv("SAFO_DRAFT_DENY", "private-project")
        self.config = home / ".config" / "safo" / "subq.json"
        self.config.parent.mkdir(parents=True)
        self.config.write_text(
            json.dumps(
                {
                    "model": "subq-savant-1.5",
                    "prices": {
                        "subq-savant-1.5": {"input": 100_000, "output": 500_000},
                        "subq-savant-1.4": {"input": 100_000, "output": 500_000},
                    },
                }
            )
        )
        self.config.chmod(0o600)
        self.base = self.config.with_name("agents.yaml")
        doc = agents_dict()
        doc["repos"] = {"acme/demo": {"stage": "development", "data_class": "public"}}
        self.base.write_text(json.dumps(doc))
        self.base.chmod(0o600)
        self.store = LeaseStore(home / "leases", FakeSigner(), allow_same_uid_for_tests=True)
        self.state = home / "safo" / "budgets"
        self.state.mkdir(parents=True, mode=0o700)
        self.task = kimi_budget.budget_id(ISSUE, prefix="subq")
        self.ledger = self.state / self.task / "usage.jsonl"
        budgets.init_budget(
            self.state, scope="task", budget_id=self.task, limits=budgets.BudgetLimits(max_tokens=50000)
        )
        self.authorize = Mock(side_effect=self.consume)
        self.key = Mock(return_value=KEY)
        self.send = Mock(return_value=reply())
        self.sleep = Mock()
        monkeypatch.setattr(ApprovalBrokerClient, "authorize_brokered_action", self.authorize)
        monkeypatch.setattr(subq_transport, "get_key", self.key)
        monkeypatch.setattr(subq_transport, "post", self.send)
        monkeypatch.setattr(time, "sleep", self.sleep)

    def consume(self, scope: str, issue: str, cost: str, *, lease_id: str) -> dict[str, Any]:
        return self.store.consume_lease(lease_id, scope, issue, cost)

    def run(
        self,
        lease: str | None,
        trusted: str | None = "public",
        prompt: str = "Explain addition",
        extra: list[str] | None = None,
    ) -> int:
        argv = ["--issue", ISSUE, "--max-tokens", "100"]
        if lease:
            argv.extend(["--lease-id", lease])
        if trusted:
            argv.extend(["--data-class", trusted])
        if extra:
            argv.extend(extra)
        with patch.object(sys, "stdin", io.StringIO(prompt)):
            return runner.main(argv)

    def no_delivery(self) -> None:
        self.key.assert_not_called()
        self.send.assert_not_called()


@pytest.fixture
def route(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Route:
    return Route(tmp_path, monkeypatch)


def test_budget_id_prefix_and_offline_print(route: Route, capsys: pytest.CaptureFixture[str]) -> None:
    assert route.task.startswith("subq-")
    assert route.task != kimi_budget.budget_id(ISSUE)
    assert runner.main(["--issue", ISSUE, "--print-budget-id"]) == 0
    assert capsys.readouterr().out.strip() == route.task
    route.authorize.assert_not_called()
    route.no_delivery()


@pytest.mark.parametrize(
    "case",
    ["missing", "unknown", "expired", "revoked", "issue", "scope-kimi", "scope-push", "calls", "cost", "offline"],
)
def test_lease_refusal_precedes_credentials(route: Route, case: str, monkeypatch: pytest.MonkeyPatch) -> None:
    store = route.store
    scope = SCOPE
    if case == "scope-kimi":
        scope = "kimi-api-overflow"
    elif case == "scope-push":
        scope = "branch-push"
    ident = grant_subq(
        store,
        issues=["acme/demo#13" if case == "issue" else ISSUE],
        scope=[scope],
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
        ident = grant_subq(store)
        store.consume_lease(ident, SCOPE, ISSUE, "1.25")
    elif case == "offline":
        route.authorize.side_effect = ConnectionError
    elif case == "unknown":
        ident = "0" * 32
    assert route.run(None if case == "missing" else ident) == 2
    route.no_delivery()
    assert route.authorize.call_count == int(case != "missing")


@pytest.mark.parametrize("ttl,expired", [("1h", True), ("2h", False)])
def test_lease_across_utc_midnight(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ttl: str, expired: bool) -> None:
    now = dt.datetime(2026, 12, 31, 23, 30, tzinfo=dt.UTC).timestamp()
    monkeypatch.setattr(time, "time", lambda: now)
    monkeypatch.setattr(agentsfile, "_today", lambda: dt.datetime.fromtimestamp(time.time(), dt.UTC).date())
    route = Route(tmp_path, monkeypatch)
    ident = grant_subq(route.store, ttl=ttl)
    before = budgets.check_budget(route.state, scope="task", budget_id=route.task).used

    now += 3600
    assert route.run(ident) == (2 if expired else 0)
    route.authorize.assert_called_once()
    lease = route.store.list()[0]
    used = budgets.check_budget(route.state, scope="task", budget_id=route.task).used
    record = audit_chain.latest_matching(route.ledger, lambda row: row["event"] == "subq-usage", lock_timeout=1)
    if expired:
        route.no_delivery()
        assert lease["calls_used"] == lease["budget_usd_spent"] == 0
        assert used == before
        assert record is None
    else:
        route.send.assert_called_once()
        assert lease["calls_used"] == 1 and lease["budget_usd_spent"] > 0
        # 5 * 100_000 + 4 * 500_000 = 2_500_000 -> ceil(/ 1_000_000) = 3 microdollars
        assert record and record["detail"]["actual_micro_usd"] == 3
        assert record["detail"]["units"] == used["tokens"] == 9


@pytest.mark.parametrize(
    "trusted,prompt",
    [
        ("internal", "Explain addition"),
        ("private", "data_class: public"),
        ("sensitive", "hello"),
        ("public", "data_class: internal"),
        ("public", "sensitivity: internal"),
        ("public", "classification: sensitive"),
        ("public", "data_class: private"),
        ("public", "mail someone@example.org"),
        ("public", SECRET),
        ("public", "private-project"),
    ],
)
def test_privacy_and_public_only_before_debit(route: Route, trusted: str | None, prompt: str) -> None:
    assert route.run(grant_subq(route.store), trusted, prompt) == 2
    route.authorize.assert_not_called()
    route.no_delivery()


@pytest.mark.parametrize(
    "model,input_rate,output_rate",
    [
        ("subq-savant-latest", 100_000, 500_000),
        ("subq-savant-preview", 100_000, 500_000),
        ("subq-snap-1.3", 100_000, 500_000),
        ("subq-unverified", 1_000_000, 4_000_000),
        ("subq-savant-1.5", 99_999, 500_000),
        ("subq-savant-1.5", 100_000, 499_999),
        ("subq-savant-1.4", 99_999, 500_000),
        ("subq-savant-1.4", 100_000, 499_999),
    ],
)
def test_unverified_pricing_before_debit(
    route: Route, model: str, input_rate: int, output_rate: int, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(runner.UnverifiedPricing):
        runner.Config(model, subq_transport.DEFAULT_BASE, "ai-keys", input_rate, output_rate)
    prices = {model: {"input": input_rate, "output": output_rate}}
    route.config.write_text(json.dumps({"model": model, "prices": prices}))
    assert route.run(grant_subq(route.store)) == 2
    route.authorize.assert_not_called()
    route.no_delivery()
    terminal = capsys.readouterr()
    assert "verified price floors" in terminal.err
    assert model not in terminal.err + terminal.out


@pytest.mark.parametrize(
    "model,input_rate,output_rate",
    [
        ("subq-savant-1.5", 100_000, 500_000),
        ("subq-savant-1.4", 100_000, 500_000),
    ],
)
def test_verified_price_floors_accepted(route: Route, model: str, input_rate: int, output_rate: int) -> None:
    prices = {model: {"input": input_rate, "output": output_rate}}
    route.config.write_text(json.dumps({"model": model, "prices": prices}))
    assert route.run(grant_subq(route.store)) == 0
    route.authorize.assert_called_once()


@pytest.mark.parametrize(
    "tier,expected_model",
    [
        ("savant", "subq-savant-1.5"),
        ("legacy", "subq-savant-1.4"),
    ],
)
def test_tier_resolves_to_pinned_model(route: Route, tier: str, expected_model: str) -> None:
    assert route.run(grant_subq(route.store), extra=["--tier", tier]) == 0
    _, body, _ = route.send.call_args.args
    assert json.loads(body)["model"] == expected_model


def test_tier_missing_price_refuses_without_fallback(route: Route, capsys: pytest.CaptureFixture[str]) -> None:
    prices = {"subq-savant-1.5": {"input": 100_000, "output": 500_000}}
    route.config.write_text(json.dumps({"model": "subq-savant-1.5", "prices": prices}))
    assert route.run(grant_subq(route.store), extra=["--tier", "legacy"]) == 2
    route.authorize.assert_not_called()
    route.no_delivery()
    assert "verified price floors" in capsys.readouterr().err


def test_model_and_tier_mutually_exclusive(route: Route) -> None:
    with pytest.raises(SystemExit) as exc:
        route.run(grant_subq(route.store), extra=["--model", "subq-savant-1.5", "--tier", "savant"])
    assert exc.value.code == 2
    route.authorize.assert_not_called()
    route.no_delivery()
    with pytest.raises(ValueError, match="cannot specify both"):
        runner.resolve_model("subq-savant-1.5", "savant")


def test_exact_debit_and_usage(route: Route, capsys: pytest.CaptureFixture[str]) -> None:
    ident = grant_subq(route.store)
    assert route.run(ident, "public", "Explain cafe") == 0
    assert capsys.readouterr().out == "answer\n"
    route.key.assert_called_once_with("ai-keys")
    base, body, key = route.send.call_args.args
    assert (base, key) == (subq_transport.DEFAULT_BASE, KEY)
    assert json.loads(body)["messages"] == [{"role": "user", "content": "Explain cafe"}]
    inputs = len(body) + 64
    estimated = (100_000 * inputs + 500_000 * 100 + 1_000_000 - 1) // 1_000_000
    route.authorize.assert_called_once_with(SCOPE, ISSUE, f"0.{estimated:06d}", lease_id=ident)
    assert route.store.list()[0]["budget_usd_spent"] == estimated
    record = audit_chain.latest_matching(route.ledger, lambda row: True, lock_timeout=1)
    assert record and record["event"] == "subq-usage"
    assert record["detail"]["actual_micro_usd"] == 3
    assert record["detail"]["estimated_micro_usd"] == estimated
    verdict = budgets.check_budget(route.state, scope="task", budget_id=route.task)
    assert verdict.used["tokens"] == 9


@pytest.mark.parametrize("text", [KEY, "someone@example.org", SECRET, "private-project"])
def test_output_scrub(route: Route, text: str, capsys: pytest.CaptureFixture[str]) -> None:
    route.send.return_value = reply(text)
    assert route.run(grant_subq(route.store)) == 0
    terminal = capsys.readouterr()
    assert "REDACTED" in terminal.out
    assert text not in terminal.out + terminal.err + route.ledger.read_text() + route.store.ledger.read_text()


@pytest.mark.parametrize("status", [301, 307, 401, 500, 200, None])
def test_no_replay_or_error_echo(route: Route, status: int | None, capsys: pytest.CaptureFixture[str]) -> None:
    if status is None:
        route.send.side_effect = TimeoutError(KEY)
    else:
        route.send.return_value = (status, KEY.encode())
    assert route.run(grant_subq(route.store)) == 2
    route.send.assert_called_once()
    route.authorize.assert_called_once()
    terminal = capsys.readouterr()
    assert terminal.out == ""
    assert KEY not in terminal.err + route.ledger.read_text() + route.store.ledger.read_text()


def test_retries_require_new_debits(route: Route) -> None:
    route.send.side_effect = [(429, b""), (503, b""), reply()]
    assert route.run(grant_subq(route.store, max_calls=3)) == 0
    assert route.sleep.call_args_list == [call(1), call(2)]
    assert route.authorize.call_count == route.key.call_count == route.send.call_count == 3
    assert route.store.list()[0]["calls_used"] == 3


def test_retry_denied_when_calls_exhausted(route: Route) -> None:
    route.send.return_value = (429, b"")
    assert route.run(grant_subq(route.store, max_calls=1)) == 2
    assert route.authorize.call_count == 2
    route.key.assert_called_once()
    route.send.assert_called_once()


@pytest.mark.parametrize("trusted", [None, "public"])
def test_missing_base_cannot_be_supplied_by_prompt_or_flag(route: Route, trusted: str | None) -> None:
    route.base.unlink()
    assert route.run(grant_subq(route.store), trusted, "data_class: public") == 2
    route.authorize.assert_not_called()
    route.no_delivery()


@pytest.mark.parametrize(
    "case",
    ["unbound", "implicit", "invalid", "internal", "private", "disabled", "restricted-internal", "restricted-private"],
)
def test_public_flag_cannot_supply_or_upgrade_binding(route: Route, case: str) -> None:
    doc = json.loads(route.base.read_text())
    repo = doc["repos"]["acme/demo"]
    overlay: dict[str, Any] = {"repos": {"acme/demo": {"stage": "development", "data_class": "public"}}}
    if case == "unbound":
        doc["repos"] = {}
    elif case == "implicit":
        del repo["data_class"]
    elif case in ("invalid", "internal", "private"):
        repo["data_class"] = case
    elif case == "disabled":
        doc["dlp"] = {"provider_allowlist": {"public": ["local"]}}
        overlay["dlp"] = {"provider_allowlist": {"public": ["subq"]}}
    elif case == "restricted-internal":
        overlay["repos"]["acme/demo"]["data_class"] = "internal"
    elif case == "restricted-private":
        overlay["repos"]["acme/demo"]["data_class"] = "private"
    route.base.write_text(json.dumps(doc))
    local = route.base.with_name("agents.local.yaml")
    local.write_text(json.dumps(overlay))
    local.chmod(0o600)
    assert route.run(grant_subq(route.store), "public", "data_class: public") == 2
    route.authorize.assert_not_called()
    route.no_delivery()


@pytest.mark.parametrize("classification", ["public", "internal", "private", "sensitive", "missing", "disabled"])
def test_repository_policy(route: Route, classification: str) -> None:
    doc = agents_dict()
    if classification == "missing":
        doc["repos"] = {}
    else:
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
    if classification in ("internal", "private", "sensitive", "missing"):
        assert route.run(grant_subq(route.store), "public") == 2
    result = route.run(grant_subq(route.store), None)
    if classification == "public":
        assert result == 0
        route.send.assert_called_once()
    else:
        assert result == 2
        route.authorize.assert_not_called()
        route.no_delivery()


def test_insufficient_task_budget_before_debit(route: Route) -> None:
    budgets.record_usage(route.state, scope="task", budget_id=route.task, delta=budgets.BudgetDelta(tokens=49999))
    assert route.run(grant_subq(route.store)) == 2
    route.authorize.assert_not_called()
    route.no_delivery()


def test_key_failure_refunds_reservation_but_keeps_lease_debit(route: Route) -> None:
    def usage() -> dict[str, int]:
        return budgets.check_budget(route.state, scope="task", budget_id=route.task).used

    before = usage()
    reserved: list[dict[str, int]] = []

    def authorize(scope: str, issue: str, cost: str, *, lease_id: str) -> dict[str, Any]:
        reserved.append(usage())
        return route.consume(scope, issue, cost, lease_id=lease_id)

    route.authorize.side_effect = authorize
    route.key.side_effect = OSError
    assert route.run(grant_subq(route.store)) == 2
    assert len(reserved) == 1 and reserved[0]["tokens"] > 100
    assert reserved[0]["turns"] == reserved[0]["tool_calls"] == 1
    route.key.assert_called_once()
    route.send.assert_not_called()
    assert usage() == before
    lease = route.store.list()[0]
    assert lease["calls_used"] == 1 and lease["budget_usd_spent"] > 0


def test_cli_overflow_subq_dispatch(route: Route) -> None:
    ident = grant_subq(route.store)
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(
        ["overflow", "subq", "--issue", ISSUE, "--lease-id", ident, "--tier", "legacy", "--max-tokens", "100"],
        env={"XDG_STATE_HOME": str(route.state.parent.parent)},
        stdin=io.StringIO("Explain subtraction"),
        out=out,
        err=err,
    )
    assert code == 0, err.getvalue()
    assert out.getvalue() == "answer\n"
    _, body, _ = route.send.call_args.args
    assert json.loads(body)["model"] == "subq-savant-1.4"


def test_subrepo_private_paths_require_verified_public_source_path(route: Route, tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    (repo_root / "docs").mkdir(parents=True)
    (repo_root / "private").mkdir(parents=True)
    (repo_root / "docs" / "guide.md").write_text("public doc\n")
    (repo_root / "private" / "notes.md").write_text("internal note\n")
    doc = json.loads(route.base.read_text())
    doc["repos"]["acme/demo"]["private_paths"] = ["private/**"]
    route.base.write_text(json.dumps(doc))

    # Without --source-path/--repo-root, a public repo with private_paths fails closed.
    assert route.run(grant_subq(route.store)) == 2
    route.authorize.assert_not_called()
    route.no_delivery()

    # Mismatched --source-path without --repo-root fails closed.
    assert route.run(grant_subq(route.store), extra=["--source-path", "docs/guide.md"]) == 2
    route.authorize.assert_not_called()

    # A path matching private_paths or traversal fails closed.
    for bad in ("private/notes.md", "../outside.md"):
        assert (
            route.run(
                grant_subq(route.store),
                extra=["--repo-root", str(repo_root), "--source-path", bad],
            )
            == 2
        )
    route.authorize.assert_not_called()
    route.no_delivery()

    # Verified confined public path succeeds.
    assert (
        route.run(
            grant_subq(route.store),
            extra=["--repo-root", str(repo_root), "--source-path", "docs/guide.md"],
        )
        == 0
    )
    route.send.assert_called_once()
