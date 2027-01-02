# SPDX-License-Identifier: Apache-2.0
"""Run the OpenRouter overflow runner with a real task budget and fixture-signed broker store."""

import io
import json
import sys
import time
from pathlib import Path
from typing import Any
from unittest.mock import Mock, call, patch

import pytest

from agentsdata import agents_dict
from safo import audit_chain, budgets, cli, kimi_budget, openrouter_transport
from safo import openrouter_overflow as runner
from safo.approvalbroker.client import ApprovalBrokerClient
from safo.approvalbroker.leases import LeaseStore
from test_approval_leases import ISSUE, FakeSigner, grant
from test_key_ux import mapped_system_owners as mapped_system_owners

SCOPE = "openrouter-api-overflow"
KEY = "fixture-only-openrouter-opaque-key"
SECRET = "ghp" + "_" + "A1b2C3d4" * 5


def reply(text: str = "answer") -> tuple[int, bytes]:
    return 200, json.dumps(
        {
            "choices": [{"message": {"content": text}}],
            "usage": {"prompt_tokens": 5, "completion_tokens": 4, "total_tokens": 9, "cost": 0.0000021},
        }
    ).encode()


def grant_openrouter(store: LeaseStore, **options: Any) -> str:
    defaults: dict[str, Any] = {"scope": [SCOPE]}
    return grant(store, **{**defaults, **options})


class Route:
    def __init__(self, home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(runner, "account_home", lambda: home)
        monkeypatch.setenv("XDG_STATE_HOME", str(home))
        monkeypatch.delenv("SAFO_DRAFT_DENY_FILE", raising=False)
        monkeypatch.setenv("SAFO_DRAFT_DENY", "private-project")
        self.config = home / ".config" / "safo" / "openrouter.json"
        self.config.parent.mkdir(parents=True)
        self.base = self.config.with_name("agents.yaml")
        doc = agents_dict()
        doc["repos"] = {"acme/demo": {"stage": "development", "data_class": "public"}}
        self.base.write_text(json.dumps(doc))
        self.base.chmod(0o600)
        self.store = LeaseStore(home / "leases", FakeSigner(), allow_same_uid_for_tests=True)
        self.state = home / "safo" / "budgets"
        self.state.mkdir(parents=True, mode=0o700)
        self.task = kimi_budget.budget_id(ISSUE, prefix="openrouter")
        self.ledger = self.state / self.task / "usage.jsonl"
        budgets.init_budget(
            self.state, scope="task", budget_id=self.task, limits=budgets.BudgetLimits(max_tokens=50000)
        )
        self.authorize = Mock(side_effect=self.consume)
        self.key = Mock(return_value=KEY)
        self.send = Mock(return_value=reply())
        self.sleep = Mock()
        monkeypatch.setattr(ApprovalBrokerClient, "authorize_brokered_action", self.authorize)
        monkeypatch.setattr(openrouter_transport, "get_key", self.key)
        monkeypatch.setattr(openrouter_transport, "post", self.send)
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
    assert route.task.startswith("openrouter-")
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
    ident = grant_openrouter(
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
        ident = grant_openrouter(store)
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
        ("public", "private-\u200bproject"),
        ("public", "\uff43lassification: private"),
        ("public", "classifica\u200btion: internal"),
        ("public", "someone\uff20example.org"),
        ("public", "x" * 65537),
        ("public", "\ufdfa" * 5000),
        ("public", "private&#45;project"),
        ("public", "first\rclassification: private"),
    ],
)
def test_privacy_and_public_only_before_debit(route: Route, trusted: str | None, prompt: str) -> None:
    assert route.run(grant_openrouter(route.store), trusted, prompt) == 2
    route.authorize.assert_not_called()
    route.no_delivery()


def test_exact_debit_and_usage(route: Route, capsys: pytest.CaptureFixture[str]) -> None:
    ident = grant_openrouter(route.store)
    assert route.run(ident, "public", "Explain cafe") == 0
    assert capsys.readouterr().out == "answer\n"
    route.key.assert_called_once_with("ai-keys", "dev", "OPENROUTER_API_KEY")
    body, key = route.send.call_args.args
    assert key == KEY
    assert json.loads(body)["model"] == "openrouter/auto-code"
    assert json.loads(body)["provider"]["max_price"] == {"prompt": 5, "completion": 25, "request": 0}
    assert json.loads(body)["messages"] == [{"role": "user", "content": "Explain cafe"}]
    inputs = len(body) + 64
    estimated = 5 * inputs + 25 * 100
    route.authorize.assert_called_once_with(SCOPE, ISSUE, f"0.{estimated:06d}", lease_id=ident)
    assert route.store.list()[0]["budget_usd_spent"] == estimated
    record = audit_chain.latest_matching(route.ledger, lambda row: True, lock_timeout=1)
    assert record and record["event"] == "openrouter-usage"
    assert record["detail"]["actual_micro_usd"] == 3
    assert record["detail"]["estimated_micro_usd"] == estimated
    verdict = budgets.check_budget(route.state, scope="task", budget_id=route.task)
    assert verdict.used["tokens"] == 9


@pytest.mark.parametrize(
    "text",
    [
        KEY,
        KEY[:8] + "\u200b" + KEY[8:],
        "\uff46" + KEY[1:],
        "someone@example.org",
        SECRET,
        "private-project",
        "private&#4\x1b5;project",
    ],
)
def test_output_scrub(route: Route, text: str, capsys: pytest.CaptureFixture[str]) -> None:
    route.send.return_value = reply(text)
    assert route.run(grant_openrouter(route.store)) == 0
    terminal = capsys.readouterr()
    assert "REDACTED" in terminal.out
    assert text not in terminal.out + terminal.err + route.ledger.read_text() + route.store.ledger.read_text()


def test_output_removes_terminal_controls(route: Route, capsys: pytest.CaptureFixture[str]) -> None:
    route.send.return_value = reply("\x1b[2JOK\t::warning::A\nB\x00\x07\x08\r\x1f\x7f\x80\x85\x9b\x9fC")
    assert route.run(grant_openrouter(route.store)) == 0
    assert capsys.readouterr().out == "[2JOK\t:\\x3awarning:\\x3aA\nBC\n"


def test_output_token_limit_before_debit(route: Route) -> None:
    ident = grant_openrouter(route.store)
    assert route.run(ident, extra=["--max-tokens", "16385"]) == 2
    route.authorize.assert_not_called()
    route.no_delivery()
    assert route.run(ident, extra=["--max-tokens", "16384"]) == 0
    assert json.loads(route.send.call_args.args[0])["max_tokens"] == 16384


@pytest.mark.parametrize(
    "text",
    [
        "x" * 80_001,
        "\ufdfa" * 5000,
        "\ufdfa" * 5000 + " someone@example.org",
        "\x1b\x00\x07\x7f\x9f",
        "\x1b \t\n\x00",
    ],
)
def test_oversized_or_control_only_output_keeps_usage(
    route: Route, capsys: pytest.CaptureFixture[str], text: str
) -> None:
    route.send.return_value = reply(text)
    assert route.run(grant_openrouter(route.store)) == 2
    assert capsys.readouterr().out == ""
    record = audit_chain.latest_matching(route.ledger, lambda row: True, lock_timeout=1)
    assert record and record["detail"]["units"] == 9
    assert record["detail"]["actual_micro_usd"] == 3
    assert budgets.check_budget(route.state, scope="task", budget_id=route.task).used["tokens"] == 9


@pytest.mark.parametrize("status", [301, 307, 401, 500, 200, None])
def test_no_replay_or_error_echo(route: Route, status: int | None, capsys: pytest.CaptureFixture[str]) -> None:
    if status is None:
        route.send.side_effect = TimeoutError(KEY)
    else:
        route.send.return_value = (status, KEY.encode())
    assert route.run(grant_openrouter(route.store)) == 2
    route.send.assert_called_once()
    route.authorize.assert_called_once()
    terminal = capsys.readouterr()
    assert terminal.out == ""
    assert KEY not in terminal.err + route.ledger.read_text() + route.store.ledger.read_text()


def test_retries_require_new_debits(route: Route) -> None:
    route.send.side_effect = [(429, b""), (503, b""), reply()]
    assert route.run(grant_openrouter(route.store, max_calls=3)) == 0
    assert route.sleep.call_args_list == [call(1), call(2)]
    assert route.authorize.call_count == route.key.call_count == route.send.call_count == 3
    assert route.store.list()[0]["calls_used"] == 3


def test_retry_denied_when_calls_exhausted(route: Route) -> None:
    route.send.return_value = (429, b"")
    assert route.run(grant_openrouter(route.store, max_calls=1)) == 2
    assert route.authorize.call_count == 2
    route.key.assert_called_once()
    route.send.assert_called_once()


@pytest.mark.parametrize("trusted", [None, "public"])
def test_missing_base_cannot_be_supplied_by_prompt_or_flag(route: Route, trusted: str | None) -> None:
    route.base.unlink()
    assert route.run(grant_openrouter(route.store), trusted, "data_class: public") == 2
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
        overlay["dlp"] = {"provider_allowlist": {"public": ["openrouter"]}}
    elif case == "restricted-internal":
        overlay["repos"]["acme/demo"]["data_class"] = "internal"
    elif case == "restricted-private":
        overlay["repos"]["acme/demo"]["data_class"] = "private"
    route.base.write_text(json.dumps(doc))
    local = route.base.with_name("agents.local.yaml")
    local.write_text(json.dumps(overlay))
    local.chmod(0o600)
    assert route.run(grant_openrouter(route.store), "public", "data_class: public") == 2
    route.authorize.assert_not_called()
    route.no_delivery()


def test_insufficient_task_budget_before_debit(route: Route) -> None:
    budgets.record_usage(route.state, scope="task", budget_id=route.task, delta=budgets.BudgetDelta(tokens=49999))
    assert route.run(grant_openrouter(route.store)) == 2
    route.authorize.assert_not_called()
    route.no_delivery()


def test_cli_overflow_openrouter_dispatch(route: Route) -> None:
    ident = grant_openrouter(route.store)
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(
        ["overflow", "openrouter", "--issue", ISSUE, "--lease-id", ident, "--tier", "pinned", "--max-tokens", "100"],
        env={"XDG_STATE_HOME": str(route.state.parent.parent)},
        stdin=io.StringIO("Explain subtraction"),
        out=out,
        err=err,
    )
    assert code == 0, err.getvalue()
    assert out.getvalue() == "answer\n"
    body, _ = route.send.call_args.args
    assert json.loads(body)["model"] == "qwen/qwen3-coder"


@pytest.mark.parametrize("mode", [0o644, 0o640])
def test_non_0600_config_rejected_before_debit(route: Route, mode: int) -> None:
    route.config.write_text("{}")
    route.config.chmod(mode)
    assert route.run(grant_openrouter(route.store)) == 2
    route.authorize.assert_not_called()
    route.no_delivery()


@pytest.mark.parametrize("field", ["private_paths", "sensitive_paths"])
def test_mixed_repo_with_private_or_sensitive_paths_refused(route: Route, field: str) -> None:
    doc = json.loads(route.base.read_text())
    doc["repos"]["acme/demo"][field] = ["restricted/**"]
    route.base.write_text(json.dumps(doc))
    assert route.run(grant_openrouter(route.store)) == 2
    route.authorize.assert_not_called()
    route.no_delivery()


@pytest.mark.parametrize("prompt", [KEY, KEY[:3] + "\u200b" + KEY[3:], "\uff46" + KEY[1:]])
def test_actual_key_never_sent(route: Route, prompt: str) -> None:
    assert route.run(grant_openrouter(route.store), prompt=prompt) == 2
    route.send.assert_not_called()


@pytest.mark.parametrize(
    "data",
    [
        {"model": "unknown"},
        {"pinned_model": "openrouter/auto-code"},
        {"prices": {"openrouter/auto-code": {"input": 4999999, "output": 25000000}}},
        {"prices": {"openrouter/auto-code": {"input": 5000000, "output": 24999999}}},
        {"prices": {"qwen/qwen3-coder": {"input": True, "output": 1000000}}},
        {"prices": {"qwen/qwen3-coder-next": {"input": 110000, "output": 799999}}},
        {"doppler_project": "-bad"},
        {"doppler_config": []},
        {"doppler_secret": "invalid"},
        {"base": "https://example.org"},
        {"api_key": KEY},
    ],
)
def test_invalid_overrides_fail_before_debit(route: Route, data: dict[str, Any]) -> None:
    route.config.write_text(json.dumps(data))
    route.config.chmod(0o600)
    assert route.run(grant_openrouter(route.store)) == 2
    route.authorize.assert_not_called()
    route.no_delivery()


def test_symlink_is_not_absent(route: Route) -> None:
    route.config.symlink_to("missing")
    assert route.run(grant_openrouter(route.store)) == 2
    route.authorize.assert_not_called()
    route.no_delivery()


@pytest.mark.parametrize(
    "extra,expected,price",
    [
        ([], "qwen/qwen3-coder", 0.3),
        (["--tier", "pinned"], "qwen/qwen3-coder-next", 0.12),
        (["--tier", "auto-code"], "openrouter/auto-code", 5),
        (["--model", "qwen/qwen3-coder-next"], "qwen/qwen3-coder-next", 0.12),
    ],
)
def test_selectors(route: Route, extra: list[str], expected: str, price: float) -> None:
    route.config.write_text(
        json.dumps(
            {
                "model": "qwen/qwen3-coder",
                "pinned_model": "qwen/qwen3-coder-next",
                "prices": {"qwen/qwen3-coder-next": {"input": 120000, "output": 800000}},
                "doppler_project": "example",
                "doppler_config": "dev_test",
                "doppler_secret": "EXAMPLE_KEY",
            }
        )
    )
    route.config.chmod(0o600)
    assert route.run(grant_openrouter(route.store), extra=extra) == 0
    route.key.assert_called_once_with("example", "dev_test", "EXAMPLE_KEY")
    body = json.loads(route.send.call_args.args[0])
    assert body["model"] == expected
    assert body["provider"]["max_price"]["prompt"] == price


def test_model_tier_exclusion(route: Route) -> None:
    with pytest.raises(SystemExit) as exc:
        route.run(grant_openrouter(route.store), extra=["--model", "qwen/qwen3-coder", "--tier", "pinned"])
    assert exc.value.code == 2
    route.authorize.assert_not_called()
    route.no_delivery()
