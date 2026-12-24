# SPDX-License-Identifier: Apache-2.0
"""Approval policy floor tests."""

from dataclasses import replace
from pathlib import Path

import pytest

from agentsdata import agents_with
from safo import geminisign, guardlog, hooks


def test_floor_blocks_token(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "policy"
    path.write_text('{"version":1,"method_floor":"key","gated_models":["opus"]}')
    monkeypatch.setattr(hooks, "APPROVAL_POLICY_PATH", path)
    monkeypatch.setattr(geminisign, "read_trust_file", lambda path, uid, what: path.read_bytes())
    monkeypatch.setattr(hooks, "_consume_key_approval", lambda *args: None)
    doc = agents_with()
    doc = replace(doc, hooks=replace(doc.hooks, approval_method="token"))
    verdict = hooks.check_dispatch(doc, {"model": "opus", "prompt": "OPUS-APPROVED"}, False)
    assert hooks.APPROVAL in verdict.rules
    assert hooks.log_record("2026-01-01T00:00:00", "deny", "block", verdict, False)["downgrade_blocked"] is True


def test_invalid_policy_and_absent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "policy"
    monkeypatch.setattr(hooks, "APPROVAL_POLICY_PATH", path)
    assert hooks.approval_policy()[0] == "none"
    path.write_text('{"version":1,"version":1}')
    monkeypatch.setattr(geminisign, "read_trust_file", lambda path, uid, what: path.read_bytes())
    doc = agents_with()
    assert hooks.APPROVAL in hooks.check_dispatch(doc, {"model": "opus", "prompt": "OPUS-APPROVED"}, False).rules
    assert hooks.APPROVAL not in hooks.check_dispatch(doc, {"model": "sonnet"}, False).rules


def test_policy_gates_model_and_alarm(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "policy"
    path.write_text('{"version":1,"method_floor":"key","gated_models":["SONNET"]}')
    monkeypatch.setattr(hooks, "APPROVAL_POLICY_PATH", path)
    monkeypatch.setattr(geminisign, "read_trust_file", lambda path, uid, what: path.read_bytes())
    monkeypatch.setattr(hooks, "_consume_key_approval", lambda *args: None)
    doc = agents_with()
    assert hooks.APPROVAL in hooks.check_dispatch(doc, {"model": "sonnet"}, False).rules
    path.unlink()
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 1)
    doc = replace(doc, hooks=replace(doc.hooks, approval_method="token"))
    verdict = hooks.check_dispatch(doc, {"model": "sonnet"}, False)
    row = hooks.log_record("2026-01-01T00:00:00", "allow", "block", verdict, False)
    assert row["weaker_than_enrolled"] is True
    assert guardlog.valid_record(row)
    row["weaker_than_enrolled"] = 1
    assert not guardlog.valid_record(row)


def test_log_omits_false_approval_flags() -> None:
    verdict = hooks.Verdict((), (), "sonnet", False, False)
    row = hooks.log_record("2026-01-01T00:00:00", "allow", "block", verdict, False)
    assert "downgrade_blocked" not in row
    assert "weaker_than_enrolled" not in row
    assert guardlog.valid_record(row)


@pytest.mark.parametrize("potential", [False, True])
@pytest.mark.parametrize("method", ["key", "token"])
@pytest.mark.parametrize("policy", ["absent", "valid", "invalid"])
@pytest.mark.parametrize("approval", ["none", "key", "token"])
@pytest.mark.parametrize("mode", ["warn", "block"])
def test_gate_outcome_table(potential: bool, method: str, policy: str, approval: str, mode: str) -> None:
    table = {
        (False, False, False): (False, ""),
        (False, False, True): (False, ""),
        (False, True, False): (False, ""),
        (False, True, True): (False, ""),
        (True, True, False): (True, "approval-unavailable"),
        (True, True, True): (True, "approval-unavailable"),
        (True, False, True): (False, ""),
        (True, False, False): (True, "approval-required") if method == "key" or mode == "block" else (False, ""),
    }
    assert (
        hooks.gate_outcome(potential, method, policy, approval, mode)
        == table[potential, policy == "invalid", approval == method]
    )


@pytest.mark.parametrize("method", ["key", "token"])
@pytest.mark.parametrize("model", ["opus", "invented", "none", "fork", "inherit", "sonnet"])
@pytest.mark.parametrize("tool", ["Agent", "Task"])
@pytest.mark.parametrize("mode", ["warn", "block"])
@pytest.mark.parametrize("token", [False, True])
def test_invalid_policy_dispatch_matrix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, method: str, model: str, tool: str, mode: str, token: bool
) -> None:
    path = tmp_path / "policy"
    path.write_text('{"version":1,"version":1}')
    monkeypatch.setattr(hooks, "APPROVAL_POLICY_PATH", path)
    monkeypatch.setattr(geminisign, "read_trust_file", lambda path, uid, what: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    doc = agents_with()
    doc = replace(doc, hooks=replace(doc.hooks, approval_method=method))
    event = {"prompt": "local-llm: n/a - code implementation" + (" OPUS-APPROVED" if token else "")}
    if model == "fork":
        event["subagent_type"] = "fork"
    elif model != "none":
        event["model"] = model
    event["tool_name"] = tool
    verdict = hooks.check_dispatch(doc, event, False, data_class="public")
    assert hooks.decide(verdict, mode) == ("allow" if model == "sonnet" else "deny")


def test_watchdog_unparsed_prefixes() -> None:
    from safo.modes import hooks as guard

    assert guard.watchdog_potential(guard.Run(raw_prefix=b'{"tool_name":"Agent","tool_input":{"model":"opus"}}'))
    assert guard.watchdog_potential(guard.Run(raw_prefix=b'{"tool_name":"Agent","tool_input":{"model":"sonnet"}}'))
    assert guard.watchdog_potential(guard.Run(raw_prefix=b'{"tool_name":"Bash"}'))
    assert guard.watchdog_potential(guard.Run(raw_prefix=b"{"))


@pytest.mark.parametrize(
    ("tool", "model", "denied"), [("Agent", "opus", True), ("Agent", "sonnet", True), ("Bash", "opus", False)]
)
def test_watchdog_stalled_guard(tool: str, model: str, denied: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    import argparse
    import datetime as dt
    import io
    import json
    import threading
    import time

    from safo.context import LocalContext
    from safo.modes import hooks as guard

    release = threading.Event()
    exited = threading.Event()
    out = io.StringIO()
    ctx = LocalContext(out, {}, dt.datetime.now(dt.UTC))
    run = guard.Run(raw_prefix=json.dumps({"tool_name": tool, "tool_input": {"model": model}}).encode())
    run.parsed_non_agent = tool == "Bash"
    monkeypatch.setattr(guard, "GUARD_TIMEOUT_SECONDS", 0.5)
    exit_codes: list[int] = []

    def record_exit(code: int) -> None:
        exit_codes.append(code)
        exited.set()

    monkeypatch.setattr(guard, "hard_exit", record_exit)
    monkeypatch.setattr(guard, "guard", lambda *args: release.wait(0.7))
    worker = threading.Thread(target=guard.run_guard, args=(ctx, argparse.Namespace()), kwargs={"run": run})
    worker.start()
    try:
        if denied:
            assert exited.wait(0.5)
            assert exit_codes == [0]
            assert len(out.getvalue().splitlines()) == 1
            assert json.loads(out.getvalue())["hookSpecificOutput"]["permissionDecision"] == "deny"
        else:
            time.sleep(0.15)
            assert out.getvalue() == ""
    finally:
        release.set()
        worker.join(1)


def test_watchdog_stalled_sonnet_policy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import argparse
    import datetime as dt
    import io
    import json
    import threading

    from safo.context import LocalContext
    from safo.modes import hooks as guard

    policy = tmp_path / "policy"
    policy.write_text('{"version":1,"method_floor":"key","gated_models":["sonnet"]}')
    release = threading.Event()
    entered = threading.Event()
    exited = threading.Event()
    out = io.StringIO()
    ctx = LocalContext(out, {}, dt.datetime.now(dt.UTC))
    run = guard.Run(raw_prefix=b'{"tool_name":"Agent","tool_input":{"model":"sonnet"}}')
    monkeypatch.setattr(hooks, "APPROVAL_POLICY_PATH", policy)

    def stalled_read(path: Path, uid: int, what: str) -> bytes:
        entered.set()
        release.wait(1)
        return path.read_bytes()

    monkeypatch.setattr(geminisign, "read_trust_file", stalled_read)
    monkeypatch.setattr(guard, "GUARD_TIMEOUT_SECONDS", 0.5)
    monkeypatch.setattr(guard, "hard_exit", lambda code: exited.set())
    monkeypatch.setattr(guard, "guard", lambda *args: hooks.approval_policy())
    worker = threading.Thread(target=guard.run_guard, args=(ctx, argparse.Namespace()), kwargs={"run": run})
    worker.start()
    try:
        assert entered.wait(0.5)
        assert exited.wait(0.5)
        assert len(out.getvalue().splitlines()) == 1
        assert json.loads(out.getvalue())["hookSpecificOutput"]["permissionDecision"] == "deny"
    finally:
        release.set()
        worker.join(1)


def test_watchdog_fast_sonnet_has_one_decision(tmp_path: Path) -> None:
    import json
    import time

    from hooksdata import agents_file, dispatch, set_probe
    from hooksdata import hooks as run_hook

    agents = agents_file(tmp_path / "agents.yaml")
    set_probe(tmp_path, reachable=False, agents=agents)
    _, output, _ = run_hook("guard", "--agents", str(agents), home=tmp_path, stdin=dispatch("sonnet"))
    time.sleep(0.1)
    assert len(output.splitlines()) == 1
    assert json.loads(output)["hookSpecificOutput"].get("permissionDecision") != "deny"


def test_confirmed_outage_exception_is_logged_and_valid() -> None:
    doc = agents_with()
    event = {"model": "sonnet", "prompt": "class: text-local\nlocal-llm: n/a - outage 2026-12-06T12:00:00Z"}
    verdict = hooks.check_dispatch(doc, event, False, confirmed_outage=True, data_class="public")
    assert hooks.NO_LOCAL_STEP not in verdict.rules
    row = hooks.log_record("2026-12-06T12:00:00", "allow", "block", verdict, False)
    assert row["outage_exception"] is True and guardlog.valid_record(row)
    row["outage_exception"] = 1
    assert not guardlog.valid_record(row)


@pytest.fixture(autouse=True)
def _isolate_guard_watchdog(monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest) -> None:
    from safo.modes import hooks as guard_mode

    monkeypatch.setattr(guard_mode, "WATCHDOG_ENABLED", "watchdog" in request.node.name)


def test_policy_strips_gated_model_whitespace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "policy"
    path.write_text('{"version":1,"method_floor":"key","gated_models":[" sonnet "]}')
    monkeypatch.setattr(hooks, "APPROVAL_POLICY_PATH", path)
    monkeypatch.setattr(geminisign, "read_trust_file", lambda path, uid, what: path.read_bytes())
    assert hooks.APPROVAL in hooks.check_dispatch(agents_with(), {"model": "sonnet"}, False).rules
