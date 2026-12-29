# SPDX-License-Identifier: Apache-2.0
"""Live hook integration tests for SAFO #1303: denialbreaker soak/enforce/reset/tamper and #996 approvalbroker."""

from __future__ import annotations

import io
import json
import os
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from agentsdata import agents_with
from hooksdata import agents_file, dispatch, hooks, set_mode, set_probe
from safo import agyhook, denialbreaker, geminisign, guardlog
from safo import hooks as safo_hooks
from safo.approvalbroker import client as ab_client
from safo.modes import hooks as guard_mode

ROOT = Path(__file__).parent.parent


@pytest.fixture(autouse=True)
def _isolate_guard_watchdog(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(guard_mode, "WATCHDOG_ENABLED", False)


def _agent_event(session: str, model: str | None = "sonnet", prompt: str = "no local step") -> str:
    data = json.loads(dispatch(model=model, prompt=prompt))
    data["session_id"] = session
    return json.dumps(data)


def _run_guard(home: Path, agents: Path, stdin: str, env: dict[str, str] | None = None) -> tuple[int, str, str]:
    return hooks("guard", "--agents", str(agents), home=home, stdin=stdin, env=env)


def test_safo_guard_denialbreaker_soak_then_enforce_and_reset(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    agents = agents_file(tmp_path / "agents.yaml")
    set_mode(home, "block")
    sid = "sess-soak-enforce"
    set_probe(home, reachable=True, agents=agents, session=sid)

    # Three consecutive denials trip the breaker state.
    for _ in range(3):
        code, out, _ = _run_guard(home, agents, _agent_event(sid, prompt="missing local step"))
        assert code == 0
        assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"

    # Default soak/report mode does NOT refuse a clean subsequent call, and logs a soak event.
    clean = _agent_event(sid, prompt="local-llm: n/a - code and implementation work")
    code, out, _ = _run_guard(home, agents, clean)
    assert code == 0
    if out.strip():
        assert json.loads(out)["hookSpecificOutput"].get("permissionDecision") != "deny"
    db_folder = denialbreaker.state_folder({"HOME": str(home)})
    assert db_folder is not None
    soak_file = db_folder / denialbreaker.SOAK_LOG
    assert soak_file.is_file()
    soak_rows = [json.loads(line) for line in soak_file.read_text().splitlines()]
    assert any(r["event"] == "would-trip" and r["mode"] == "report" for r in soak_rows)

    # Explicit SAFO_DENIAL_BREAKER=report surfaces a non-blocking soak notice without refusing.
    code, out, _ = _run_guard(home, agents, clean, env={"SAFO_DENIAL_BREAKER": "report"})
    assert code == 0
    parsed = json.loads(out)
    assert parsed["hookSpecificOutput"].get("permissionDecision") != "deny"
    assert "report mode" in parsed["hookSpecificOutput"].get("additionalContext", "")

    # Enforce mode refuses immediately with TRIP_MESSAGE and does not self-feed.
    code, out, _ = _run_guard(home, agents, clean, env={"SAFO_DENIAL_BREAKER": "enforce"})
    assert code == 0
    parsed = json.loads(out)
    assert parsed["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "Denial circuit breaker" in parsed["hookSpecificOutput"]["permissionDecisionReason"]

    # Human reset via `safo hooks breaker-reset` clears the trip.
    code, out, _ = hooks("breaker-reset", "--session", sid, home=home)
    assert code == 0 and "ok" in out
    code, out, _ = _run_guard(home, agents, clean, env={"SAFO_DENIAL_BREAKER": "enforce"})
    assert code == 0
    assert out == "" or json.loads(out)["hookSpecificOutput"].get("permissionDecision") != "deny"


def test_safo_guard_denialbreaker_symlink_tamper_fails_closed_even_in_report_mode(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    agents = agents_file(tmp_path / "agents.yaml")
    set_mode(home, "block")
    sid = "sess-tamper"
    set_probe(home, reachable=True, agents=agents, session=sid)

    db_folder = denialbreaker.state_folder({"HOME": str(home)})
    assert db_folder is not None
    denialbreaker.record(db_folder, sid, "allow", denialbreaker.Config(), now=1000.0)
    state_file = next(db_folder.glob("*.json"))
    outside = tmp_path / "outside.json"
    outside.write_text(state_file.read_text())
    state_file.unlink()
    state_file.symlink_to(outside)

    clean = _agent_event(sid, prompt="local-llm: n/a - code and implementation work")
    # Even without SAFO_DENIAL_BREAKER=enforce, symlink tampering fails closed.
    code, out, _ = _run_guard(home, agents, clean)
    assert code == 0
    parsed = json.loads(out)
    assert parsed["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "state-corrupt" in parsed["hookSpecificOutput"]["permissionDecisionReason"]

    # Human prompt JSON piped to `safo hooks breaker-reset` quarantines symlink and restores clean state.
    prompt_event = json.dumps({"hook_event_name": "UserPromptSubmit", "session_id": sid})
    code, _, _ = hooks("breaker-reset", home=home, stdin=prompt_event)
    assert code == 0
    code, out, _ = _run_guard(home, agents, clean, env={"SAFO_DENIAL_BREAKER": "enforce"})
    assert code == 0
    assert out == "" or json.loads(out)["hookSpecificOutput"].get("permissionDecision") != "deny"


def _make_stub_guard(directory: Path, name: str, decision: str) -> Path:
    script = directory / name
    body = (
        '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny",'
        '"permissionDecisionReason":"stub denied"}}'
        if decision == "deny"
        else ""
    )
    script.write_text(
        f"#!{sys.executable}\nimport sys\nsys.stdin.read()\nprint({body!r})\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script


def test_agyhook_denialbreaker_multi_guard_enforce_soak_tamper_and_user_prompt_reset(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    bin_dir = ROOT / ".tmp-1303-agy-bin"
    bin_dir.mkdir(mode=0o700, exist_ok=True)
    try:
        deny_stub = _make_stub_guard(bin_dir, "safo-rmguard", "deny")
        allow_stub = _make_stub_guard(bin_dir, "safo-clone-guard", "allow")
        reset_stub = _make_stub_guard(bin_dir, "safo", "allow")
        sid = "33333333-3333-4333-8333-333333333333"
        payload = json.dumps(
            {
                "conversationId": sid,
                "rootConversationId": sid,
                "cwd": "/workspace/demo",
                "hookEventName": "PreToolUse",
                "modelName": "gemini-4-hydrogen-low",
                "toolCall": {"name": "run_command", "args": {"CommandLine": "rm -rf /tmp/x"}},
            }
        )
        env = {**os.environ, "HOME": str(home), "XDG_STATE_HOME": str(home / ".local/state")}

        def invoke(argv: list[str], stdin_text: str, extra_env: dict[str, str] | None = None) -> dict[str, Any]:
            out = io.StringIO()
            run_env = {**env, **(extra_env or {})}
            rc = agyhook.main(argv, stdin=io.StringIO(stdin_text), stdout=out, stderr=io.StringIO(), env=run_env)
            assert rc == 0
            result: dict[str, Any] = json.loads(out.getvalue())
            return result

        # 3 denials from safo-rmguard interleaved with allow from safo-clone-guard must still trip.
        for _ in range(3):
            res = invoke(["--event", "pre-tool", "--silent-allow", "--", str(deny_stub)], payload)
            assert res["decision"] == "deny"
            res_other = invoke(["--event", "pre-tool", "--silent-allow", "--", str(allow_stub)], payload)
            assert res_other["decision"] == "allow"

        # Default report mode allows clean guard call without refusing.
        res_soak = invoke(["--event", "pre-tool", "--silent-allow", "--", str(allow_stub)], payload)
        assert res_soak == {"decision": "allow"}

        # Explicit report mode includes soak notice while allowing.
        res_report = invoke(
            ["--event", "pre-tool", "--silent-allow", "--", str(allow_stub)],
            payload,
            {"SAFO_DENIAL_BREAKER": "report"},
        )
        assert res_report["decision"] == "allow"
        assert "denial-breaker (report)" in res_report.get("reason", "")

        # Enforce mode refuses before invoking the inner guard.
        res_enforce = invoke(
            ["--event", "pre-tool", "--silent-allow", "--", str(allow_stub)],
            payload,
            {"SAFO_DENIAL_BREAKER": "enforce"},
        )
        assert res_enforce["decision"] == "deny"
        assert "Denial circuit breaker" in res_enforce["reason"]

        # UserPromptSubmit event resets the session breaker cleanly.
        prompt_payload = json.dumps(
            {"conversationId": sid, "rootConversationId": sid, "hookEventName": "UserPromptSubmit"}
        )
        res_reset = invoke(["--event", "user-prompt", "--", str(reset_stub), "hooks", "breaker-reset"], prompt_payload)
        assert res_reset == {}
        res_after = invoke(
            ["--event", "pre-tool", "--silent-allow", "--", str(allow_stub)],
            payload,
            {"SAFO_DENIAL_BREAKER": "enforce"},
        )
        assert res_after == {"decision": "allow"}

        # Corrupt state fails closed even in report mode.
        db_folder = denialbreaker.state_folder(env)
        assert db_folder is not None
        next(db_folder.glob("*.json")).write_text("{corrupt")
        res_corrupt = invoke(["--event", "pre-tool", "--silent-allow", "--", str(allow_stub)], payload)
        assert res_corrupt["decision"] == "deny"
        assert "state-corrupt" in res_corrupt["reason"]
    finally:
        for item in bin_dir.glob("*"):
            item.unlink(missing_ok=True)
        bin_dir.rmdir()


def test_approvalbroker_method_fails_closed_when_socket_absent_or_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    missing_sock = tmp_path / "absent.sock"
    monkeypatch.setattr(safo_hooks, "APPROVAL_BROKER_SOCKET", missing_sock)
    monkeypatch.setattr(safo_hooks, "approval_policy", lambda: ("none", frozenset()))
    monkeypatch.setattr(safo_hooks, "enrolled_key_count", lambda: 0)

    doc = replace(agents_with(), hooks=replace(agents_with().hooks, approval_method="broker"))
    brief = {"model": "opus", "prompt": "OPUS-APPROVED\nlocal-llm: n/a - code and implementation work"}

    # Absent socket fails closed in BOTH warn and block mode (token cannot bypass broker).
    verdict = safo_hooks.check_dispatch(doc, brief, False, data_class="public")
    assert safo_hooks.APPROVAL in verdict.rules
    assert "approval-required" in verdict.rules
    assert verdict.approval_method is None
    assert safo_hooks.decide(verdict, "warn") == "deny"
    assert safo_hooks.decide(verdict, "block") == "deny"

    # Skeleton refusal (`not-implemented`) also fails closed.
    monkeypatch.setattr(
        safo_hooks,
        "_request_broker_approval",
        lambda *a, **kw: ab_client.BrokerDecision(False, "refused", "not-implemented", "broker-refused"),
    )
    verdict_refused = safo_hooks.check_dispatch(doc, brief, False, data_class="public")
    assert safo_hooks.APPROVAL in verdict_refused.rules
    assert "not-implemented" in " ".join(verdict_refused.reasons)
    assert safo_hooks.decide(verdict_refused, "warn") == "deny"

    # Verified broker approval allows the gated dispatch and records method="broker".
    monkeypatch.setattr(
        safo_hooks,
        "_request_broker_approval",
        lambda *a, **kw: ab_client.BrokerDecision(True, "approved", "ok", ""),
    )
    verdict_ok = safo_hooks.check_dispatch(doc, brief, False, data_class="public")
    assert safo_hooks.APPROVAL not in verdict_ok.rules
    assert verdict_ok.approval_method == "broker"
    assert safo_hooks.decide(verdict_ok, "block") == "allow"
    row = safo_hooks.log_record("2026-12-29T12:00:00", "allow", "block", verdict_ok, False)
    assert row["method"] == "broker"
    assert guardlog.valid_record(row)


def test_approvalbroker_policy_floor_blocks_downgrade_from_key_or_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy_file = tmp_path / "approval-policy.json"
    policy_file.write_text('{"version":1,"method_floor":"broker","gated_models":["opus"]}')
    monkeypatch.setattr(safo_hooks, "APPROVAL_POLICY_PATH", policy_file)
    monkeypatch.setattr(geminisign, "read_trust_file", lambda path, uid, what: path.read_bytes())
    monkeypatch.setattr(safo_hooks, "APPROVAL_BROKER_SOCKET", tmp_path / "missing.sock")
    monkeypatch.setattr(safo_hooks, "_consume_key_approval", lambda *args, **kw: ("signer1", False))

    for configured in ("token", "key"):
        doc = replace(agents_with(), hooks=replace(agents_with().hooks, approval_method=configured))
        verdict = safo_hooks.check_dispatch(
            doc,
            {"model": "opus", "prompt": "OPUS-APPROVED\nlocal-llm: n/a - code and implementation work"},
            False,
            data_class="public",
        )
        assert verdict.downgrade_blocked is True
        assert safo_hooks.APPROVAL in verdict.rules
        assert safo_hooks.decide(verdict, "warn") == "deny"


def test_approvalbroker_failsafe_denies_malformed_event_and_status_shows_partial_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    agents = agents_file(tmp_path / "agents.yaml")
    agents.write_text(agents.read_text().replace("hooks:\n", "hooks:\n  approval_method: broker\n"))
    monkeypatch.setattr(safo_hooks, "approval_policy", lambda: ("none", frozenset()))
    monkeypatch.setattr(safo_hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(safo_hooks, "APPROVAL_BROKER_SOCKET", tmp_path / "missing.sock")

    # Malformed event fails closed when approval_method is broker.
    assert guard_mode.failsafe_deny(b"{bad", {"SAFO_AGENTS": str(agents)}, parse_failure=True) is not None

    # Status reports PARTIAL GATE and denial breaker configuration.
    code, out, _ = hooks("status", "--agents", str(agents), home=home)
    assert code == 0
    assert "approval broker: PARTIAL GATE (socket=absent)" in out
    assert "denial breaker: mode=report" in out
