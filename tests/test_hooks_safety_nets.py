# SPDX-License-Identifier: Apache-2.0
"""Live hook integration tests for SAFO #1303: denialbreaker soak/enforce/reset/tamper and #996 approvalbroker."""

from __future__ import annotations

import io
import json
import os
import sys
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from agentsdata import agents_with
from hooksdata import agents_file, dispatch, hooks, set_mode, set_probe
from safo import agyhook, cli, denialbreaker, geminisign, guardlog
from safo import hooks as safo_hooks
from safo.approvalbroker import client as ab_client
from safo.context import LocalContext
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

    # Non-interactive --session reset is refused (exit 1) and breaker stays tripped.
    code, out, _ = hooks("breaker-reset", "--session", sid, home=home)
    assert code == 1 and "interactive terminal" in out
    code, out, _ = _run_guard(home, agents, clean, env={"SAFO_DENIAL_BREAKER": "enforce"})
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"

    # Piped JSON (even with UserPromptSubmit) is refused (exit 1): breaker-reset is interactive TTY only.
    piped_prompt = json.dumps({"hook_event_name": "UserPromptSubmit", "session_id": sid})
    code, _, _ = hooks("breaker-reset", home=home, stdin=piped_prompt)
    assert code == 1
    code, out, _ = _run_guard(home, agents, clean, env={"SAFO_DENIAL_BREAKER": "enforce"})
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"

    # Interactive TTY --session reset succeeds and clears the trip.
    class FakeTty(io.StringIO):
        def isatty(self) -> bool:
            return True

    tty_out = io.StringIO()
    rc = cli.main(
        ["hooks", "breaker-reset", "--session", sid],
        env={"HOME": str(home), "PATH": ""},
        out=tty_out,
        err=io.StringIO(),
        stdin=FakeTty(),
    )
    assert rc == 0 and "ok" in tty_out.getvalue()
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

    # Piped UserPromptSubmit JSON to `safo hooks breaker-reset` is refused (surface removed, R4-01).
    prompt_event = json.dumps({"hook_event_name": "UserPromptSubmit", "session_id": sid})
    code, _, _ = hooks("breaker-reset", home=home, stdin=prompt_event)
    assert code == 1

    # Interactive TTY `safo hooks breaker-reset --session` quarantines symlink and restores clean state.
    class FakeTty(io.StringIO):
        def isatty(self) -> bool:
            return True

    tty_out = io.StringIO()
    rc = cli.main(
        ["hooks", "breaker-reset", "--session", sid],
        env={"HOME": str(home), "PATH": ""},
        out=tty_out,
        err=io.StringIO(),
        stdin=FakeTty(),
    )
    assert rc == 0 and "ok" in tty_out.getvalue()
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

        # Interleaved deny, deny, allow, deny, deny resets streak and does NOT trip.
        for _ in range(2):
            assert (
                invoke(["--event", "pre-tool", "--silent-allow", "--", str(deny_stub)], payload)["decision"] == "deny"
            )
        assert invoke(["--event", "pre-tool", "--silent-allow", "--", str(allow_stub)], payload) == {
            "decision": "allow"
        }
        for _ in range(2):
            assert (
                invoke(["--event", "pre-tool", "--silent-allow", "--", str(deny_stub)], payload)["decision"] == "deny"
            )
        assert (
            invoke(
                ["--event", "pre-tool", "--silent-allow", "--", str(allow_stub)],
                payload,
                {"SAFO_DENIAL_BREAKER": "enforce"},
            )["decision"]
            == "allow"
        )

        # 3 consecutive denials from safo-rmguard trip the breaker.
        for _ in range(3):
            res = invoke(["--event", "pre-tool", "--silent-allow", "--", str(deny_stub)], payload)
            assert res["decision"] == "deny"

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

        # Antigravity hooks.json does not support UserPromptSubmit; unwired --event user-prompt is removed
        # and fails closed without clearing the tripped breaker (O1-1 + X1-2).
        prompt_payload = json.dumps(
            {"conversationId": sid, "rootConversationId": sid, "hookEventName": "UserPromptSubmit"}
        )
        res_removed = invoke(
            ["--event", "user-prompt", "--", str(reset_stub), "hooks", "breaker-reset"], prompt_payload
        )
        assert res_removed["decision"] == "deny"
        assert "invalid hook arguments" in res_removed["reason"]
        # Session remains tripped in enforce mode after the rejected --event user-prompt attempt.
        res_still_tripped = invoke(
            ["--event", "pre-tool", "--silent-allow", "--", str(allow_stub)],
            payload,
            {"SAFO_DENIAL_BREAKER": "enforce"},
        )
        assert res_still_tripped["decision"] == "deny"

        # Human interactive TTY `safo hooks breaker-reset --session` resets the session cleanly.
        class _TtyStream(io.StringIO):
            def isatty(self) -> bool:
                return True

        out_reset = io.StringIO()
        reset_code = cli.main(
            ["hooks", "breaker-reset", "--session", sid],
            out=out_reset,
            env={"HOME": str(home), "XDG_STATE_HOME": str(home / ".local/state"), "PATH": ""},
            stdin=_TtyStream(),
        )
        assert reset_code == 0 and "denial breaker reset: ok" in out_reset.getvalue()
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


def test_denialbreaker_enforce_fails_closed_on_missing_session_or_state(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    agents = agents_file(tmp_path / "agents.yaml")
    set_mode(home, "block")

    # safo-guard: missing/blank session_id fails closed in enforce mode, non-blocking in report mode.
    bash_no_sid = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}})
    code, out, _ = _run_guard(home, agents, bash_no_sid, env={"SAFO_DENIAL_BREAKER": "enforce"})
    assert code == 0
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"

    code, out, _ = _run_guard(home, agents, bash_no_sid)
    assert code == 0 and out == ""

    # safo-guard: missing HOME/XDG_STATE_HOME fails closed in enforce mode.
    bash_with_sid = json.dumps(
        {
            "hook_event_name": "PreToolUse",
            "session_id": "sess-no-home",
            "tool_name": "Bash",
            "tool_input": {"command": "ls"},
        }
    )
    out_stream = io.StringIO()
    ctx = LocalContext(
        out_stream,
        {"SAFO_DENIAL_BREAKER": "enforce", "PATH": ""},
        __import__("datetime").datetime(2026, 12, 29, 12, 0, 0, tzinfo=__import__("datetime").UTC),
        stdin=io.StringIO(bash_with_sid),
    )
    rc = guard_mode.run_guard(ctx, __import__("argparse").Namespace(agents=str(agents), agents_local=""))
    assert rc == 0
    assert json.loads(out_stream.getvalue())["hookSpecificOutput"]["permissionDecision"] == "deny"

    # safo-agy-hook: missing conversationId fails closed in enforce mode.
    agy_no_sid = json.dumps(
        {
            "cwd": "/workspace/demo",
            "hookEventName": "PreToolUse",
            "modelName": "gemini-4-hydrogen-low",
            "toolCall": {"name": "read_file", "args": {"Path": "/workspace/demo/a.py"}},
        }
    )
    agy_out = io.StringIO()
    rc = agyhook.main(
        ["--event", "pre-tool", "--silent-allow", "--", "safo-guard"],
        stdin=io.StringIO(agy_no_sid),
        stdout=agy_out,
        stderr=io.StringIO(),
        env={"HOME": str(home), "SAFO_DENIAL_BREAKER": "enforce"},
    )
    assert rc == 0
    assert json.loads(agy_out.getvalue())["decision"] == "deny"


def test_safo_guard_refuses_agent_bash_breaker_reset_and_bash_allow_resets_streak(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    agents = agents_file(tmp_path / "agents.yaml")
    set_mode(home, "block")
    sid = "sess-bash-streak"
    set_probe(home, reachable=True, agents=agents, session=sid)

    # Agent Bash attempt to call `safo hooks breaker-reset` is denied.
    reset_cmd = json.dumps(
        {
            "hook_event_name": "PreToolUse",
            "session_id": sid,
            "tool_name": "Bash",
            "tool_input": {"command": f"safo hooks breaker-reset --session {sid}"},
        }
    )
    code, out, _ = _run_guard(home, agents, reset_cmd)
    assert code == 0
    parsed = json.loads(out)
    assert parsed["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "denial-breaker" in parsed["hookSpecificOutput"]["permissionDecisionReason"]

    # Second denial brings streak to 2, then a clean Bash call records allow and resets streak to 0.
    code, out, _ = _run_guard(home, agents, _agent_event(sid, prompt="missing local step"))
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"
    clean_bash = json.dumps(
        {
            "hook_event_name": "PreToolUse",
            "session_id": sid,
            "tool_name": "Bash",
            "tool_input": {"command": "echo hello"},
        }
    )
    code, out, _ = _run_guard(home, agents, clean_bash)
    assert code == 0 and out == ""

    # Two more denials should NOT trip because the clean Bash reset the streak.
    for _ in range(2):
        code, out, _ = _run_guard(home, agents, _agent_event(sid, prompt="missing local step"))
        assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"
    db_folder = denialbreaker.state_folder({"HOME": str(home)})
    assert db_folder is not None
    assert not denialbreaker.check(db_folder, sid, denialbreaker.Config(mode="enforce"), now=1000.0).tripped


def test_safo_guard_persists_denial_before_emitting_stdout(tmp_path: Path) -> None:
    import argparse
    import datetime as dt

    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    agents = agents_file(tmp_path / "agents.yaml")
    set_mode(home, "block")
    sid = "sess-sync-deny"
    set_probe(home, reachable=True, agents=agents, session=sid)
    db_folder = denialbreaker.state_folder({"HOME": str(home)})
    assert db_folder is not None
    state_root: Path = db_folder

    # Seed 2 denials so the 3rd trips the breaker.
    for _ in range(2):
        code, out, _ = _run_guard(home, agents, _agent_event(sid, prompt="missing local step"))
        assert code == 0
        assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"

    tripped_at_emit: list[bool] = []

    class InspectingStream(io.StringIO):
        def write(self, s: str) -> int:
            verdict = denialbreaker.check(state_root, sid, denialbreaker.Config(mode="enforce"), now=1000.0)
            tripped_at_emit.append(verdict.tripped)
            return super().write(s)

    out_stream = InspectingStream()
    ctx = LocalContext(
        out_stream,
        {"HOME": str(home), "PATH": "", "SAFO_DENIAL_BREAKER": "enforce"},
        dt.datetime(2026, 12, 29, 12, 0, 0, tzinfo=dt.UTC),
        stdin=io.StringIO(_agent_event(sid, prompt="missing local step")),
    )
    rc = guard_mode.run_guard(ctx, argparse.Namespace(agents=str(agents), agents_local=""))
    assert rc == 0
    assert tripped_at_emit and tripped_at_emit[0] is True


def test_r2_obfuscated_breaker_reset_denied_linear_time_and_counts_in_streak(tmp_path: Path) -> None:
    import time

    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    agents = agents_file(tmp_path / "agents.yaml")
    set_mode(home, "block")
    sid = "sess-r2-obf"
    set_probe(home, reachable=True, agents=agents, session=sid)

    # Obfuscated breaker-reset attempts are all denied AND count toward the denial streak (R2-01 + R2-07).
    for cmd in (
        "sa${x}fo hooks breaker-reset --session s",
        "safo hooks breaker${y}-reset",
        "python3 -c 'import safo.denialbreaker as d; d.reset(p, s)'",
    ):
        ev = json.dumps(
            {"hook_event_name": "PreToolUse", "session_id": sid, "tool_name": "Bash", "tool_input": {"command": cmd}}
        )
        code, out, _ = _run_guard(home, agents, ev)
        assert code == 0
        assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"

    db_folder = denialbreaker.state_folder({"HOME": str(home)})
    assert db_folder is not None
    assert denialbreaker.check(db_folder, sid, denialbreaker.Config(mode="enforce"), now=1000.0).tripped

    # Adversarial whitespace input scales strictly linearly (R2-08: zero regex backtracking).
    adversarial_miss = "safo" + (" " * 10_000) + "hooks breaker-rese"
    started = time.monotonic()
    guard_mode.refuse_breaker_reset({"tool_name": "Bash", "tool_input": {"command": adversarial_miss}})
    assert time.monotonic() - started < 0.2
    adversarial_hit = "safo" + (" " * 10_000) + "hooks breaker-reset"
    started_hit = time.monotonic()
    with pytest.raises(guard_mode.GeminiEventDeny):
        guard_mode.refuse_breaker_reset({"tool_name": "Bash", "tool_input": {"command": adversarial_hit}})
    assert time.monotonic() - started_hit < 0.2


def test_r2_enforce_uncreatable_xdg_state_parent_fails_closed(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    agents = agents_file(tmp_path / "agents.yaml")
    set_mode(home, "block")
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("file")
    bad_xdg = str(blocker / "nonexistent-sub")

    ev = json.dumps(
        {
            "hook_event_name": "PreToolUse",
            "session_id": "sess-bad-xdg",
            "tool_name": "Bash",
            "tool_input": {"command": "echo ok"},
        }
    )
    code, out, _ = _run_guard(home, agents, ev, env={"SAFO_DENIAL_BREAKER": "enforce", "XDG_STATE_HOME": bad_xdg})
    assert code == 0
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"

    agy_ev = json.dumps(
        {
            "conversationId": "44444444-4444-4444-8444-444444444444",
            "rootConversationId": "44444444-4444-4444-8444-444444444444",
            "cwd": "/workspace/demo",
            "hookEventName": "PreToolUse",
            "modelName": "gemini-4-hydrogen-low",
            "toolCall": {"name": "read_file", "args": {"Path": "/workspace/demo/a.py"}},
        }
    )
    agy_out = io.StringIO()
    rc = agyhook.main(
        ["--event", "pre-tool", "--silent-allow", "--", "safo-guard"],
        stdin=io.StringIO(agy_ev),
        stdout=agy_out,
        stderr=io.StringIO(),
        env={"HOME": str(home), "XDG_STATE_HOME": bad_xdg, "SAFO_DENIAL_BREAKER": "enforce"},
    )
    assert rc == 0
    assert json.loads(agy_out.getvalue())["decision"] == "deny"


def test_r2_agyhook_bounded_db_timeout_and_readonly_allow_reset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import threading

    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    sid = "55555555-5555-4555-8555-555555555555"
    ro_payload = json.dumps(
        {
            "conversationId": sid,
            "rootConversationId": sid,
            "cwd": "/workspace/demo",
            "hookEventName": "PreToolUse",
            "modelName": "gemini-4-hydrogen-low",
            "toolCall": {"name": "read_file", "args": {"Path": "/workspace/demo/a.py"}},
        }
    )
    env = {"HOME": str(home), "XDG_STATE_HOME": str(home / ".local/state")}

    # Two denials followed by an allowed read-only tool call must reset the streak (R2-06).
    db_folder = denialbreaker.state_folder(env)
    assert db_folder is not None
    cfg = denialbreaker.Config(mode="enforce")
    denialbreaker.record(db_folder, sid, "deny", cfg, now=1000.0)
    denialbreaker.record(db_folder, sid, "deny", cfg, now=1000.0)

    out = io.StringIO()
    rc = agyhook.main(
        ["--event", "pre-tool", "--silent-allow", "--", "safo-guard"],
        stdin=io.StringIO(ro_payload),
        stdout=out,
        stderr=io.StringIO(),
        env={**env, "SAFO_DENIAL_BREAKER": "enforce"},
    )
    assert rc == 0 and json.loads(out.getvalue()) == {"decision": "allow"}
    # One more denial must NOT trip because the read-only allow reset streak to 0.
    denialbreaker.record(db_folder, sid, "deny", cfg, now=1000.0)
    assert not denialbreaker.check(db_folder, sid, cfg, now=1000.0).tripped

    # A stalled denialbreaker.check is bounded and fails closed in enforce mode (R2-02).
    gate_ev = threading.Event()
    monkeypatch.setattr(denialbreaker, "LOCK_SECONDS", 0.05)
    monkeypatch.setattr(
        denialbreaker, "check", lambda *a, **kw: (gate_ev.wait(5.0), denialbreaker.Verdict(False, False))[1]
    )
    out_timeout = io.StringIO()
    try:
        rc = agyhook.main(
            ["--event", "pre-tool", "--timeout", "1", "--silent-allow", "--", "safo-guard"],
            stdin=io.StringIO(ro_payload),
            stdout=out_timeout,
            stderr=io.StringIO(),
            env={**env, "SAFO_DENIAL_BREAKER": "enforce"},
        )
        assert rc == 0
        assert json.loads(out_timeout.getvalue())["decision"] == "deny"
    finally:
        gate_ev.set()


def test_r2_pre_emit_record_retries_on_diag_and_suppresses_after_on_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import datetime as dt
    import threading

    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    env = {"HOME": str(home), "PATH": ""}
    record = safo_hooks.log_record("2026-12-29T12:00:00", "deny", "block", None, False, "healthy", "")
    data = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny"}}

    # Case 1 (R2-04): non-empty diagnostic on pre-emit triggers exactly one retry in after().
    calls: list[str] = []

    def flaky_record(folder: Path, sid: str, dec: str, cfg: denialbreaker.Config, now: float, own: bool = False) -> str:
        calls.append(dec)
        return "state-unavailable" if len(calls) == 1 else ""

    monkeypatch.setattr(denialbreaker, "record", flaky_record)
    ctx = LocalContext(io.StringIO(), env, dt.datetime(2026, 12, 29, 12, 0, 0, tzinfo=dt.UTC))
    run = guard_mode.Run(breaker_session="sess-retry")
    guard_mode.emit_then_persist(ctx, run, data, guardlog.state_dir(env), record)
    assert calls == ["deny", "deny"]

    # Case 2 (R2-05): worker timeout sets run.overran=True so after() never starts a duplicate write.
    release = threading.Event()
    timeout_calls: list[str] = []

    def slow_record(folder: Path, sid: str, dec: str, cfg: denialbreaker.Config, now: float, own: bool = False) -> str:
        timeout_calls.append(dec)
        release.wait(2.0)
        return ""

    monkeypatch.setattr(denialbreaker, "LOCK_SECONDS", 0.05)
    monkeypatch.setattr(denialbreaker, "record", slow_record)
    ctx2 = LocalContext(io.StringIO(), env, dt.datetime(2026, 12, 29, 12, 0, 0, tzinfo=dt.UTC))
    run2 = guard_mode.Run(breaker_session="sess-timeout")
    try:
        guard_mode.emit_then_persist(ctx2, run2, data, guardlog.state_dir(env), record)
        assert run2.overran is True
        assert timeout_calls == ["deny"]
    finally:
        release.set()


def test_r3_nested_brace_expansion_and_unclosed_breaker_reset_denied_linear_time() -> None:
    import time

    # Nested parameter expansions and split tokens are all denied (R3-01).
    for cmd in (
        "safo hooks breaker${x:-${y}}-reset --session s",
        "safo hooks br${a:-${b}}eaker-reset",
        r"safo hooks breaker${x:-a\}b}-reset",
        "echo '${unclosed' ; sa'f'o hooks break'e'r-reset",
        "safo hooks --breaker reset",
    ):
        with pytest.raises(guard_mode.GeminiEventDeny):
            guard_mode.refuse_breaker_reset({"tool_name": "Bash", "tool_input": {"command": cmd}})

    # Benign command without reset stays allowed, and huge nested braces remain strictly O(n).
    guard_mode.refuse_breaker_reset({"tool_name": "Bash", "tool_input": {"command": "safo hooks status"}})
    huge_nested = "safo " + ("${a:" * 5_000) + ("}" * 5_000) + " hooks status"
    started = time.monotonic()
    guard_mode.refuse_breaker_reset({"tool_name": "Bash", "tool_input": {"command": huge_nested}})
    assert time.monotonic() - started < 0.2


def test_r3_agyhook_reserves_record_budget_and_fails_closed_on_record_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import threading

    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    sid = "66666666-6666-4666-8666-666666666666"
    bash_payload = json.dumps(
        {
            "conversationId": sid,
            "rootConversationId": sid,
            "cwd": "/workspace/demo",
            "hookEventName": "PreToolUse",
            "modelName": "gemini-4-hydrogen-low",
            "toolCall": {"name": "run_command", "args": {"CommandLine": "rm -rf /tmp/demo"}},
        }
    )
    env = {"HOME": str(home), "XDG_STATE_HOME": str(home / ".local/state"), "SAFO_DENIAL_BREAKER": "enforce"}
    guard_path = tmp_path / "rm-guard"
    guard_path.write_text("#!/bin/sh\nexit 0\n")
    guard_path.chmod(0o700)
    monkeypatch.setattr(agyhook, "_validate_guard_argv", lambda event, argv, e: (str(guard_path),))

    seen_timeouts: list[float] = []

    def fake_run_guard(argv: tuple[str, ...], stdin_bytes: bytes, timeout: float, env: Mapping[str, str]) -> Any:
        seen_timeouts.append(timeout)
        return agyhook.GuardResult(
            returncode=0,
            stdout=json.dumps(
                {
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": "blocked by rm-guard",
                    }
                }
            ).encode("utf-8"),
            stderr=b"",
        )

    monkeypatch.setattr(agyhook, "run_guard", fake_run_guard)

    # Case 1 (R3-02): run_guard timeout reserves post-guard budget AND non-empty record diag fails closed.
    monkeypatch.setattr(denialbreaker, "record", lambda *a, **kw: "state-unavailable")
    out1 = io.StringIO()
    rc1 = agyhook.main(
        ["--event", "pre-tool", "--timeout", "10", "--silent-allow", "--", "rm-guard"],
        stdin=io.StringIO(bash_payload),
        stdout=out1,
        stderr=io.StringIO(),
        env=env,
    )
    assert rc1 == 0
    assert seen_timeouts and seen_timeouts[0] <= 10.0 - min(denialbreaker.LOCK_SECONDS, 1.0)
    parsed1 = json.loads(out1.getvalue())
    assert parsed1["decision"] == "deny"
    assert "state-unavailable" in parsed1["reason"]

    # Next call MUST be refused fail-closed by the breaker (zero silent bypass after record failure).
    out_next = io.StringIO()
    rc_next = agyhook.main(
        ["--event", "pre-tool", "--timeout", "10", "--silent-allow", "--", "rm-guard"],
        stdin=io.StringIO(bash_payload),
        stdout=out_next,
        stderr=io.StringIO(),
        env=env,
    )
    assert rc_next == 0
    parsed_next = json.loads(out_next.getvalue())
    assert parsed_next["decision"] == "deny"
    assert "Denial circuit breaker" in parsed_next["reason"]
    assert len(seen_timeouts) == 1  # refused before reaching run_guard

    # Case 2 (R3-02): timed-out record() in enforce mode also surfaces record-timeout and trips fail-closed.
    sid2 = "77777777-7777-4777-8777-777777777777"
    bash_payload2 = bash_payload.replace(sid, sid2)
    gate_ev = threading.Event()
    monkeypatch.setattr(denialbreaker, "LOCK_SECONDS", 0.05)
    monkeypatch.setattr(denialbreaker, "record", lambda *a, **kw: (gate_ev.wait(2.0), "")[1])
    out2 = io.StringIO()
    try:
        rc2 = agyhook.main(
            ["--event", "pre-tool", "--timeout", "10", "--silent-allow", "--", "rm-guard"],
            stdin=io.StringIO(bash_payload2),
            stdout=out2,
            stderr=io.StringIO(),
            env=env,
        )
        assert rc2 == 0
        parsed2 = json.loads(out2.getvalue())
        assert parsed2["decision"] == "deny"
        assert "record-timeout" in parsed2["reason"]
    finally:
        gate_ev.set()

    db_folder = denialbreaker.state_folder(env)
    assert db_folder is not None
    assert denialbreaker.check(db_folder, sid2, denialbreaker.Config(mode="enforce"), now=1000.0).refuse is True


def test_r4_quoted_brace_expansions_denied_and_piped_breaker_reset_removed() -> None:
    # Quoted closing braces inside ${...} cannot terminate stripping early (R4-01).
    for cmd in (
        'safo hooks br${x+"}"}eaker-reset',
        "safo hooks br${x+'}'}eaker-reset",
        'safo hooks br${x+"${y+"}"}"}eaker-reset',
        'echo "\'" ; safo hooks br${x+"}"}eaker-reset',
    ):
        with pytest.raises(guard_mode.GeminiEventDeny):
            guard_mode.refuse_breaker_reset({"tool_name": "Bash", "tool_input": {"command": cmd}})


def test_r4_trip_latch_survives_concurrent_json_write_and_honest_enospc_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from types import SimpleNamespace

    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    env = {"HOME": str(home), "XDG_STATE_HOME": str(home / ".local/state"), "SAFO_DENIAL_BREAKER": "enforce"}
    db_folder = denialbreaker.state_folder(env)
    assert db_folder is not None
    sid = "88888888-8888-4888-8888-888888888888"
    cfg = denialbreaker.Config(mode="enforce")

    # Separate 0-byte .trip latch cannot be overwritten by concurrent untripped .json writes (R4-02).
    assert denialbreaker.trip_fail_closed(db_folder, sid) is True
    trip_files = list(db_folder.glob("*.trip"))
    assert len(trip_files) == 1 and trip_files[0].stat().st_size == 0
    assert denialbreaker.record(db_folder, sid, "allow", cfg, now=1000.0) == ""
    assert denialbreaker.check(db_folder, sid, cfg, now=1000.0).refuse is True
    # Human reset clears .trip latch cleanly.
    assert denialbreaker.reset(db_folder, sid) == ""
    assert not list(db_folder.glob("*.trip"))
    assert denialbreaker.check(db_folder, sid, cfg, now=1000.0).tripped is False

    # Symlinked .trip latch fails closed as state-corrupt even in report mode.
    trip_target = tmp_path / "outside-trip"
    trip_target.write_text("")
    trip_file = denialbreaker._trip_path(db_folder, sid)
    trip_file.symlink_to(trip_target)
    corrupt_v = denialbreaker.check(db_folder, sid, denialbreaker.Config(mode="report"), now=1000.0)
    assert corrupt_v.tripped is True and corrupt_v.diagnostic == "state-corrupt"
    assert denialbreaker.reset(db_folder, sid) == ""

    # Honest trip_ok reporting + ENOSPC statvfs fail-closed (R4-03).
    sid3 = "99999999-9999-4999-8999-999999999999"
    bash_payload = json.dumps(
        {
            "conversationId": sid3,
            "rootConversationId": sid3,
            "cwd": "/workspace/demo",
            "hookEventName": "PreToolUse",
            "modelName": "gemini-4-hydrogen-low",
            "toolCall": {"name": "run_command", "args": {"CommandLine": "rm -rf /tmp/demo"}},
        }
    )
    guard_path = tmp_path / "rm-guard"
    guard_path.write_text("#!/bin/sh\nexit 0\n")
    guard_path.chmod(0o700)
    monkeypatch.setattr(agyhook, "_validate_guard_argv", lambda event, argv, e: (str(guard_path),))
    monkeypatch.setattr(
        agyhook,
        "run_guard",
        lambda *a, **kw: agyhook.GuardResult(
            returncode=0,
            stdout=json.dumps(
                {
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": "blocked by rm-guard",
                    }
                }
            ).encode("utf-8"),
            stderr=b"",
        ),
    )
    monkeypatch.setattr(denialbreaker, "record", lambda *a, **kw: "state-unavailable")
    monkeypatch.setattr(denialbreaker, "trip_fail_closed", lambda *a, **kw: False)
    out = io.StringIO()
    rc = agyhook.main(
        ["--event", "pre-tool", "--timeout", "10", "--silent-allow", "--", "rm-guard"],
        stdin=io.StringIO(bash_payload),
        stdout=out,
        stderr=io.StringIO(),
        env=env,
    )
    assert rc == 0
    parsed = json.loads(out.getvalue())
    assert parsed["decision"] == "deny"
    assert "fail-closed trip could not be persisted" in parsed["reason"]
    assert "session tripped fail-closed" not in parsed["reason"]

    # Zero available blocks on statvfs -> state-unavailable -> enforce mode refuses next call.
    monkeypatch.setattr(os, "statvfs", lambda p: SimpleNamespace(f_bavail=0, f_files=100, f_favail=100))
    v_enospc = denialbreaker.check(db_folder, sid3, cfg, now=1000.0)
    assert v_enospc.diagnostic == "state-unavailable"
    out_enospc = io.StringIO()
    rc_enospc = agyhook.main(
        ["--event", "pre-tool", "--timeout", "10", "--silent-allow", "--", "rm-guard"],
        stdin=io.StringIO(bash_payload),
        stdout=out_enospc,
        stderr=io.StringIO(),
        env=env,
    )
    assert rc_enospc == 0
    parsed_enospc = json.loads(out_enospc.getvalue())
    assert parsed_enospc["decision"] == "deny"
    assert "state-unavailable" in parsed_enospc["reason"]


def test_r5_trip_fail_closed_serializes_cap_and_fsyncs_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import stat
    import threading

    folder = tmp_path / "db-r5"
    fsynced_is_dir: list[bool] = []
    real_fsync = os.fsync

    def spy_fsync(fd: int) -> None:
        fsynced_is_dir.append(stat.S_ISDIR(os.fstat(fd).st_mode))
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", spy_fsync)
    assert denialbreaker.trip_fail_closed(folder, "sess-fsync") is True
    # R5-02: both the created .trip file fd (False) and containing directory fd (True) are fsynced.
    assert fsynced_is_dir == [False, True]
    assert (folder / ".trip.lock").exists()

    # R5-01: concurrent trip_fail_closed calls at MAX_TRIPPED - 1 never exceed MAX_TRIPPED.
    monkeypatch.setattr(os, "fsync", real_fsync)
    monkeypatch.setattr(denialbreaker, "MAX_TRIPPED", 2)
    barrier = threading.Barrier(4)
    results: list[bool] = []
    lock = threading.Lock()

    def worker(idx: int) -> None:
        barrier.wait(timeout=2.0)
        ok = denialbreaker.trip_fail_closed(folder, f"sess-race-{idx}")
        with lock:
            results.append(ok)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5.0)
    assert len(list(folder.glob("*.trip"))) == 2
    assert results.count(True) == 1 and results.count(False) == 3

    # R6-01: if os.fsync(dfd) failed on the first call, a retry still fsyncs dfd on the existing regular file.
    folder2 = tmp_path / "db-r6"
    dir_fsync_calls = 0

    def flaky_dir_fsync(fd: int) -> None:
        nonlocal dir_fsync_calls
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            dir_fsync_calls += 1
            if dir_fsync_calls == 1:
                raise OSError("transient dir fsync error")
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", flaky_dir_fsync)
    assert denialbreaker.trip_fail_closed(folder2, "sess-retry-fsync") is False
    assert denialbreaker.trip_fail_closed(folder2, "sess-retry-fsync") is True
    assert dir_fsync_calls == 2


def test_copilot_symlinked_state_dir_is_corrupt_and_reset_shares_trip_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import datetime as dt

    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    agents = agents_file(tmp_path / "agents.yaml")
    set_mode(home, "block")
    sid = "sess-symlink-dir"
    set_probe(home, reachable=True, agents=agents, session=sid)

    # Copilot 5093111867: symlinked denial-breaker directory is state-corrupt and fails closed in report mode.
    db_folder = denialbreaker.state_folder({"HOME": str(home)})
    assert db_folder is not None
    db_folder.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    real_target = tmp_path / "other-dir"
    real_target.mkdir(mode=0o700)
    db_folder.symlink_to(real_target)

    verdict = denialbreaker.check(db_folder, sid, denialbreaker.Config(mode="report"), now=1000.0)
    assert verdict.tripped is True and verdict.diagnostic == "state-corrupt"
    clean = _agent_event(sid, prompt="local-llm: n/a - code and implementation work")
    code, out, _ = _run_guard(home, agents, clean)  # report mode default
    assert code == 0
    parsed = json.loads(out)
    assert parsed["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "state-corrupt" in parsed["hookSpecificOutput"]["permissionDecisionReason"]

    # Copilot 5093111956: reset() shares .trip.lock with trip_fail_closed() (linearization point).
    folder_lock = tmp_path / "db-lock-share"
    assert denialbreaker.trip_fail_closed(folder_lock, "sess-lock") is True
    monkeypatch.setattr(denialbreaker, "LOCK_SECONDS", 0.05)
    with guardlog.file_lock(folder_lock / ".trip.lock", timeout=0.5):
        assert denialbreaker.reset(folder_lock, "sess-lock") == "state-unavailable"
    assert denialbreaker.reset(folder_lock, "sess-lock") == ""
    assert not list(folder_lock.glob("*.trip"))

    # Copilot 5093111908: safo-guard enforce mode calls trip_fail_closed when denial record fails.
    home2 = tmp_path / "home2"
    home2.mkdir(mode=0o700)
    env2 = {"HOME": str(home2), "PATH": "", "SAFO_DENIAL_BREAKER": "enforce"}
    record = safo_hooks.log_record("2026-12-29T12:00:00", "deny", "block", None, False, "healthy", "")
    data = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny"}}
    monkeypatch.setattr(denialbreaker, "record", lambda *a, **kw: "state-unavailable")
    ctx = LocalContext(io.StringIO(), env2, dt.datetime(2026, 12, 29, 12, 0, 0, tzinfo=dt.UTC))
    run = guard_mode.Run(breaker_session="sess-guard-latch")
    guard_mode.emit_then_persist(ctx, run, data, guardlog.state_dir(env2), record)
    db_folder2 = denialbreaker.state_folder(env2)
    assert db_folder2 is not None
    assert denialbreaker.check(db_folder2, "sess-guard-latch", denialbreaker.Config(mode="enforce"), now=1000.0).refuse


def test_enforce_fails_closed_for_new_session_at_max_tripped_capacity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = tmp_path / "db-cap"
    monkeypatch.setattr(denialbreaker, "MAX_TRIPPED", 2)
    enforce = denialbreaker.Config(mode="enforce")
    report = denialbreaker.Config(mode="report")
    assert denialbreaker.trip_fail_closed(folder, "t1") is True
    assert denialbreaker.trip_fail_closed(folder, "t2") is True

    # New session at MAX_TRIPPED capacity refuses fail-closed in enforce mode with state-capacity,
    # while report mode stays non-blocking and existing sessions remain readable.
    v_enforce = denialbreaker.check(folder, "t3-new", enforce, now=1000.0)
    assert v_enforce.tripped is True and v_enforce.refuse is True and v_enforce.diagnostic == "state-capacity"
    v_report = denialbreaker.check(folder, "t3-new", report, now=1000.0)
    assert v_report.tripped is False and v_report.refuse is False
    assert denialbreaker.check(folder, "t1", enforce, now=1000.0).refuse is True


def test_hooks_status_json_parity_for_denial_breaker_and_approval_broker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    agents = agents_file(tmp_path / "agents.yaml")
    agents_broker = agents_file(tmp_path / "agents-broker.yaml", approval_method="broker")
    monkeypatch.setattr(safo_hooks, "approval_policy", lambda: ("none", frozenset()))
    monkeypatch.setattr(safo_hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(safo_hooks, "APPROVAL_BROKER_SOCKET", tmp_path / "missing.sock")

    # Broker configured: both text and --json report approval_broker and denial_breaker with identical fields.
    code_txt, out_txt, _ = hooks(
        "status", "--agents", str(agents_broker), home=home, env={"SAFO_DENIAL_BREAKER": "enforce"}
    )
    assert code_txt == 0
    assert "approval broker: PARTIAL GATE (socket=absent)" in out_txt
    assert "denial breaker: mode=enforce streak=3 window=10/50" in out_txt

    code_js, out_js, _ = hooks(
        "status", "--agents", str(agents_broker), "--json", home=home, env={"SAFO_DENIAL_BREAKER": "enforce"}
    )
    assert code_js == 0
    data = json.loads(out_js)
    assert data["approval"]["method"] == "broker"
    assert data["approval_broker"] == {"partial_gate": True, "socket_present": False}
    assert data["denial_breaker"] == {"mode": "enforce", "streak": 3, "window_denials": 10, "window": 50}

    # Broker policy floor forces downgrade=True and includes approval_broker in --json even when agents.yaml is token.
    monkeypatch.setattr(safo_hooks, "approval_policy", lambda: ("broker", frozenset()))
    code_floor, out_floor, _ = hooks("status", "--agents", str(agents), "--json", home=home)
    assert code_floor == 0
    floor_data = json.loads(out_floor)
    assert floor_data["approval"]["method"] == "broker"
    assert floor_data["approval"]["downgrade"] is True
    assert floor_data["approval_broker"] == {"partial_gate": True, "socket_present": False}
    assert floor_data["denial_breaker"] == {"mode": "report", "streak": 3, "window_denials": 10, "window": 50}

    # Non-broker configuration omits approval_broker while still reporting denial_breaker in --json.
    monkeypatch.setattr(safo_hooks, "approval_policy", lambda: ("none", frozenset()))
    code_tok, out_tok, _ = hooks("status", "--agents", str(agents), "--json", home=home)
    assert code_tok == 0
    tok_data = json.loads(out_tok)
    assert "approval_broker" not in tok_data
    assert tok_data["denial_breaker"] == {"mode": "report", "streak": 3, "window_denials": 10, "window": 50}


def test_breaker_reset_refuses_concat_pty_and_agyhook_user_prompt_while_allowing_benign() -> None:
    # X1-1 + X1-2: string concatenation, join-split, pty.spawn, and legacy agy-hook user-prompt are all refused.
    for cmd in (
        'python3 -c \'import pty; pty.spawn(["safo","hooks","breaker-"+"re"+"set","--session","SID"])\'',
        'python3 -c \'import subprocess; subprocess.run(["safo","hooks","breaker-"+"re"+"set","--session","SID"])\'',
        'python3 -c \'import subprocess; subprocess.run(["safo","hooks","".join(["break","er-","re","set"])])\'',
        'python3 -c \'import pty; pty.spawn(["safo", "hooks", "status"])\'',
        "safo-agy-hook --event user-prompt -- safo hooks breaker-reset",
        "script -q /dev/null -c 'safo hooks breaker-reset --session s'",
    ):
        with pytest.raises(guard_mode.GeminiEventDeny):
            guard_mode.refuse_breaker_reset({"tool_name": "Bash", "tool_input": {"command": cmd}})

    # Benign commands remain allowed (zero false positives).
    for safe_cmd in (
        "safo hooks status",
        "safo hooks status --json",
        "pytest tests/test_denialbreaker.py",
        "git diff src/safo/denialbreaker.py",
    ):
        guard_mode.refuse_breaker_reset({"tool_name": "Bash", "tool_input": {"command": safe_cmd}})


def test_copilot_trip_fail_closed_fifo_race_does_not_block(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import hashlib
    import time

    folder = tmp_path / "db-fifo"
    folder.mkdir(mode=0o700)
    sid = "sess-fifo-race"
    trip_path = folder / (hashlib.sha256(sid.encode()).hexdigest()[:32] + ".trip")
    os.mkfifo(trip_path, 0o600)

    # Simulate a FIFO racing in between the initial lstat and os.open (first lstat raises FileNotFoundError).
    real_lstat = os.lstat
    calls = 0

    def racing_lstat(
        path: str | bytes | os.PathLike[str] | os.PathLike[bytes], *, dir_fd: int | None = None
    ) -> os.stat_result:
        nonlocal calls
        if dir_fd is not None and str(path).endswith(".trip"):
            calls += 1
            if calls == 1:
                raise FileNotFoundError(path)
        return real_lstat(path, dir_fd=dir_fd)

    monkeypatch.setattr(os, "lstat", racing_lstat)
    started = time.monotonic()
    ok = denialbreaker.trip_fail_closed(folder, sid)
    elapsed = time.monotonic() - started
    assert ok is True
    assert elapsed < 0.5


def test_copilot_approve_doctor_and_downgrade_honor_broker_floor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import argparse
    import datetime as dt

    from safo.errors import ConfigError
    from safo.modes import approve as approve_mode

    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    agents = agents_file(tmp_path / "agents.yaml")
    monkeypatch.setattr(safo_hooks, "approval_policy", lambda: ("broker", frozenset({"opus"})))
    monkeypatch.setattr(safo_hooks, "enrolled_key_count", lambda: 0)

    # safo approve doctor recognizes broker floor as valid (not invalid).
    out = io.StringIO()
    ctx = LocalContext(out, {"HOME": str(home), "PATH": ""}, dt.datetime(2026, 12, 29, 12, 0, 0, tzinfo=dt.UTC))
    doctor_args = argparse.Namespace(agents=str(agents), agents_local="", settings="")
    approve_mode._doctor(ctx, doctor_args)
    rendered = out.getvalue()
    assert "policy: valid" in rendered
    assert "broker policy floor is set and honored" in rendered
    assert "policy: invalid" not in rendered

    # safo approve policy --floor key refuses to downgrade a broker floor.
    policy_args = argparse.Namespace(
        challenge="policy",
        floor="key",
        key_command="",
        key_label="",
        print_script=False,
        check=False,
        i_understand_lockout=False,
    )
    monkeypatch.setattr(approve_mode, "_floor_problem", lambda _target: None)
    with pytest.raises(ConfigError, match="broker policy floor cannot be downgraded"):
        approve_mode.run(ctx, policy_args)

    # safo approve method refuses downgrading broker floor to token or key.
    overlay = tmp_path / "agents.local.yaml"
    for target_method in ("token", "key"):
        err_m = io.StringIO()
        rc_m = cli.main(
            [
                "approve",
                "method",
                target_method,
                "--check",
                "--agents",
                str(agents),
                "--agents-local",
                str(overlay),
            ],
            env={"HOME": str(home), "PATH": ""},
            out=io.StringIO(),
            err=err_m,
        )
        assert rc_m != 0
        assert "broker policy floor cannot be overridden" in err_m.getvalue()


def test_copilot_enforce_allow_record_failure_fails_closed_in_agyhook_and_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import datetime as dt

    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    agents = agents_file(tmp_path / "agents.yaml")
    set_mode(home, "block")

    # 1. safo-agy-hook: failed allow record in enforce mode turns allow into deny and latches .trip.
    bin_dir = ROOT / ".tmp-1303-agy-allow-fail"
    bin_dir.mkdir(mode=0o700, exist_ok=True)
    try:
        allow_stub = _make_stub_guard(bin_dir, "safo-clone-guard", "allow")
        sid_agy = "44444444-4444-4444-8444-444444444444"
        payload = json.dumps(
            {
                "conversationId": sid_agy,
                "rootConversationId": sid_agy,
                "cwd": "/workspace/demo",
                "hookEventName": "PreToolUse",
                "modelName": "gemini-4-hydrogen-low",
                "toolCall": {"name": "run_command", "args": {"CommandLine": "git status"}},
            }
        )
        monkeypatch.setattr(denialbreaker, "record", lambda *a, **kw: "state-unavailable")
        out_agy = io.StringIO()
        env_agy = {
            **os.environ,
            "HOME": str(home),
            "XDG_STATE_HOME": str(home / ".local/state"),
            "SAFO_DENIAL_BREAKER": "enforce",
        }
        rc = agyhook.main(
            ["--event", "pre-tool", "--silent-allow", "--", str(allow_stub)],
            stdin=io.StringIO(payload),
            stdout=out_agy,
            stderr=io.StringIO(),
            env=env_agy,
        )
        assert rc == 0
        parsed_agy = json.loads(out_agy.getvalue())
        assert parsed_agy["decision"] == "deny"
        assert "failed to persist allow state in enforce mode" in parsed_agy["reason"]
        db_folder = denialbreaker.state_folder(env_agy)
        assert db_folder is not None
        assert denialbreaker.check(db_folder, sid_agy, denialbreaker.Config(mode="enforce"), now=1000.0).refuse
    finally:
        for item in bin_dir.glob("*"):
            item.unlink(missing_ok=True)
        bin_dir.rmdir()

    # 2. safo-guard Bash allow path: failed allow record in enforce mode emits deny and latches .trip.
    sid_bash = "sess-bash-allow-fail"
    bash_ev = json.dumps(
        {
            "hook_event_name": "PreToolUse",
            "session_id": sid_bash,
            "tool_name": "Bash",
            "tool_input": {"command": "echo hi"},
        }
    )
    code_b, out_b, _ = _run_guard(home, agents, bash_ev, env={"SAFO_DENIAL_BREAKER": "enforce"})
    assert code_b == 0
    parsed_b = json.loads(out_b)
    assert parsed_b["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "failed to persist allow state in enforce mode" in parsed_b["hookSpecificOutput"]["permissionDecisionReason"]
    db_folder_b = denialbreaker.state_folder({"HOME": str(home)})
    assert db_folder_b is not None
    assert denialbreaker.check(db_folder_b, sid_bash, denialbreaker.Config(mode="enforce"), now=1000.0).refuse

    # 3. safo-guard Agent allow path (emit_then_persist): failed allow record in enforce mode emits deny + latches.
    env_g = {"HOME": str(home), "PATH": "", "SAFO_DENIAL_BREAKER": "enforce"}
    out_allow = io.StringIO()
    ctx_allow = LocalContext(out_allow, env_g, dt.datetime(2026, 12, 29, 12, 0, 0, tzinfo=dt.UTC))
    run_allow = guard_mode.Run(breaker_session="sess-agent-allow-fail")
    allow_rec = safo_hooks.log_record("2026-12-29T12:00:00", "allow", "block", None, False, "healthy", "")
    guard_mode.emit_then_persist(ctx_allow, run_allow, None, guardlog.state_dir(env_g), allow_rec)
    parsed_a = json.loads(out_allow.getvalue())
    assert parsed_a["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "failed to persist allow state in enforce mode" in parsed_a["hookSpecificOutput"]["permissionDecisionReason"]
    assert denialbreaker.check(
        db_folder_b, "sess-agent-allow-fail", denialbreaker.Config(mode="enforce"), now=1000.0
    ).refuse

    # 4. safo-guard deny path when both record() and trip_fail_closed() fail appends visible diagnostic note.
    monkeypatch.setattr(denialbreaker, "trip_fail_closed", lambda *a, **kw: False)
    out_deny = io.StringIO()
    ctx_deny = LocalContext(out_deny, env_g, dt.datetime(2026, 12, 29, 12, 0, 0, tzinfo=dt.UTC))
    run_deny = guard_mode.Run(breaker_session="sess-deny-unpersisted")
    deny_rec = safo_hooks.log_record("2026-12-29T12:00:00", "deny", "block", None, False, "healthy", "")
    deny_data = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": "rule no-issue",
        }
    }
    guard_mode.emit_then_persist(ctx_deny, run_deny, deny_data, guardlog.state_dir(env_g), deny_rec)
    parsed_d = json.loads(out_deny.getvalue())
    assert "fail-closed trip could not be persisted" in parsed_d["hookSpecificOutput"]["permissionDecisionReason"]
