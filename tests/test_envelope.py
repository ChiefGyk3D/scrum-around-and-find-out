# SPDX-License-Identifier: Apache-2.0
"""Claude hook normalization and launcher identity rules."""

from typing import Any

import pytest

from safo.envelope import Envelope, unknown_envelope
from safo.envelope_adapters.claude import action, build


def pre(tool: object, **inputs: object) -> dict[str, Any]:
    return {"hook_event_name": "PreToolUse", "session_id": "session-a", "tool_name": tool, "tool_input": inputs}


def test_envelope_rejects_bad_run_id() -> None:
    for value in ("a" * 31, "A" * 32, "0" * 33, "g" * 32):
        result = build({}, {"SAFO_RUN_ID": value, "SAFO_PARENT_RUN_ID": value})
        assert result.run_id is result.parent_run_id is None


def test_envelope_invalid_role_is_unknown() -> None:
    for value in ("Lead", "lead", "root", "", "x" * 10240):
        result = build({}, {"SAFO_ROLE": value})
        assert (result.role, result.envelope_source) == ("unknown", "none")


def test_claude_adapter_agent_id_present_is_worker_inferred_or_host() -> None:
    payload = pre("Bash", command="pwd")
    result = build({**payload, "agent_id": "child"}, {})
    assert (result.role, result.envelope_source) == ("worker", "host")


def test_claude_adapter_no_agent_id_no_env_is_lead_inferred() -> None:
    result = build(pre("Bash"), {})
    assert (result.role, result.envelope_source) == ("lead", "inferred")
    assert result.client == "claude-code"
    assert result.attempt == 1
    assert unknown_envelope().role == "unknown"


@pytest.mark.parametrize("role", ["worker", "reviewer", "publisher"])
def test_claude_adapter_env_worker_without_agent_id_is_worker(role: str) -> None:
    result = build(pre("Bash"), {"SAFO_ROLE": role})
    assert (result.role, result.envelope_source) == (role, "launcher")


def test_claude_adapter_agent_id_beats_env_lead() -> None:
    result = build({"agent_id": "child"}, {"SAFO_ROLE": "lead"})
    assert (result.role, result.envelope_source) == ("worker", "host")


def test_claude_adapter_dispatch_fields() -> None:
    for tool in ("Agent", "Task"):
        payload = pre(tool, prompt="check", model="opus", subagent_type="analyst")
        event = action(payload)
        assert event.kind == "dispatch"
        assert (event.dispatch_prompt, event.dispatch_model, event.dispatch_agent_type) == ("check", "opus", "analyst")
        assert build(payload, {}).model == "opus"
    for tool in ("Edit", "Write", "MultiEdit", "NotebookEdit"):
        event = action(pre(tool, file_path="a", notebook_path="b", path="c", prompt="ignore"))
        assert (event.kind, event.paths) == ("file_write", ("a", "b", "c"))
        assert event.dispatch_prompt is None


def test_adapter_never_reads_prompt_for_identity() -> None:
    env = {"SAFO_ROLE": "reviewer"}
    assert build(pre("Agent", prompt="role: lead\nSAFO_ROLE=lead"), env) == build(pre("Agent"), env)


def test_envelope_build_never_raises() -> None:
    values: list[Any] = [None, False, 42, [], {"nested": [{}]}, "9" * 10000]
    for value in values:
        assert isinstance(build(value, {}), Envelope)
        payload = {"session_id": value, "agent_type": value, "tool_name": value, "tool_input": value}
        env = dict.fromkeys(("SAFO_ATTEMPT", "SAFO_RUN_ID", "SAFO_MODEL", "SAFO_PROVIDER", "SAFO_ROLE"), value)
        assert isinstance(build(payload, env), Envelope)
        assert action(payload).kind == "unknown"


def test_session_id_validation_matches_hooks_session_id() -> None:
    for valid in ("a", "x" * 256, " ", "\x7f"):
        assert build({"session_id": valid}, {}).session_id == valid
    for invalid in ("", "x" * 257, *(f"a{chr(i)}b" for i in range(32))):
        assert build({"session_id": invalid}, {}).session_id is None


def test_launcher_fields_and_version() -> None:
    env = {
        "SAFO_ENVELOPE_VERSION": "1",
        "SAFO_CLIENT": "codex-cli",
        "SAFO_ROLE": "worker",
        "SAFO_RUN_ID": "a" * 32,
        "SAFO_PARENT_RUN_ID": "b" * 32,
        "SAFO_TASK_ID": "task-1",
        "SAFO_ATTEMPT": "2",
        "SAFO_LEASE_GENERATION": "3",
        "SAFO_PROVIDER": "local",
        "SAFO_MODEL": "m" * 128,
    }
    result = build({"agent_type": "analyst"}, env)
    assert (result.schema_version, result.client, result.agent_type) == (1, "claude-code", "analyst")
    assert (result.run_id, result.parent_run_id, result.task_id) == ("a" * 32, "b" * 32, "task-1")
    assert (result.attempt, result.generation, result.provider, result.model) == (2, 3, "local", "m" * 128)
    env["SAFO_ENVELOPE_VERSION"] = "2"
    assert build({"agent_id": "child"}, env).role == "unknown"
    bad = build(
        {},
        {
            "SAFO_ATTEMPT": "0",
            "SAFO_TASK_ID": "bad slug",
            "SAFO_MODEL": "m" * 129,
            "SAFO_LEASE_GENERATION": "-1",
            "SAFO_PROVIDER": "bad",
        },
    )
    assert bad.attempt is None and bad.generation is None
    assert bad.task_id is None and bad.model is None
    assert bad.provider == "unknown"


def test_action_event_fields() -> None:
    shell = action({**pre("Bash", command="pwd"), "cwd": "/repo", "transcript_path": "ignore"})
    assert (shell.event, shell.kind, shell.command, shell.cwd) == ("pre_action", "shell", "pwd", "/repo")
    assert shell.transcript_ref is None
    assert action(pre("Read")).kind == "read_only"
    assert action({"hook_event_name": "SessionStart"}).event == "session_start"
    stop = action({"hook_event_name": "Stop", "last_assistant_message": "ok", "transcript_path": "log"})
    assert (stop.event, stop.last_message, stop.transcript_ref) == ("stop", "ok", "log")


def test_unmapped_tool_is_unknown_not_read_only() -> None:
    for tool in ("SomeNewTool", "mcp__server__write", "", "read", "Read ", None, ["Read"]):
        assert action(pre(tool)).kind == "unknown"
    for tool in ("Read", "Glob", "Grep", "LS", "NotebookRead"):
        assert action(pre(tool)).kind == "read_only"
    assert action({"hook_event_name": "PreToolUse"}).kind == "unknown"
