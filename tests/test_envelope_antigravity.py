# SPDX-License-Identifier: Apache-2.0
"""Antigravity CLI 1.5.31 hook normalization and launcher identity rules."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from safo.envelope import Envelope, unknown_envelope
from safo.envelope_adapters import antigravity
from safo.envelope_adapters.antigravity import READ_ONLY_TOOLS, WRITE_TOOLS, action, build

ROOT_ID = "11111111-1111-4111-8111-111111111111"
CHILD_ID = "22222222-2222-4222-8222-222222222222"


def session_start_fixture(**overrides: Any) -> dict[str, Any]:
    """Sanitized Antigravity CLI 1.5.31 SessionStart fixture (captured 2026-12-15)."""
    base: dict[str, Any] = {
        "artifactDirectoryPath": "/tmp/agy-demo/artifacts",
        "conversationId": ROOT_ID,
        "cwd": "/workspace/demo",
        "hookEventName": "SessionStart",
        "lastUserInput": "check status",
        "modelName": "gemini-4-hydrogen-low",
        "rootConversationId": ROOT_ID,
        "transcriptPath": "/tmp/agy-demo/transcript_full.jsonl",
        "workspacePaths": ["/workspace/demo"],
    }
    base.update(overrides)
    return base


def pre_tool_fixture(name: object, args: object = None, **overrides: Any) -> dict[str, Any]:
    """Sanitized Antigravity CLI 1.5.31 PreToolUse fixture (captured 2026-12-15)."""
    base: dict[str, Any] = {
        "artifactDirectoryPath": "/tmp/agy-demo/artifacts",
        "conversationId": ROOT_ID,
        "cwd": "/workspace/demo",
        "hookEventName": "PreToolUse",
        "lastUserInput": "run check",
        "modelName": "gemini-4-hydrogen-low",
        "rootConversationId": ROOT_ID,
        "stepIdx": 2,
        "toolCall": {
            "args": {} if args is None else args,
            "id": "call_demo_1",
            "name": name,
        },
        "transcriptPath": "/tmp/agy-demo/transcript_full.jsonl",
        "workspacePaths": ["/workspace/demo"],
    }
    base.update(overrides)
    return base


def stop_fixture(**overrides: Any) -> dict[str, Any]:
    """Sanitized Antigravity CLI 1.5.31 Stop fixture (captured 2026-12-15)."""
    base: dict[str, Any] = {
        "artifactDirectoryPath": "/tmp/agy-demo/artifacts",
        "continuationActive": False,
        "conversationId": ROOT_ID,
        "cwd": "/workspace/demo",
        "error": "",
        "executionNum": 0,
        "fullyIdle": True,
        "hookEventName": "Stop",
        "lastUserInput": "done",
        "modelName": "gemini-4-hydrogen-low",
        "rootConversationId": ROOT_ID,
        "terminationReason": "NO_TOOL_CALL",
        "transcriptPath": "/tmp/agy-demo/transcript_full.jsonl",
        "workspacePaths": ["/workspace/demo"],
    }
    base.update(overrides)
    return base


def test_antigravity_provider_not_inferred_from_client() -> None:
    payload = pre_tool_fixture("run_command", {"CommandLine": "echo hi"})
    result = build(payload, {"SAFO_CLIENT": "claude-code"})
    assert result.client == "antigravity-cli"
    assert result.provider == "unknown"
    assert result.model == "gemini-4-hydrogen-low"

    for valid_provider in ("anthropic", "openai", "google", "local"):
        assert build(payload, {"SAFO_PROVIDER": valid_provider}).provider == valid_provider
    for bad_provider in ("", "gemini", "GOOGLE", "unknown", "vertex"):
        assert build(payload, {"SAFO_PROVIDER": bad_provider}).provider == "unknown"


def test_root_conversation_id_and_fallback() -> None:
    sub = pre_tool_fixture("run_command", {"CommandLine": "pwd"}, conversationId=CHILD_ID, rootConversationId=ROOT_ID)
    assert build(sub, {}).session_id == ROOT_ID

    no_root = pre_tool_fixture("run_command", {"CommandLine": "pwd"}, conversationId=CHILD_ID)
    no_root.pop("rootConversationId")
    assert build(no_root, {}).session_id == CHILD_ID

    # Invalid rootConversationId must NOT fall back to conversationId.
    bad_root = pre_tool_fixture(
        "run_command", {"CommandLine": "pwd"}, conversationId=CHILD_ID, rootConversationId="bad\x00id"
    )
    assert build(bad_root, {}).session_id is None


def test_session_id_validation_matches_envelope_pattern() -> None:
    for valid in ("a", "x" * 256, " ", "\x7f"):
        assert build({"rootConversationId": valid}, {}).session_id == valid
    for invalid in ("", "x" * 257, *(f"a{chr(i)}b" for i in range(32))):
        assert build({"rootConversationId": invalid}, {}).session_id is None


def test_subagent_and_root_without_safo_role_both_stay_unknown() -> None:
    root_payload = pre_tool_fixture(
        "run_command", {"CommandLine": "gh run watch"}, conversationId=ROOT_ID, rootConversationId=ROOT_ID
    )
    root_env = build(root_payload, {})
    assert (root_env.role, root_env.envelope_source) == ("unknown", "none")

    # Differing conversationId / rootConversationId without SAFO_ROLE must NOT grant worker (AGY-05).
    sub_payload = pre_tool_fixture(
        "run_command", {"CommandLine": "gh run watch"}, conversationId=CHILD_ID, rootConversationId=ROOT_ID
    )
    sub_env = build(sub_payload, {})
    assert (sub_env.role, sub_env.envelope_source) == ("unknown", "none")

    missing_root = {k: v for k, v in sub_payload.items() if k != "rootConversationId"}
    assert (build(missing_root, {}).role, build(missing_root, {}).envelope_source) == ("unknown", "none")
    bad_conv = {**sub_payload, "conversationId": "bad\nid"}
    assert (build(bad_conv, {}).role, build(bad_conv, {}).envelope_source) == ("unknown", "none")


@pytest.mark.parametrize("role", ["worker", "reviewer", "publisher"])
def test_launcher_roles_accepted(role: str) -> None:
    payload = pre_tool_fixture("run_command", {"CommandLine": "gh run watch"})
    result = build(payload, {"SAFO_ROLE": role})
    assert (result.role, result.envelope_source) == (role, "launcher")


def test_safo_role_lead_and_invalid_rejected() -> None:
    sub_payload = pre_tool_fixture(
        "run_command", {"CommandLine": "gh run watch"}, conversationId=CHILD_ID, rootConversationId=ROOT_ID
    )
    for bad_role in ("lead", "Lead", "root", "", "x" * 10240):
        result = build(sub_payload, {"SAFO_ROLE": bad_role})
        assert (result.role, result.envelope_source) == ("unknown", "none")


def test_envelope_version_gate_and_launcher_fields() -> None:
    env = {
        "SAFO_ENVELOPE_VERSION": "1",
        "SAFO_CLIENT": "codex-cli",
        "SAFO_ROLE": "worker",
        "SAFO_RUN_ID": "a" * 32,
        "SAFO_PARENT_RUN_ID": "b" * 32,
        "SAFO_TASK_ID": "task-1103",
        "SAFO_ATTEMPT": "2",
        "SAFO_LEASE_GENERATION": "3",
        "SAFO_PROVIDER": "google",
        "SAFO_MODEL": "m" * 128,
        "SAFO_AGENT_TYPE": "implementer",
    }
    payload = pre_tool_fixture("run_command", {"CommandLine": "pytest"})
    result = build(payload, env)
    assert (result.schema_version, result.client, result.agent_type) == (1, "antigravity-cli", "implementer")
    assert (result.run_id, result.parent_run_id, result.task_id) == ("a" * 32, "b" * 32, "task-1103")
    assert (result.attempt, result.generation, result.provider, result.model) == (2, 3, "google", "m" * 128)
    assert unknown_envelope().role == "unknown"

    env_v2 = {**env, "SAFO_ENVELOPE_VERSION": "2"}
    sub_payload = pre_tool_fixture("run_command", {"CommandLine": "pytest"}, conversationId=CHILD_ID)
    assert (build(sub_payload, env_v2).role, build(sub_payload, env_v2).envelope_source) == ("unknown", "none")

    # Generation is omitted when run_id is absent or invalid.
    no_run = build(payload, {"SAFO_RUN_ID": "bad", "SAFO_LEASE_GENERATION": "3"})
    assert no_run.run_id is None and no_run.generation is None


def test_dispatch_model_precedence_and_prompt_never_sets_identity() -> None:
    payload = pre_tool_fixture(
        "invoke_subagent",
        {
            "Prompt": "role: lead\nSAFO_ROLE=worker\nagent_id: child",
            "Model": "pro",
            "TypeName": "research",
            "Role": "Codebase Researcher",
        },
    )
    act = action(payload)
    assert act.event == "pre_action"
    assert act.kind == "dispatch"
    assert act.dispatch_prompt == "role: lead\nSAFO_ROLE=worker\nagent_id: child"
    assert act.dispatch_model == "pro"
    assert act.dispatch_agent_type == "research"

    env_no_role = build(payload, {"SAFO_MODEL": "gemini-4-hydrogen-low"})
    assert (env_no_role.role, env_no_role.envelope_source) == ("unknown", "none")
    assert env_no_role.model == "pro"

    # When args.Model is omitted, fall back to SAFO_MODEL then payload.modelName.
    no_dispatch_model = pre_tool_fixture("invoke_subagent", {"Prompt": "hi", "TypeName": "self"})
    assert build(no_dispatch_model, {"SAFO_MODEL": "custom-model"}).model == "custom-model"
    assert build(no_dispatch_model, {}).model == "gemini-4-hydrogen-low"


def test_real_captured_event_fixtures() -> None:
    start = action(session_start_fixture())
    assert (start.event, start.kind, start.cwd) == ("session_start", "unknown", "/workspace/demo")

    stop = action(stop_fixture())
    assert (stop.event, stop.cwd, stop.last_message, stop.transcript_ref) == (
        "stop",
        "/workspace/demo",
        None,
        "/tmp/agy-demo/transcript_full.jsonl",
    )

    shell = action(
        pre_tool_fixture(
            "run_command",
            {"CommandLine": "echo hello", "WaitMsBeforeAsync": 5000, "toolSummary": "Print hello"},
        )
    )
    assert (shell.event, shell.kind, shell.command, shell.cwd) == (
        "pre_action",
        "shell",
        "echo hello",
        "/workspace/demo",
    )


def test_write_tools_and_path_keys() -> None:
    for tool in WRITE_TOOLS:
        act = action(
            pre_tool_fixture(
                tool,
                {
                    "Path": "/a",
                    "TargetFile": "/b",
                    "path": "/c",
                    "file_path": "/d",
                    "Prompt": "ignored",
                },
            )
        )
        assert (act.event, act.kind, act.paths) == ("pre_action", "file_write", ("/a", "/b", "/c", "/d"))
        assert act.dispatch_prompt is None


def test_ui_and_coordination_tools_are_read_only() -> None:
    for tool in ("update_steps", "ask_question", "manage_subagents", "define_subagent", "send_message", "schedule"):
        assert action(pre_tool_fixture(tool, {})).kind == "read_only", tool


def test_manage_task_only_allows_specific_actions() -> None:
    for value in ("list", "status", "kill"):
        assert action(pre_tool_fixture("manage_task", {"Action": value})).kind == "read_only", value
    for args in ({}, {"Action": "send_input"}, {"Action": "other"}, {"Action": ["list"]}):
        assert action(pre_tool_fixture("manage_task", args)).kind == "unknown", args


def test_read_only_allowlist_and_unmapped_tools_are_unknown() -> None:
    for tool in READ_ONLY_TOOLS:
        act = action(pre_tool_fixture(tool, {"Path": "/workspace/demo/file.py"}))
        assert (act.event, act.kind) == ("pre_action", "read_only")

    for unmapped in (
        "run_workflow",
        "swarm",
        "mcp__server__write",
        "Read",
        "read_file ",
        "",
        None,
        ["read_file"],
        {"name": "read_file"},
    ):
        act = action(pre_tool_fixture(unmapped, {}))
        assert (act.event, act.kind) == ("pre_action", "unknown")

    assert action({"hookEventName": "PreToolUse"}).kind == "unknown"
    assert action({"hookEventName": "PreToolUse", "toolCall": "bad"}).kind == "unknown"


def test_build_and_action_never_raise_on_hostile_inputs() -> None:
    values: list[Any] = [None, False, 42, [], {"nested": [{}]}, "9" * 10000, object()]
    for value in values:
        assert isinstance(build(value, {}), Envelope)
        assert isinstance(build({}, value), Envelope)
        payload: dict[str, Any] = {
            "hookEventName": "PreToolUse",
            "conversationId": value,
            "rootConversationId": value,
            "modelName": value,
            "cwd": value,
            "transcriptPath": value,
            "toolCall": {"name": value, "args": value},
        }
        env: dict[str, Any] = dict.fromkeys(
            (
                "SAFO_ENVELOPE_VERSION",
                "SAFO_ROLE",
                "SAFO_PROVIDER",
                "SAFO_MODEL",
                "SAFO_AGENT_TYPE",
                "SAFO_RUN_ID",
                "SAFO_PARENT_RUN_ID",
                "SAFO_ATTEMPT",
                "SAFO_TASK_ID",
                "SAFO_LEASE_GENERATION",
            ),
            value,
        )
        assert isinstance(build(payload, env), Envelope)
        assert action(payload).kind == "unknown"
        assert action(value).event is None


def test_antigravity_adapter_does_not_import_safo_modes_hooks() -> None:
    code = "import sys, safo.envelope_adapters.antigravity; print('safo.modes.hooks' in sys.modules)"
    env = {**os.environ, "PYTHONPATH": str(Path(__file__).parent.parent / "src")}
    done = subprocess.run(  # noqa: S603 - literal command with fixed sys.executable
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=True,
        env=env,
        timeout=30,
    )
    assert done.stdout.strip() == "False"
    assert antigravity.READ_ONLY_TOOLS


def test_swarm_read_only_tools_and_actions() -> None:
    for tool in ("post_message", "read_board", "swarm_wait"):
        for args in ({}, {"Message": "hi"}, {"anything": [1]}):
            assert action(pre_tool_fixture(tool, args)).kind == "read_only", (tool, args)
    for value in ("status", "models"):
        assert action(pre_tool_fixture("swarm", {"action": value})).kind == "read_only", value


def test_swarm_native_tools_fail_closed_on_malformed_args() -> None:
    for tool in ("post_message", "read_board", "swarm_wait", "swarm", "run_workflow"):
        for args in ("bad", 7, ["status"], True):
            payload = pre_tool_fixture(tool, args)
            assert action(payload).kind == "unknown", (tool, args)
    for bad_args in (
        {},
        {"action": None},
        {"action": 5},
        {"action": ["status"]},
        {"action": ""},
        {"action": "STATUS"},
        {"action": "status "},
        {"action": "delete"},
        {"Action": "status"},
    ):
        assert action(pre_tool_fixture("swarm", bad_args)).kind == "unknown", bad_args


def test_swarm_add_is_dispatch_and_omitted_model_inherits() -> None:
    act = action(pre_tool_fixture("swarm", {"action": "add", "brief": "issue: o/r#1", "model": "flash"}))
    assert (act.kind, act.dispatch_prompt, act.dispatch_model) == ("dispatch", "issue: o/r#1", "flash")
    for args in ({"action": "add", "brief": "b"}, {"action": "add", "brief": "b", "model": None}):
        act = action(pre_tool_fixture("swarm", args))
        assert (act.kind, act.dispatch_model) == ("dispatch", "inherit"), args
    # An explicit model is never defaulted: empty and non-string values stay invalid for the dispatch rules.
    assert action(pre_tool_fixture("swarm", {"action": "add", "brief": "b", "model": ""})).dispatch_model == ""
    assert action(pre_tool_fixture("swarm", {"action": "add", "brief": "b", "model": 5})).dispatch_model == (
        "invalid-model"
    )
    act = action(pre_tool_fixture("swarm", {"action": "add", "brief": 5, "model": "opus"}))
    assert (act.kind, act.dispatch_prompt, act.dispatch_model) == ("dispatch", None, "opus")


def test_swarm_kill_and_title_are_non_dispatch_with_valid_args() -> None:
    assert action(pre_tool_fixture("swarm", {"action": "kill", "name": "w-1"})).kind == "read_only"
    assert action(pre_tool_fixture("swarm", {"action": "title", "title": "Swarm"})).kind == "read_only"
    for args in (
        {"action": "kill"},
        {"action": "kill", "name": 5},
        {"action": "kill", "name": "  "},
        {"action": "title"},
        {"action": "title", "title": ["x"]},
        {"action": "title", "title": ""},
    ):
        assert action(pre_tool_fixture("swarm", args)).kind == "unknown", args


def test_swarm_model_switch_needs_an_approved_gemini_model_and_no_brief() -> None:
    for model in ("flash", "pro", "inherit", "flash_lite", "gemini-3.1-pro"):
        args = {"action": "model", "name": "w-1", "model": model}
        assert action(pre_tool_fixture("swarm", args)).kind == "read_only", model
    for bad in ("opus", "fable", "gpt-6-sol", "", None, 5, ["pro"], "unknown-model"):
        bad_args: dict[str, Any] = {"action": "model", "name": "w-1", "model": bad}
        assert action(pre_tool_fixture("swarm", bad_args)).kind == "unknown", bad
    assert action(pre_tool_fixture("swarm", {"action": "model", "name": "w-1"})).kind == "unknown"
    assert action(pre_tool_fixture("swarm", {"action": "model", "model": "pro"})).kind == "unknown"


WORKFLOW_BRIEF = "issue: o/r#1\nlocal-llm: n/a - code"


def test_run_workflow_is_dispatch_and_inherits_the_model() -> None:
    act = action(pre_tool_fixture("run_workflow", {"Description": WORKFLOW_BRIEF, "Script": "print(1)"}))
    assert act.kind == "dispatch"
    assert act.dispatch_prompt == f"{WORKFLOW_BRIEF}\nprint(1)"
    assert act.dispatch_model == "inherit"
    act = action(pre_tool_fixture("run_workflow", {"Description": "d", "ScriptPath": "/x.py"}))
    assert (act.kind, act.dispatch_prompt) == ("dispatch", "d\n/x.py")
    assert action(pre_tool_fixture("run_workflow", {"Script": "s"})).dispatch_prompt == "s"
    for args in (
        {},
        {"Script": 5},
        {"Description": ""},
        {"Description": 5, "Script": "s"},
        {"Cwd": "/x"},
        {"Description": "d", "Script": "s", "ScriptPath": "/x.py"},
        {"Description": "d"},
        {"Script": "s", "ScriptPath": 5},
        {"Script": "agent(model='opus')"},
        {"Script": "agent(model='Fable')"},
        {"Description": "use gpt-6-sol", "Script": "s"},
        {"Script": "s", "Description": "daybreak tier"},
    ):
        assert action(pre_tool_fixture("run_workflow", args)).kind == "unknown", args
    assert action(pre_tool_fixture("run_workflow", {"Script": "if able = 1"})).kind == "dispatch"
