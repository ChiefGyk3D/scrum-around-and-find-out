# SPDX-License-Identifier: Apache-2.0
"""Antigravity CLI 1.5.31 hook normalization and launcher identity rules."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import Mock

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


@pytest.mark.parametrize("subtype", ["browser", "research", "self", " Browser ", ["browser"], None])
def test_invoke_subagent_preserves_exact_type_independently_of_role(subtype: object) -> None:
    args = {"Prompt": "Look up docs", "Model": "flash", "TypeName": subtype, "Role": "research"}
    act = action(pre_tool_fixture("invoke_subagent", args), host_model="pro")
    assert (act.kind, act.dispatch_model) == ("dispatch", "flash")
    assert act.dispatch_agent_type == (subtype if isinstance(subtype, str) else None)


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


def test_ui_and_coordination_tools() -> None:
    for tool in ("update_steps", "ask_question"):
        assert action(pre_tool_fixture(tool, {})).kind == "read_only", tool

    assert action(pre_tool_fixture("manage_subagents", {"Action": "list"})).kind == "read_only"
    for args in ({}, {"Action": "status"}, {"Action": "kill"}, {"Action": ["list"]}):
        assert action(pre_tool_fixture("manage_subagents", args)).kind == "unknown", args
    for tool in ("define_subagent", "send_message", "schedule"):
        assert action(pre_tool_fixture(tool, {})).kind == "unknown", tool


def test_native_web_tools_are_read_only() -> None:
    for tool in ("search_web", "read_url_content"):
        assert action(pre_tool_fixture(tool, {})).kind == "read_only", tool
    assert action(pre_tool_fixture("run_command", {"CommandLine": "curl https://example.com"})).kind == "shell"


def test_update_focus_requires_empty_object_args() -> None:
    payload = pre_tool_fixture("update_focus", {})
    assert action(payload).kind == "read_only"
    del payload["toolCall"]["args"]
    assert action(payload).kind == "unknown"
    args: object
    for args in (
        None,
        [],
        "",
        1,
        False,
        {"Path": "../../outside", "Action": "write", "Content": "x"},
        {"Path": "/workspace/demo/file.py"},
        {"Action": "read"},
        {"Focus": "demo"},
        {"Focus": None},
        {"Focus": "a\nb"},
        {"Focus": "x" * 4096},
        {"\0": ""},
    ):
        payload["toolCall"]["args"] = args
        assert action(payload).kind == "unknown", args


def test_manage_task_only_allows_specific_actions() -> None:
    for value in ("list", "status"):
        assert action(pre_tool_fixture("manage_task", {"Action": value})).kind == "read_only", value
    for args in ({}, {"Action": "kill"}, {"Action": "send_input"}, {"Action": "other"}, {"Action": ["list"]}):
        assert action(pre_tool_fixture("manage_task", args)).kind == "unknown", args


def test_read_only_allowlist_and_unmapped_tools_are_unknown() -> None:
    for tool in READ_ONLY_TOOLS:
        act = action(pre_tool_fixture(tool, {"Path": "/workspace/demo/file.py"}))
        assert (act.event, act.kind) == ("pre_action", "read_only")

    for unmapped in (
        "update_focus ",
        "Update_Focus",
        "web_fetch",
        "curl",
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
    act = action(pre_tool_fixture("swarm", {"action": "add", "name": "w", "brief": "issue: o/r#1", "model": "flash"}))
    assert (act.kind, act.dispatch_prompt, act.dispatch_model) == ("dispatch", "issue: o/r#1", "flash")
    for args in (
        {"action": "add", "name": "w", "brief": "b"},
        {"action": "add", "name": "w", "brief": "b", "model": None},
        {"action": "add", "name": "w", "brief": "b", "model": "Inherit"},
    ):
        act = action(pre_tool_fixture("swarm", args))
        assert (act.kind, act.dispatch_model) == ("dispatch", "inherit"), args
    # An explicit model is never defaulted: empty and non-string values fail closed.
    for bad in ("", 5, " "):
        bad_add: dict[str, Any] = {"action": "add", "name": "w", "brief": "b", "model": bad}
        assert action(pre_tool_fixture("swarm", bad_add)).kind == "unknown", bad
    act = action(pre_tool_fixture("swarm", {"action": "add", "name": "w", "brief": "b", "model": "opus"}))
    assert (act.kind, act.dispatch_model) == ("dispatch", "opus")
    assert action(pre_tool_fixture("swarm", {"action": "add", "name": "w", "brief": 5})).kind == "unknown"


def test_swarm_add_resolves_inherit_to_the_host_model() -> None:
    payload = pre_tool_fixture("swarm", {"action": "add", "name": "w", "brief": "b"})
    assert action(payload, "claude-opus-5-5").dispatch_model == "opus"
    assert action(payload, "Claude Sonnet 5.5 (Medium)").dispatch_model == "sonnet"
    assert action(payload, "Gemini 3.1 Pro (High)").dispatch_model == "Gemini 3.1 Pro (High)"
    for host in ("Gemini 3 Ultra", "gemini-3-opus", "flash", "gemini-3.1-pro"):
        assert action(payload, host).dispatch_model == host
    assert action(payload, "mystery-model").dispatch_model == "mystery-model"
    assert action(payload, "").dispatch_model == "inherit"
    assert action(payload, None).dispatch_model == "inherit"
    explicit = pre_tool_fixture("swarm", {"action": "add", "name": "w", "brief": "b", "model": "flash"})
    assert action(explicit, "opus").dispatch_model == "flash"
    sub = pre_tool_fixture("invoke_subagent", {"Prompt": "p", "Model": "inherit"})
    assert action(sub, "opus").dispatch_model == "opus"


def test_invoke_subagent_omitted_model_inherits_host() -> None:
    payload = pre_tool_fixture("invoke_subagent", {"Prompt": "p"})
    payload.pop("modelName", None)
    assert action(payload).dispatch_model == "inherit"
    assert action(payload, "opus").dispatch_model == "opus"
    assert action(payload, "gemini-4-hydrogen-low").dispatch_model == "gemini-4-hydrogen-low"


def test_swarm_add_validates_every_key() -> None:
    base: dict[str, Any] = {"action": "add", "name": "w", "brief": "b", "model": "flash"}
    good = {**base, "tasks": ["a", "b"], "n": 2, "fork": "coordinator", "workspace": "share"}
    act = action(pre_tool_fixture("swarm", good))
    assert (act.kind, act.dispatch_prompt) == ("dispatch", "b\na\nb")
    bad_extras: tuple[dict[str, Any], ...] = (
        {"extra": 1},
        {"n": True},
        {"n": 0},
        {"n": 17},
        {"n": "2"},
        {"n": 2.0},
        {"tasks": []},
        {"tasks": "x"},
        {"tasks": [""]},
        {"tasks": [5]},
        {"tasks": ["x"] * 33},
        {"fork": ""},
        {"fork": 5},
        {"workspace": "other"},
        {"workspace": ""},
        {"workspace": None},
    )
    for extra in bad_extras:
        assert action(pre_tool_fixture("swarm", {**base, **extra})).kind == "unknown", extra
    for missing in ("name", "brief"):
        assert action(pre_tool_fixture("swarm", {k: v for k, v in base.items() if k != missing})).kind == "unknown"
    for name in ("", " ", 5):
        assert action(pre_tool_fixture("swarm", {**base, "name": name})).kind == "unknown", name
    for ok in ({"n": 1}, {"n": 16}, {"tasks": ["x"] * 32}, {"workspace": "inherit"}, {"workspace": "branch"}):
        assert action(pre_tool_fixture("swarm", {**base, **ok})).kind == "dispatch", ok
    # Forbidden content hidden in `tasks` reaches the dispatch rules through the prompt text.
    hidden = action(pre_tool_fixture("swarm", {**base, "tasks": ["daybreak: probe"]}))
    assert "daybreak: probe" in (hidden.dispatch_prompt or "")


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


def test_swarm_model_switch_is_never_read_only_and_needs_an_approved_model() -> None:
    for model in ("gemini-2.5-flash", "gemini-2.5-pro", "gemini-2.5-flash-lite", "gemini-3.1-pro"):
        switch: dict[str, Any] = {"action": "model", "name": "w-1", "model": model}
        act = action(pre_tool_fixture("swarm", switch))
        assert (act.kind, act.dispatch_model) == ("model_switch", model), model
    # The name may be omitted (switch yourself) but not empty or non-string.
    assert action(pre_tool_fixture("swarm", {"action": "model", "model": "gemini-2.5-flash"})).kind == "model_switch"
    assert (
        action(pre_tool_fixture("swarm", {"action": "model", "name": None, "model": "gemini-2.5-flash"})).kind
        == "model_switch"
    )
    for bad_name in ("", " ", 5, ["w"]):
        bad_name_args: dict[str, Any] = {"action": "model", "name": bad_name, "model": "gemini-2.5-flash"}
        assert action(pre_tool_fixture("swarm", bad_name_args)).kind == "unknown", bad_name
    for bad in ("opus", "fable", "gpt-6-sol", "", None, 5, ["gemini-2.5-pro"], "unknown-model", "inherit", "Inherit"):
        bad_args: dict[str, Any] = {"action": "model", "name": "w-1", "model": bad}
        assert action(pre_tool_fixture("swarm", bad_args)).kind == "unknown", bad
    assert action(pre_tool_fixture("swarm", {"action": "model", "name": "w-1"})).kind == "unknown"
    assert (
        action(pre_tool_fixture("swarm", {"action": "model", "model": "gemini-2.5-pro", "extra": 1})).kind == "unknown"
    )


@pytest.mark.parametrize("alias", ["flash", "pro", "flash_lite"])
def test_swarm_switch_and_workflow_reject_symbolic_models(alias: str) -> None:
    assert action(pre_tool_fixture("swarm", {"action": "model", "model": alias})).kind == "unknown"
    assert run_workflow(Script=f"agent('x', model={alias!r})").kind == "unknown"


def test_swarm_model_switch_honors_the_approval_policy_floor(monkeypatch: pytest.MonkeyPatch) -> None:
    from safo import hooks

    payload = pre_tool_fixture("swarm", {"action": "model", "name": "w", "model": "gemini-2.5-pro"})
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("key", frozenset({"gemini-2.5-pro"})))
    assert action(payload).kind == "unknown"
    assert (
        action(pre_tool_fixture("swarm", {"action": "model", "name": "w", "model": "gemini-2.5-flash"})).kind
        == "model_switch"
    )
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("invalid", frozenset()))
    assert action(payload).kind == "unknown"
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    assert action(payload).kind == "model_switch"

    def boom() -> tuple[str, frozenset[str]]:
        raise RuntimeError

    monkeypatch.setattr(hooks, "approval_policy", boom)
    assert action(payload).kind == "unknown"


WORKFLOW_BRIEF = "issue: o/r#1\nlocal-llm: n/a - code"
CLEAN_SCRIPT = "agent('x', model='gemini-2.5-flash')\n"


def write_script(directory: Path, text: str | bytes, name: str = "wf.py", mode: int = 0o600) -> Path:
    path = directory / name
    path.write_bytes(text.encode("utf-8") if isinstance(text, str) else text)
    path.chmod(mode)
    return path


def run_workflow(**args: Any) -> Any:
    return action(pre_tool_fixture("run_workflow", args))


def test_run_workflow_is_dispatch_and_inherits_the_model() -> None:
    act = run_workflow(Description=WORKFLOW_BRIEF, Script="print(1)")
    assert act.kind == "dispatch"
    assert act.dispatch_prompt == f"{WORKFLOW_BRIEF}\nprint(1)"
    assert act.dispatch_model == "inherit"
    assert run_workflow(Script="x = 1").dispatch_prompt == "x = 1"
    assert run_workflow(Script=CLEAN_SCRIPT, Description=WORKFLOW_BRIEF).dispatch_model == "inherit"
    assert action(pre_tool_fixture("run_workflow", {"Script": "x = 1"}), "opus").dispatch_model == "opus"
    for args in (
        {},
        {"Script": 5},
        {"Description": ""},
        {"Description": 5, "Script": "x = 1"},
        {"Cwd": "/x"},
        {"Description": "d", "Script": "x = 1", "ScriptPath": "/x.py"},
        {"Description": "d"},
        {"Script": "x = 1", "ScriptPath": 5},
        {"Script": "agent(model='opus')"},
        {"Script": "agent(model='Fable')"},
        {"Description": "use gpt-6-sol", "Script": "x = 1"},
        {"Script": "x = 1", "Description": "daybreak tier"},
        {"Script": "if able = 1"},
        {"Script": "x = 1\n" + "#" * 262_144},
    ):
        assert action(pre_tool_fixture("run_workflow", args)).kind == "unknown", args


def test_workflow_accepts_only_documented_keys() -> None:
    assert run_workflow(Script=CLEAN_SCRIPT, Args=["x"], Cwd="/work", WaitMsBeforeAsync=100).kind == "dispatch"
    assert run_workflow(Script=CLEAN_SCRIPT, Extra=None).kind == "unknown"


def test_workflow_rejects_ambiguous_sources_before_reading(monkeypatch: pytest.MonkeyPatch) -> None:
    reader = Mock(return_value=CLEAN_SCRIPT)
    monkeypatch.setattr(antigravity, "_read_script_path", reader)
    for script in (None, "", CLEAN_SCRIPT):
        assert run_workflow(Script=script, ScriptPath="/work/script.py").kind == "unknown"
    assert run_workflow(Script=CLEAN_SCRIPT, ScriptPath=None).kind == "unknown"
    assert run_workflow(ScriptPath="/work/script.py", Extra=True).kind == "unknown"
    reader.assert_not_called()


@pytest.mark.parametrize(
    "script",
    (
        "import os as host; host.system('true')",
        "import math",
        "from math import sqrt",
        "obj.agent('x')",
        "obj.print(1)",
        "other('x')",
        "print = other; print(1)",
        "def agent(): pass",
    ),
)
def test_workflow_allows_only_direct_primitive_calls(script: str) -> None:
    assert run_workflow(Script=script).kind == "unknown"


@pytest.mark.parametrize(
    "script",
    (
        'f = agent\nf(**{"mo" + "del": "op" + "us", "prompt": "hi"})',
        "f = agent",
        "agent('hi')\nf = agent",
        "f = obj.agent",
        "[agent][0]('hi')",
        "run(agent)",
        "f = parallel",
        "f = pipeline",
        "f = invoke_subagent",
        "f = swarm",
        "foo(**kwargs)",
        "foo(*args)",
        "{**other}",
        "{'mo' + 'del': 'gemini-2.5-flash'}",
        "print(dict(**kw))",
        "dict(Model=target)",
    ),
)
def test_run_workflow_rejects_indirect_dispatch_and_dynamic_arguments(script: str) -> None:
    assert run_workflow(Script=script).kind == "unknown"


@pytest.mark.parametrize(
    "script",
    [
        'jobs = [{"model": "gemini-2.5-flash"}]; jobs[0]["model"] = "o" + "pus"; parallel(jobs)',
        'job = {}; alias = job; alias["model"] = "gemini-2.5-pro"; parallel([job])',
        'job = {}; other = job.model = "gemini-2.5-flash"',
        "a, jobs[0] = pair",
        "a, *rest = jobs",
        'for job["model"] in models: pass',
        'parallel([{} | {"model": "gemini-2.5-flash"}])',
        'job = {"model": "gemini-2.5-flash"}; parallel([job | overrides])',
        "parallel([(job := {})])",
        "parallel([{k: v for k, v in pairs}])",
        "parallel({job for job in jobs})",
        'parallel([x for job["model"] in models])',
        'parallel(x for job["model"] in models)',
        'job |= {"model": "gemini-2.5-flash"}',
        "jobs[0] += 1",
        'parallel([{"model": f"gemini-2.5-flash"}])',
        'parallel([dict([("model", target)])])',
    ],
)
def test_workflow_rejects_mutation_and_dynamic_specs(script: str) -> None:
    assert run_workflow(Script=script).kind == "unknown"


def test_workflow_literal_jobs_keep_their_models() -> None:
    script = 'jobs = [{"model": "gemini-2.5-flash"}, dict(Model="gemini-2.5-pro")]; parallel(jobs)'
    assert run_workflow(Script=script).extra_models == ("gemini-2.5-flash", "gemini-2.5-pro")


def test_run_workflow_scripts_cannot_smuggle_a_model() -> None:
    for script in (
        "agent('x', model='op' + 'us')",
        "agent('x', model=name)",
        "agent('x', Model=f'{a}')",
        "agent('x', model='pro-max')",
        "agent('x', model=5)",
        "agent('x', model=None)",
        "agent({'model': 'zzz'})",
        "ev" + "al('1')",
        "ex" + "ec('1')",
        "compile('1', 'f', 'exec')",
        "__import__('os')",
        "getattr(x, 'agent')(model='gemini-2.5-flash')",
        "e = eval\ne('1')",
        "import builtins\nbuiltins.ev" + "al('1')",
        'builtins.__dict__["ex"+"ec"]("x")',
        "chr(111)",
        "import importlib as loader",
        "from sys import modules as items",
        "from package import inspect as check",
        "d['x']()",
        "factory()()",
        "agent(*args)",
        "obj.pipeline(*args)",
        "obj.__class__",
        "__builtins__",
        "dict(model=target)",
        "agent('x', **kw)",
        "parallel(**kw)",
        "pipeline(**kw)",
        "x.invoke_subagent(**kw)",
        "swarm(**kw)",
    ):
        assert run_workflow(Script=script).kind == "unknown", script
    for script in (
        CLEAN_SCRIPT,
        "jobs = [agent('x'), agent('y')]\nparallel(jobs)",
        "pipeline([agent('x')])",
        "invoke_subagent('x')",
        "swarm('x')",
        "agent('x', model='gemini-3.1-pro')\nparallel([agent('y', Model='gemini-2.5-pro')])",
        "print(dict(Model='gemini-2.5-flash'))",
        "agent('x')",
    ):
        assert run_workflow(Script=script, Description=WORKFLOW_BRIEF).kind == "dispatch", script


def test_run_workflow_script_models_honor_the_approval_policy(monkeypatch: pytest.MonkeyPatch) -> None:
    from safo import hooks

    monkeypatch.setattr(hooks, "approval_policy", lambda: ("key", frozenset({"gemini-2.5-pro"})))
    assert run_workflow(Script="agent('x', model='gemini-2.5-pro')").kind == "unknown"
    assert run_workflow(Script="agent('x', model='gemini-2.5-flash')").kind == "dispatch"


def test_run_workflow_script_path_is_read_safely(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    script = write_script(tmp_path, CLEAN_SCRIPT)
    real = str(script.resolve())
    assert run_workflow(ScriptPath=real).kind == "unknown"
    assert run_workflow(Script=CLEAN_SCRIPT).kind == "dispatch"

    # Keep the actual file reads and file types. Simulate a protected installation prefix.
    def trusted(info: os.stat_result, uid: int = 0, writable: int = 0) -> os.stat_result:
        fields = list(info)
        fields[0] = (info.st_mode & ~0o022) | writable
        fields[4] = uid
        return os.stat_result(fields)

    filesystem = Mock(wraps=os)
    filesystem.O_RDONLY, filesystem.O_NOFOLLOW = os.O_RDONLY, os.O_NOFOLLOW
    filesystem.O_NONBLOCK, filesystem.O_CLOEXEC = os.O_NONBLOCK, os.O_CLOEXEC
    monkeypatch.setattr(antigravity, "os", filesystem)
    for uid, write_bits in ((1000, 0), (0, 0o020), (0, 0o002)):
        filesystem.lstat.side_effect = lambda path, uid=uid, write_bits=write_bits: (
            trusted(os.lstat(path), uid, write_bits) if path == tmp_path else trusted(os.lstat(path))
        )
        assert run_workflow(ScriptPath=real).kind == "unknown"
        filesystem.lstat.side_effect = lambda path: trusted(os.lstat(path))
        filesystem.fstat.side_effect = lambda fd, uid=uid, write_bits=write_bits: trusted(os.fstat(fd), uid, write_bits)
        assert run_workflow(ScriptPath=real).kind == "unknown"
    filesystem.fstat.side_effect = lambda fd: trusted(os.fstat(fd), writable=os.fstat(fd).st_mode & 0o022)
    act = run_workflow(Description=WORKFLOW_BRIEF, ScriptPath=real)
    assert act.kind == "dispatch"
    assert act.dispatch_prompt == f"{WORKFLOW_BRIEF}\n{CLEAN_SCRIPT}"
    assert real not in (act.dispatch_prompt or "")

    duplicate = tmp_path / "duplicate.py"
    duplicate.hardlink_to(script)
    assert run_workflow(ScriptPath=real).kind == "unknown"
    duplicate.unlink()
    bad = write_script(tmp_path, "agent('x', model='opus')\n", "bad.py")
    assert run_workflow(ScriptPath=str(bad.resolve())).kind == "unknown"
    dynamic = write_script(tmp_path, "agent('x', model=m)\n", "dyn.py")
    assert run_workflow(ScriptPath=str(dynamic.resolve())).kind == "unknown"
    link = tmp_path / "link.py"
    link.symlink_to(script)
    assert run_workflow(ScriptPath=str(link)).kind == "unknown"
    linked_dir = tmp_path / "dir"
    linked_dir.symlink_to(tmp_path, target_is_directory=True)
    assert run_workflow(ScriptPath=str(linked_dir / "wf.py")).kind == "unknown"
    for path in (
        "wf.py",
        "",
        str(tmp_path / "missing.py"),
        str(tmp_path),
        real + "\0",
        str(tmp_path / "sub" / ".." / "wf.py"),
        5,
    ):
        assert run_workflow(ScriptPath=path).kind == "unknown", path
    assert run_workflow(ScriptPath=str(write_script(tmp_path, "", "empty.py").resolve())).kind == "unknown"
    assert run_workflow(ScriptPath=str(write_script(tmp_path, b"\xff\xfe", "bin.py").resolve())).kind == "unknown"
    big = write_script(tmp_path, "x = 1\n" + "#" * 262_144, "big.py")
    assert run_workflow(ScriptPath=str(big.resolve())).kind == "unknown"
    syntax = write_script(tmp_path, "def (\n", "syn.py")
    assert run_workflow(ScriptPath=str(syntax.resolve())).kind == "unknown"
    writable = write_script(tmp_path, CLEAN_SCRIPT, "ww.py", mode=0o666)
    assert run_workflow(ScriptPath=str(writable.resolve())).kind == "unknown"
    fifo = tmp_path / "fifo.py"
    os.mkfifo(fifo)
    assert run_workflow(ScriptPath=str(fifo.resolve())).kind == "unknown"
    # A forbidden name inside the loaded file is scanned like inline text.
    cyber = write_script(tmp_path, "# daybreak tier\nx = 1\n", "cyber.py")
    assert run_workflow(ScriptPath=str(cyber.resolve())).kind == "unknown"


@pytest.mark.parametrize("name", ["research", "Research", "Explore", "explore", " research ", "r\u0435search", 7])
def test_define_subagent_rejects_reserved_readonly_names(name: object) -> None:
    assert action(pre_tool_fixture("define_subagent", {"Name": name, "EnableWriteTools": True})).kind == "unknown"


def test_define_subagent_fails_closed_for_non_reserved_names() -> None:
    assert action(pre_tool_fixture("define_subagent", {"Name": "custom-helper"})).kind == "unknown"


def test_send_message_valid_and_fail_closed() -> None:
    for recipient in (ROOT_ID, ROOT_ID.upper(), "a1b2c3d4-e5f6-4a7b-8c9d-0123456789ef"):
        act = action(pre_tool_fixture("send_message", {"Recipient": recipient, "Message": "Task complete."}))
        assert (act.event, act.kind, act.coord_text) == ("pre_action", "coord", "Task complete."), recipient
    max_msg = "x" * antigravity.MAX_SCRIPT_BYTES
    max_act = action(pre_tool_fixture("send_message", {"Recipient": ROOT_ID, "Message": max_msg}))
    assert (max_act.kind, max_act.coord_text) == ("coord", max_msg)

    # Missing args key or malformed non-dict args fail closed.
    no_args = pre_tool_fixture("send_message", {})
    del no_args["toolCall"]["args"]
    assert action(no_args).kind == "unknown"
    for malformed in ("bad", 7, [ROOT_ID], True):
        assert action(pre_tool_fixture("send_message", malformed)).kind == "unknown", malformed

    bad_cases: tuple[dict[str, Any], ...] = (
        {},
        {"Recipient": ROOT_ID},
        {"Message": "hi"},
        {"Recipient": ROOT_ID, "Message": "hi", "Extra": 1},
        {"Recipient": "", "Message": "hi"},
        {"Recipient": f" {ROOT_ID} ", "Message": "hi"},
        {"Recipient": f"{ROOT_ID}\n", "Message": "hi"},
        {"Recipient": "not-a-uuid", "Message": "hi"},
        {"Recipient": ROOT_ID[:-1] + "g", "Message": "hi"},
        {"Recipient": ROOT_ID + "a", "Message": "hi"},
        {"Recipient": None, "Message": "hi"},
        {"Recipient": 123, "Message": "hi"},
        {"Recipient": ROOT_ID, "Message": ""},
        {"Recipient": ROOT_ID, "Message": "   \t\n"},
        {"Recipient": ROOT_ID, "Message": "ok\x00hidden"},
        {"Recipient": ROOT_ID, "Message": "x" * (antigravity.MAX_SCRIPT_BYTES + 1)},
        {"Recipient": ROOT_ID, "Message": "\u00e9" * (antigravity.MAX_SCRIPT_BYTES // 2 + 1)},
        {"Recipient": ROOT_ID, "Message": "\ud800"},
        {"Recipient": ROOT_ID, "Message": None},
        {"Recipient": ROOT_ID, "Message": ["hi"]},
    )
    for bad in bad_cases:
        assert action(pre_tool_fixture("send_message", bad)).kind == "unknown", bad


def test_schedule_valid_and_fail_closed() -> None:
    valid_cases: tuple[dict[str, Any], ...] = (
        {"DurationSeconds": 1, "Prompt": "check status"},
        {"DurationSeconds": 60, "Prompt": "check status", "TimerCondition": "never"},
        {"DurationSeconds": 300, "Prompt": "check status", "TimerCondition": "any", "IsDaemon": False},
        {"DurationSeconds": 3600, "Prompt": "check status", "TimerCondition": None, "IsDaemon": None},
        {"DurationSeconds": 120, "Prompt": "check status", "TimerCondition": CHILD_ID},
        {"DurationSeconds": 120, "Prompt": "check status", "TimerCondition": "task_123:bg-1"},
        {"DurationSeconds": 30, "Prompt": "x" * antigravity.MAX_SCRIPT_BYTES},
    )
    for good in valid_cases:
        act = action(pre_tool_fixture("schedule", good))
        assert (act.event, act.kind, act.coord_text) == ("pre_action", "coord", good["Prompt"]), good

    no_args = pre_tool_fixture("schedule", {})
    del no_args["toolCall"]["args"]
    assert action(no_args).kind == "unknown"
    for malformed in ("bad", 7, [60], False):
        assert action(pre_tool_fixture("schedule", malformed)).kind == "unknown", malformed

    base: dict[str, Any] = {"DurationSeconds": 60, "Prompt": "check status"}
    bad_cases: tuple[dict[str, Any], ...] = (
        {},
        {"DurationSeconds": 60},
        {"Prompt": "check status"},
        {"CronExpression": "*/5 * * * *", "Prompt": "tick"},
        {**base, "CronExpression": "*/5 * * * *"},
        {**base, "CronExpression": None},
        {**base, "ExactTiming": False},
        {**base, "ExactTiming": True},
        {**base, "MaxIterations": 1},
        {**base, "MaxIterations": None},
        {**base, "Extra": "x"},
        {**base, "IsDaemon": True},
        {**base, "IsDaemon": 0},
        {**base, "IsDaemon": "false"},
        {"DurationSeconds": True, "Prompt": "bool rejected"},
        {"DurationSeconds": False, "Prompt": "bool rejected"},
        {"DurationSeconds": 0, "Prompt": "too short"},
        {"DurationSeconds": -5, "Prompt": "negative"},
        {"DurationSeconds": 3601, "Prompt": "too long"},
        {"DurationSeconds": 60.0, "Prompt": "float rejected"},
        {"DurationSeconds": "60", "Prompt": "str rejected"},
        {"DurationSeconds": None, "Prompt": "none rejected"},
        {"DurationSeconds": 60, "Prompt": ""},
        {"DurationSeconds": 60, "Prompt": "  \n\t"},
        {"DurationSeconds": 60, "Prompt": "ok\x00bad"},
        {"DurationSeconds": 60, "Prompt": "x" * (antigravity.MAX_SCRIPT_BYTES + 1)},
        {"DurationSeconds": 60, "Prompt": "\ud800"},
        {"DurationSeconds": 60, "Prompt": 42},
        {**base, "TimerCondition": ""},
        {**base, "TimerCondition": "   "},
        {**base, "TimerCondition": "sender with space"},
        {**base, "TimerCondition": "sender\nid"},
        {**base, "TimerCondition": "sender\x00id"},
        {**base, "TimerCondition": "sender\x1bid"},
        {**base, "TimerCondition": "sender\x7fid"},
        {**base, "TimerCondition": "sender\x80id"},
        {**base, "TimerCondition": "sender\u200bid"},
        {**base, "TimerCondition": "sender\u202eid"},
        {**base, "TimerCondition": "\ufeffsender"},
        {**base, "TimerCondition": "sender\u200did"},
        {**base, "TimerCondition": "a" * 257},
        {**base, "TimerCondition": "\ud800"},
        {**base, "TimerCondition": 123},
        {**base, "TimerCondition": ["any"]},
    )
    for bad in bad_cases:
        assert action(pre_tool_fixture("schedule", bad)).kind == "unknown", bad


def test_bounded_text_rejects_overlong_before_strip_or_encode() -> None:
    class GuardedStr(str):
        def strip(self, chars: str | None = None) -> str:
            raise AssertionError("strip() must not be called on overlong text")

        def encode(self, encoding: str = "utf-8", errors: str = "strict") -> bytes:
            raise AssertionError("encode() must not be called on overlong text")

    oversized = GuardedStr("x" * (antigravity.MAX_SCRIPT_BYTES + 1))
    assert antigravity._bounded_text(oversized) is False
    assert action(pre_tool_fixture("send_message", {"Recipient": ROOT_ID, "Message": oversized})).kind == "unknown"
    assert action(pre_tool_fixture("schedule", {"DurationSeconds": 10, "Prompt": oversized})).kind == "unknown"


# -- SAFO#1339 AG-02: idiomatic run_workflow AST constructs and model="inherit" ---------------------------------------


def test_1339_ag02_workflow_allows_idiomatic_constructs_and_inherit() -> None:
    host = "gemini-2.5-flash"
    scripts = (
        (
            'results = parallel([agent(prompt=f"Audit {f}", model="inherit") for f in ["a.py", "b.py"]])\n'
            "print(len(results))"
        ),
        'results = parallel(agent(prompt=f"Check {i}", model="inherit") for i in range(3))\nprint(len(results))',
        (
            "def make_job(target):\n"
            '    return agent(prompt=target.strip(), model="inherit")\n'
            "jobs = []\n"
            "count = 0\n"
            'for idx, name in enumerate(["a.py", "b.py"]):\n'
            '    if name.startswith("b"):\n'
            "        continue\n"
            "    jobs.append(make_job(name))\n"
            "    count += 1\n"
            "    if count >= 2:\n"
            "        break\n"
            'phase("stage1", parallel(jobs))\n'
            'print(len(jobs), ", ".join(["ok"]))\n'
        ),
        'jobs = []\njobs.extend([{"model": "inherit", "prompt": "x"}])\nparallel(jobs)',
        'spec = dict(Model="Inherit", prompt="audit")\nparallel([spec])',
    )
    for script in scripts:
        act = action(pre_tool_fixture("run_workflow", {"Description": WORKFLOW_BRIEF, "Script": script}), host)
        assert act.kind == "dispatch", script
        assert act.extra_models == (host,), script


def test_1339_ag02_workflow_inherit_and_new_constructs_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    from safo import hooks

    # model="inherit" fails closed when host_model is missing, unknown, symbolic, non-Gemini, or policy-gated.
    inherit_script = 'parallel([agent(prompt=f"Audit {f}", model="inherit") for f in ["a.py"]])'
    for bad_host in (None, "", "opus", "flash", "pro", "unknown-model", "gpt-6-sol"):
        assert action(pre_tool_fixture("run_workflow", {"Script": inherit_script}), bad_host).kind == "unknown", (
            bad_host
        )
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("key", frozenset({"gemini-2.5-pro"})))
    assert action(pre_tool_fixture("run_workflow", {"Script": inherit_script}), "gemini-2.5-pro").kind == "unknown"
    assert action(pre_tool_fixture("run_workflow", {"Script": inherit_script}), "gemini-2.5-flash").kind == "dispatch"

    # Hostile bypasses using new AST constructs stay strictly blocked.
    hostile_scripts = (
        'def helper(m):\n    return agent(prompt="x", model=m)\nhelper("gemini-2.5-flash")',
        'def helper():\n    return agent(prompt="x", model="opus")\nhelper()',
        "@dec\ndef helper():\n    return 1\nhelper()",
        "def helper(*args):\n    return args\nhelper(1)",
        'def helper(**kw):\n    return kw\nhelper(model="gemini-2.5-flash")',
        "def len(x):\n    return x\nlen([1])",
        "def phase(x):\n    return x\nphase(1)",
        "def helper():\n    return 1\nalias = helper\nalias()",
        "def helper(x):\n    return x\nhelper(agent)",
        "len = other\nlen([1])",
        "f = phase",
        'd = {}\nd.update({"model": "opus"})',
        'd = {}\nd.setdefault("mo" + "del", "opus")',
        '"{0.__class__}".format(1)',
        'parallel([agent(prompt="x", model=m) for m in ["gemini-2.5-flash"]])',
        'parallel([agent(prompt="x", model="op" + "us") for _ in range(1)])',
        'job = {}\njob |= {"model": "gemini-2.5-flash"}',
        'jobs = []\njobs.append(agent(prompt="x", model=target))',
        "jobs = []\njobs.append(*args)",
    )
    for bad in hostile_scripts:
        assert action(pre_tool_fixture("run_workflow", {"Script": bad}), "gemini-2.5-flash").kind == "unknown", bad
