# SPDX-License-Identifier: Apache-2.0
"""Normalize Claude Code hook payloads without reading ambient process state."""

from collections.abc import Mapping
from typing import Any

from safo.envelope import (
    RUN_ID,
    SESSION_ID,
    TASK_ID,
    Action,
    Envelope,
    Provider,
    Role,
    Source,
    model_name,
    positive_int,
    string,
    unknown_envelope,
    validated,
)

# Explicit allowlist of tools declared read-only. Anything else unmapped is kind "unknown" (strict path).
READ_ONLY_TOOLS = ("Read", "Glob", "Grep", "LS", "NotebookRead")


def _role(payload: dict[str, Any], env: Mapping[str, str]) -> tuple[Role, Source]:
    if env.get("SAFO_ENVELOPE_VERSION", "1") != "1":
        return "unknown", "none"
    role = env.get("SAFO_ROLE")
    child = payload.get("agent_id") is not None
    if child and (role == "lead" or "SAFO_ROLE" not in env):
        return "worker", "host"
    if "SAFO_ROLE" not in env:
        return "lead", "inferred"
    if role == "worker":
        return "worker", "launcher"
    if role == "reviewer":
        return "reviewer", "launcher"
    if role == "publisher":
        return "publisher", "launcher"
    return "unknown", "none"


def _provider(value: object) -> Provider:
    if value in ("anthropic", "openai", "google", "local"):
        return value
    return "unknown"


def build(payload: dict[str, Any], env: Mapping[str, str]) -> Envelope:
    if not isinstance(payload, dict) or not isinstance(env, Mapping):
        return unknown_envelope()
    role, source = _role(payload, env)
    run_id = validated(env.get("SAFO_RUN_ID"), RUN_ID)
    model = model_name(env.get("SAFO_MODEL"))
    inputs = payload.get("tool_input")
    if (
        payload.get("hook_event_name") == "PreToolUse"
        and payload.get("tool_name") in ("Agent", "Task")
        and isinstance(inputs, dict)
    ):
        model = model_name(inputs.get("model")) or model
    return Envelope(
        client="claude-code",
        provider=_provider(env.get("SAFO_PROVIDER")),
        model=model,
        role=role,
        envelope_source=source,
        agent_type=string(payload.get("agent_type")),
        session_id=validated(payload.get("session_id"), SESSION_ID),
        run_id=run_id,
        parent_run_id=validated(env.get("SAFO_PARENT_RUN_ID"), RUN_ID),
        attempt=positive_int(env.get("SAFO_ATTEMPT", "1")),
        task_id=validated(env.get("SAFO_TASK_ID"), TASK_ID),
        generation=positive_int(env.get("SAFO_LEASE_GENERATION")) if run_id else None,
    )


def action(payload: dict[str, Any]) -> Action:
    if not isinstance(payload, dict):
        return Action()
    cwd = string(payload.get("cwd"))
    event = payload.get("hook_event_name")
    if event == "SessionStart":
        return Action(event="session_start", cwd=cwd)
    if event == "Stop":
        return Action(
            event="stop",
            cwd=cwd,
            last_message=string(payload.get("last_assistant_message")),
            transcript_ref=string(payload.get("transcript_path")),
        )
    if event != "PreToolUse":
        return Action(cwd=cwd)

    tool = payload.get("tool_name")
    inputs = payload.get("tool_input")
    if not isinstance(inputs, dict):
        inputs = {}
    if tool == "Bash":
        return Action(event="pre_action", kind="shell", cwd=cwd, command=string(inputs.get("command")))
    if tool in ("Edit", "Write", "MultiEdit", "NotebookEdit"):
        paths = tuple(
            path for key in ("file_path", "notebook_path", "path") if isinstance(path := inputs.get(key), str)
        )
        return Action(event="pre_action", kind="file_write", cwd=cwd, paths=paths)
    if tool in ("Agent", "Task"):
        return Action(
            event="pre_action",
            kind="dispatch",
            cwd=cwd,
            dispatch_prompt=string(inputs.get("prompt")),
            dispatch_model=string(inputs.get("model")),
            dispatch_agent_type=string(inputs.get("subagent_type")),
        )
    if tool in READ_ONLY_TOOLS:
        return Action(event="pre_action", kind="read_only", cwd=cwd)
    return Action(event="pre_action", kind="unknown", cwd=cwd)
