# SPDX-License-Identifier: Apache-2.0
"""Normalize Antigravity CLI hook payloads without reading ambient process state."""

from __future__ import annotations

import re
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
READ_ONLY_TOOLS = (
    "read_file",
    "view_file",
    "view_file_outline",
    "view_code_item",
    "list_dir",
    "find_by_name",
    "grep_search",
    "read_terminal",
    "command_status",
    "search_web",
    "read_url_content",
    "update_steps",
    "ask_question",
    "manage_subagents",
    "define_subagent",
    "send_message",
    "schedule",
)

# Native swarm observation and messaging tools, read-only like send_message. Malformed args (present but not an
# object) are unmapped, so they fail closed.
SWARM_READ_ONLY_TOOLS = ("post_message", "read_board", "swarm_wait")
SWARM_READ_ONLY_ACTIONS = ("status", "models")
_FORBIDDEN_WORKFLOW_MODEL = re.compile(r"(?<![a-z0-9])(opus|fable|gpt-6-sol)(?![a-z0-9])", re.IGNORECASE)
RUN_WORKFLOW_KEYS = ("Description", "Script", "ScriptPath")


def _nonempty(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _swarm_action(args: dict[str, Any], cwd: str | None) -> Action:
    from safo import cyber_tier, hooks

    unknown = Action(event="pre_action", kind="unknown", cwd=cwd)
    swarm_action = args.get("action")
    if not isinstance(swarm_action, str):
        return unknown
    if swarm_action in SWARM_READ_ONLY_ACTIONS:
        return Action(event="pre_action", kind="read_only", cwd=cwd)
    if swarm_action == "title":
        # UI metadata only: no worker is started and no model is chosen.
        return Action(event="pre_action", kind="read_only", cwd=cwd) if _nonempty(args.get("title")) else unknown
    if swarm_action == "kill":
        # Worker termination, like manage_subagents kill: nothing is dispatched.
        return Action(event="pre_action", kind="read_only", cwd=cwd) if _nonempty(args.get("name")) else unknown
    if swarm_action == "model":
        # Switching a worker's model needs no brief, but the new model must be an approved Gemini one.
        model = args.get("model")
        if _nonempty(args.get("name")) and hooks.antigravity_model(model) and not cyber_tier.names_cyber_tier(model):
            return Action(event="pre_action", kind="read_only", cwd=cwd)
        return unknown
    if swarm_action == "add":
        # An omitted model means the lead's own model (`inherit`); an explicit one is validated by the dispatch rules.
        model = args.get("model")
        if "model" not in args or model is None:
            model = "inherit"
        elif not isinstance(model, str):
            model = "invalid-model"
        return Action(
            event="pre_action",
            kind="dispatch",
            cwd=cwd,
            dispatch_prompt=string(args.get("brief")),
            dispatch_model=model,
        )
    return unknown


WRITE_TOOLS = (
    "write_file",
    "edit_file",
    "write_to_file",
    "replace_file_content",
    "multi_replace_file_content",
)

WRITE_PATH_KEYS = ("Path", "TargetFile", "path", "file_path")


def _role(env: Mapping[str, str]) -> tuple[Role, Source]:
    if env.get("SAFO_ENVELOPE_VERSION", "1") != "1":
        return "unknown", "none"
    role = env.get("SAFO_ROLE")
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


def _session_id(payload: dict[str, Any]) -> str | None:
    raw = (
        payload["rootConversationId"]
        if payload.get("rootConversationId") is not None
        else payload.get("conversationId")
    )
    return validated(raw, SESSION_ID)


def build(payload: dict[str, Any], env: Mapping[str, str]) -> Envelope:
    if not isinstance(payload, dict) or not isinstance(env, Mapping):
        return unknown_envelope()
    role, source = _role(env)
    run_id = validated(env.get("SAFO_RUN_ID"), RUN_ID)
    model = model_name(env.get("SAFO_MODEL")) or model_name(payload.get("modelName"))
    tool_call = payload.get("toolCall")
    if (
        payload.get("hookEventName") == "PreToolUse"
        and isinstance(tool_call, dict)
        and tool_call.get("name") == "invoke_subagent"
        and isinstance(tool_call.get("args"), dict)
    ):
        model = model_name(tool_call["args"].get("Model")) or model
    return Envelope(
        client="antigravity-cli",
        provider=_provider(env.get("SAFO_PROVIDER")),
        model=model,
        role=role,
        envelope_source=source,
        agent_type=string(env.get("SAFO_AGENT_TYPE")),
        session_id=_session_id(payload),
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
    event = payload.get("hookEventName")
    if event == "SessionStart":
        return Action(event="session_start", cwd=cwd)
    if event == "Stop":
        return Action(
            event="stop",
            cwd=cwd,
            last_message=None,
            transcript_ref=string(payload.get("transcriptPath")),
        )
    if event != "PreToolUse":
        return Action(cwd=cwd)

    tool_call = payload.get("toolCall")
    if not isinstance(tool_call, dict):
        return Action(event="pre_action", kind="unknown", cwd=cwd)
    tool = tool_call.get("name")
    if not isinstance(tool, str):
        return Action(event="pre_action", kind="unknown", cwd=cwd)
    args = tool_call.get("args")
    args_malformed = args is not None and not isinstance(args, dict)
    if not isinstance(args, dict):
        args = {}

    if tool in SWARM_READ_ONLY_TOOLS:
        return Action(event="pre_action", kind="unknown" if args_malformed else "read_only", cwd=cwd)
    if tool == "swarm":
        if args_malformed:
            return Action(event="pre_action", kind="unknown", cwd=cwd)
        return _swarm_action(args, cwd)
    if tool == "run_workflow":
        # The schema has Description, Script, ScriptPath, Args, Cwd and WaitMsBeforeAsync, and no model: inner agents
        # run on the lead's model, so the model is `inherit`. Exactly one of Script and ScriptPath is required, any
        # present text field must be a string, and a script that names a forbidden model is refused.
        texts = [args.get(key) for key in RUN_WORKFLOW_KEYS if key in args and args.get(key) is not None]
        has_script, has_path = args.get("Script") is not None, args.get("ScriptPath") is not None
        if (
            args_malformed
            or has_script == has_path
            or not all(_nonempty(text) for text in texts)
            or any(_FORBIDDEN_WORKFLOW_MODEL.search(str(text)) for text in texts)
        ):
            return Action(event="pre_action", kind="unknown", cwd=cwd)
        from safo import cyber_tier

        if cyber_tier.names_cyber_tier(texts):
            return Action(event="pre_action", kind="unknown", cwd=cwd)
        return Action(
            event="pre_action",
            kind="dispatch",
            cwd=cwd,
            dispatch_prompt="\n".join(str(text) for text in texts),
            dispatch_model="inherit",
        )

    if tool == "run_command":
        return Action(event="pre_action", kind="shell", cwd=cwd, command=string(args.get("CommandLine")))
    if tool in WRITE_TOOLS:
        paths = tuple(path for key in WRITE_PATH_KEYS if isinstance(path := args.get(key), str))
        return Action(event="pre_action", kind="file_write", cwd=cwd, paths=paths)
    if tool == "invoke_subagent":
        return Action(
            event="pre_action",
            kind="dispatch",
            cwd=cwd,
            dispatch_prompt=string(args.get("Prompt")),
            dispatch_model=string(args.get("Model")),
            dispatch_agent_type=string(args.get("TypeName")),
        )
    if tool in READ_ONLY_TOOLS or (tool == "manage_task" and args.get("Action") in ("list", "status", "kill")):
        return Action(event="pre_action", kind="read_only", cwd=cwd)
    return Action(event="pre_action", kind="unknown", cwd=cwd)
