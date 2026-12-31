# SPDX-License-Identifier: Apache-2.0
"""Normalize Antigravity CLI hook payloads without reading ambient process state."""

from __future__ import annotations

import ast
import os
import re
import stat
import unicodedata
from collections.abc import Mapping
from pathlib import Path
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
# Validated send_message (strict UUID Recipient, bounded Message) and bounded one-shot schedule
# (DurationSeconds 1..3600, no CronExpression, IsDaemon absent/None/False) are classified as kind "coord"
# (never read_only) with coord_text populated for policy screening in safo-agy-hook; manage_subagents kill
# and malformed calls still fail closed to unknown.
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
)

# Native swarm observation and messaging tools, read-only like send_message. Malformed args (present but not an
# object) are unmapped, so they fail closed.
SWARM_READ_ONLY_TOOLS = ("post_message", "read_board", "swarm_wait")
SWARM_READ_ONLY_ACTIONS = ("status", "models")
_FORBIDDEN_WORKFLOW_MODEL = re.compile(r"(?<![a-z0-9])(opus|fable|gpt-6-sol)(?![a-z0-9])", re.IGNORECASE)
RUN_WORKFLOW_KEYS = frozenset({"Description", "Script", "ScriptPath", "Args", "Cwd", "WaitMsBeforeAsync"})
MAX_SCRIPT_BYTES = 262_144
# Names a workflow script may never use: each one builds a model name or a call at run time, past this check.
_FORBIDDEN_SCRIPT_NAMES = frozenset(
    [
        "builtins",
        "importlib",
        "sys",
        "ctypes",
        "subprocess",
        "codecs",
        "marshal",
        "pickle",
        "types",
        "inspect",
        "operator",
        "chr",
        "ord",
        "bytes",
        "bytearray",
        "eval",
        "exec",
        "compile",
        "getattr",
        "setattr",
        "delattr",
        "globals",
        "locals",
        "vars",
        "open",
        "breakpoint",
    ]
)
_WORKFLOW_CALLS = frozenset({"agent", "parallel", "pipeline", "invoke_subagent", "swarm", "print", "dict", "phase"})
_SAFE_SCRIPT_BUILTINS = frozenset(
    {
        "len",
        "range",
        "enumerate",
        "sorted",
        "zip",
        "min",
        "max",
        "sum",
        "str",
        "int",
        "bool",
        "list",
        "tuple",
        "set",
        "any",
        "all",
    }
)
_SAFE_SCRIPT_METHODS = frozenset(
    {
        "append",
        "extend",
        "get",
        "items",
        "keys",
        "values",
        "join",
        "split",
        "strip",
        "lstrip",
        "rstrip",
        "startswith",
        "endswith",
        "lower",
        "upper",
        "replace",
    }
)
_MODEL_KEYS = frozenset({"model", "Model"})
SWARM_ADD_KEYS = frozenset({"action", "name", "brief", "model", "tasks", "n", "fork", "workspace"})
SWARM_MODEL_KEYS = frozenset({"action", "name", "model"})
SWARM_WORKSPACES = frozenset({"inherit", "share", "branch"})
SEND_MESSAGE_KEYS = frozenset({"Recipient", "Message"})
SCHEDULE_KEYS = frozenset({"DurationSeconds", "Prompt", "TimerCondition", "IsDaemon"})
SCHEDULE_MAX_SECONDS = 3600
MAX_TIMER_CONDITION_CHARS = 256
_UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", re.ASCII)


def _nonempty(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _bounded_text(value: object, max_bytes: int = MAX_SCRIPT_BYTES) -> bool:
    """Non-empty UTF-8 string with no NUL bytes and encoded byte length within `max_bytes`."""
    if not isinstance(value, str) or len(value) > max_bytes or not value.strip() or "\x00" in value:
        return False
    try:
        return len(value.encode("utf-8")) <= max_bytes
    except UnicodeEncodeError:
        return False


def _valid_timer_condition(value: object) -> bool:
    """None, 'never', 'any', or a bounded non-whitespace sender ID string with no NUL/control/format characters."""
    if value is None:
        return True
    if not isinstance(value, str):
        return False
    if value in ("never", "any"):
        return True
    if not 1 <= len(value) <= MAX_TIMER_CONDITION_CHARS:
        return False
    if any(ord(c) < 32 or 0x7F <= ord(c) <= 0x9F or c.isspace() or unicodedata.category(c) == "Cf" for c in value):
        return False
    try:
        return len(value.encode("utf-8")) <= MAX_TIMER_CONDITION_CHARS
    except UnicodeEncodeError:
        return False


def _send_message(args: dict[str, Any], malformed: bool, cwd: str | None) -> Action:
    unknown = Action(event="pre_action", kind="unknown", cwd=cwd)
    if malformed or set(args) != SEND_MESSAGE_KEYS:
        return unknown
    recipient = args["Recipient"]
    if not isinstance(recipient, str) or _UUID_RE.fullmatch(recipient) is None:
        return unknown
    message = args["Message"]
    if not isinstance(message, str) or not _bounded_text(message):
        return unknown
    return Action(event="pre_action", kind="coord", cwd=cwd, coord_text=message)


def _schedule(args: dict[str, Any], malformed: bool, cwd: str | None) -> Action:
    unknown = Action(event="pre_action", kind="unknown", cwd=cwd)
    if malformed or not set(args) <= SCHEDULE_KEYS:
        return unknown
    duration = args.get("DurationSeconds")
    if type(duration) is not int or not 1 <= duration <= SCHEDULE_MAX_SECONDS:
        return unknown
    is_daemon = args.get("IsDaemon")
    if is_daemon is not None and is_daemon is not False:
        return unknown
    prompt = args.get("Prompt")
    if not isinstance(prompt, str) or not _bounded_text(prompt):
        return unknown
    if not _valid_timer_condition(args.get("TimerCondition")):
        return unknown
    return Action(event="pre_action", kind="coord", cwd=cwd, coord_text=prompt)


def _host_model(host_model: str | None) -> str:
    """The model `inherit` stands for. A concrete host model replaces the symbol so the approval and pace rules see
    it; a Claude family name is reduced to its agent name (`opus`, `sonnet`, `haiku`) and anything else concrete is
    passed on as is, where the dispatch rules refuse a name they do not know. No host model keeps `inherit`."""
    if not isinstance(host_model, str) or not host_model.strip():
        return "inherit"
    raw = host_model.strip()
    lowered = raw.lower()
    # Keep even unrecognized Gemini names intact for dispatch validation before matching Claude family tokens.
    if lowered.startswith("gemini"):
        return raw
    for family in ("opus", "sonnet", "haiku"):
        if re.search(rf"(?<![a-z0-9]){family}(?![a-z0-9])", lowered):
            return family
    return raw


def _resolve_model(model: object, host_model: str | None) -> str:
    if model is None or (isinstance(model, str) and model.strip().lower() == "inherit"):
        return _host_model(host_model)
    return model if isinstance(model, str) else "invalid-model"


def _invoke_model(model: object, host_model: str | None) -> str | None:
    return _resolve_model(model, host_model) if model is None or isinstance(model, str) else None


def _read_script_path(path: object) -> str | None:
    """The text of a workflow script file, or None for anything that is not a plain, trusted, small UTF-8 file."""
    if not isinstance(path, str) or not path or "\0" in path or not os.path.isabs(path):
        return None
    if os.path.normpath(path) != path or path.startswith("//") or path == "/":
        return None
    try:
        # Check from the root down so an untrusted parent can never replace a checked child.
        for parent in reversed(Path(path).parents):
            directory = os.lstat(parent)
            if not stat.S_ISDIR(directory.st_mode) or directory.st_uid != 0 or directory.st_mode & 0o022:
                return None
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != 0
            or info.st_nlink != 1
            or info.st_mode & 0o022
            or not 1 <= info.st_size <= MAX_SCRIPT_BYTES
        ):
            return None
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, MAX_SCRIPT_BYTES + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_SCRIPT_BYTES:
                return None
        data = b"".join(chunks)
    except OSError:
        return None
    finally:
        os.close(fd)
    if not data:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _script_models(source: str, host_model: str | None = None) -> list[str] | None:
    """Collect approved literal models, rejecting indirect dispatch, unpacking and computed dictionary keys."""
    from safo import cyber_tier, hooks

    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    models: list[str] = []

    def literal(value: ast.expr) -> bool:
        if not (isinstance(value, ast.Constant) and isinstance(value.value, str)):
            return False
        candidate = _host_model(host_model) if value.value.strip().lower() == "inherit" else value.value
        if not (
            hooks.antigravity_model(candidate) or hooks._concrete_antigravity_3p_model(candidate)
        ) or cyber_tier.names_cyber_tier(candidate):
            return False
        models.append(candidate)
        return True

    user_defs: set[str] = set()
    reserved = _FORBIDDEN_SCRIPT_NAMES | _WORKFLOW_CALLS | _SAFE_SCRIPT_BUILTINS
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            if node.decorator_list or node.args.vararg is not None or node.args.kwarg is not None:
                return None
            if node.name.startswith("__") or node.name in reserved:
                return None
            params = (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs)
            if any(p.arg.startswith("__") or p.arg in reserved for p in params):
                return None
            user_defs.add(node.name)

    non_assignable = reserved | user_defs
    allowed_callees = _WORKFLOW_CALLS | _SAFE_SCRIPT_BUILTINS | user_defs
    direct_only = _WORKFLOW_CALLS | user_defs

    def valid_target(target: ast.expr) -> bool:
        if isinstance(target, (ast.Tuple, ast.List)):
            return all(
                isinstance(item, ast.Name) and not item.id.startswith("__") and item.id not in non_assignable
                for item in target.elts
            )
        return isinstance(target, ast.Name) and not target.id.startswith("__") and target.id not in non_assignable

    # Match the exact expression so one direct call cannot authorize another reference to the same name.
    callees = {call.func for call in ast.walk(tree) if isinstance(call, ast.Call)}
    for node in ast.walk(tree):
        # Workflow primitives are supplied by the runtime. Only allow statements that cannot introduce
        # imports, decorators or bindings outside the Name checks below.
        if isinstance(node, ast.stmt) and not isinstance(
            node,
            (
                ast.Expr,
                ast.Assign,
                ast.AugAssign,
                ast.If,
                ast.For,
                ast.Pass,
                ast.Break,
                ast.Continue,
                ast.FunctionDef,
                ast.Return,
            ),
        ):
            return None
        # Assignments and loop targets may bind names, never mutate an existing job through an alias.
        if isinstance(node, (ast.Assign, ast.For)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if not all(valid_target(target) for target in targets):
                return None
        if isinstance(node, ast.AugAssign) and (
            isinstance(node.op, ast.BitOr) or not isinstance(node.target, ast.Name) or not valid_target(node.target)
        ):
            return None
        if isinstance(node, (ast.ListComp, ast.GeneratorExp)):
            for comp in node.generators:
                if comp.is_async or not valid_target(comp.target):
                    return None
        if isinstance(node, (ast.Lambda, ast.NamedExpr, ast.DictComp, ast.SetComp)):
            return None
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            return None
        if isinstance(node, (ast.Name, ast.Attribute)):
            name = node.id if isinstance(node, ast.Name) else node.attr
            if name.startswith("__") or name in _FORBIDDEN_SCRIPT_NAMES:
                return None
            if name in direct_only and node not in callees:
                return None
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                if node.func.id not in allowed_callees:
                    return None
                # Positional mappings or pairs can supply model keys outside the literal checks.
                if node.func.id == "dict" and node.args:
                    return None
            elif isinstance(node.func, ast.Attribute):
                if node.func.attr not in _SAFE_SCRIPT_METHODS:
                    return None
            else:
                return None
            if any(isinstance(arg, ast.Starred) for arg in node.args):
                return None
            for keyword in node.keywords:
                if keyword.arg is None:
                    return None
                if keyword.arg in _MODEL_KEYS and not literal(keyword.value):
                    return None
        if isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values, strict=True):
                if not isinstance(key, ast.Constant):
                    return None
                if key.value in _MODEL_KEYS and not literal(value):
                    return None
    return models


def _swarm_add(args: dict[str, Any], cwd: str | None, host_model: str | None) -> Action:
    unknown = Action(event="pre_action", kind="unknown", cwd=cwd)
    if not set(args) <= SWARM_ADD_KEYS or not _nonempty(args.get("name")) or not _nonempty(args.get("brief")):
        return unknown
    brief = str(args["brief"])
    if "tasks" in args:
        tasks = args["tasks"]
        if not isinstance(tasks, list) or not 1 <= len(tasks) <= 32 or not all(_nonempty(task) for task in tasks):
            return unknown
        brief = "\n".join([brief, *tasks])
    if "n" in args and (type(args["n"]) is not int or not 1 <= args["n"] <= 16):
        return unknown
    if "fork" in args and not _nonempty(args["fork"]):
        return unknown
    if "workspace" in args and args["workspace"] not in SWARM_WORKSPACES:
        return unknown
    model = args.get("model")
    if "model" in args and model is not None and not _nonempty(model):
        return unknown
    return Action(
        event="pre_action",
        kind="dispatch",
        cwd=cwd,
        dispatch_prompt=brief,
        dispatch_model=_resolve_model(model, host_model),
    )


def _swarm_model(args: dict[str, Any], cwd: str | None) -> Action:
    """Switching a worker's model: no brief exists, so the target must be a concrete approved Antigravity
    model (Gemini or 3P Sonnet/Haiku) that the approval policy does not gate. `name` may be omitted (the
    lead itself) but not empty."""
    from safo import cyber_tier, hooks

    unknown = Action(event="pre_action", kind="unknown", cwd=cwd)
    model = args.get("model")
    if not set(args) <= SWARM_MODEL_KEYS or (args.get("name") is not None and not _nonempty(args.get("name"))):
        return unknown
    if not _nonempty(model) or str(model).strip().lower() == "inherit":
        return unknown
    if not hooks.antigravity_switch_model(model) or cyber_tier.names_cyber_tier(model):
        return unknown
    try:
        policy = hooks.approval_policy()
        gated = policy[0] == "invalid" or hooks.potentially_gated(
            {"model": model}, None, policy, hooks.ANTIGRAVITY_CLIENT
        )
    except Exception:
        return unknown
    if gated:
        return unknown
    return Action(event="pre_action", kind="model_switch", cwd=cwd, dispatch_model=str(model).strip())


def _swarm_action(args: dict[str, Any], cwd: str | None, host_model: str | None = None) -> Action:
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
        return _swarm_model(args, cwd)
    if swarm_action == "add":
        return _swarm_add(args, cwd, host_model)
    return unknown


WRITE_TOOLS = (
    "write_file",
    "edit_file",
    "write_to_file",
    "replace_file_content",
    "multi_replace_file_content",
)

WRITE_PATH_KEYS = ("Path", "TargetFile", "path", "file_path")

MCP_READ_ONLY_TOOLS = (
    "mcp__basic-memory__bm_project_list",
    "mcp__basic-memory__bm_list",
    "mcp__basic-memory__bm_read",
    "mcp__basic-memory__bm_search",
    "mcp__basic-memory__bm_recent",
    "mcp__basic-memory__bm_context",
    "mcp__basic-memory__read_note",
    "mcp__basic-memory__search_notes",
    "mcp__basic-memory__recent_activity",
    "mcp__basic-memory__list_directory",
    "mcp__basic-memory__list_memory_projects",
    "mcp__basic-memory__build_context",
    "mcp__basic-memory__read_content",
    "mcp__basic-memory__view_note",
)

MCP_WRITE_TOOLS = (
    "mcp__basic-memory__bm_write",
    "mcp__basic-memory__bm_edit",
    "mcp__basic-memory__bm_move",
    "mcp__basic-memory__bm_delete",
    "mcp__basic-memory__bm_canvas",
    "mcp__basic-memory__canvas",
    "mcp__basic-memory__write_note",
    "mcp__basic-memory__edit_note",
    "mcp__basic-memory__move_note",
    "mcp__basic-memory__delete_note",
    "mcp__basic-memory__sync_changes",
)

MCP_WRITE_PATH_KEYS = ("path", "file_path", "identifier", "destination_path", "folder")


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
    host_model = model_name(env.get("SAFO_MODEL")) or model_name(payload.get("modelName"))
    model = host_model
    tool_call = payload.get("toolCall")
    if (
        payload.get("hookEventName") == "PreToolUse"
        and isinstance(tool_call, dict)
        and tool_call.get("name") == "invoke_subagent"
        and isinstance(tool_call.get("args"), dict)
    ):
        target = model_name(tool_call["args"].get("Model"))
        if target and target.strip().lower() != "inherit":
            model = target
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


def _run_workflow(args: dict[str, Any], malformed: bool, cwd: str | None, host_model: str | None) -> Action:
    """The schema has Description, Script, ScriptPath, Args, Cwd and WaitMsBeforeAsync, and no model: inner agents run
    on the lead's model unless the script names one. Exactly one of Script and ScriptPath is required. The Python
    source is always read here (a ScriptPath safely, size bounded), parsed, and refused unless every model it names is a
    literal approved Gemini string; the text scanned and sent on for the dispatch rules is the Description plus the
    source, never a path."""
    from safo import cyber_tier, hooks

    unknown = Action(event="pre_action", kind="unknown", cwd=cwd)
    has_script, has_path = "Script" in args, "ScriptPath" in args
    if malformed or not RUN_WORKFLOW_KEYS.issuperset(args) or has_script == has_path:
        return unknown
    description = args.get("Description")
    if description is not None and not _nonempty(description):
        return unknown
    if has_script:
        source = args["Script"]
        if not _nonempty(source):
            return unknown
        try:
            if len(source.encode("utf-8")) > MAX_SCRIPT_BYTES:
                return unknown
        except UnicodeEncodeError:
            return unknown
    else:
        if not _nonempty(args["ScriptPath"]):
            return unknown
        loaded = _read_script_path(args["ScriptPath"])
        if loaded is None or not loaded.strip():
            return unknown
        source = loaded
    texts = [text for text in (description, source) if text is not None]
    if any(_FORBIDDEN_WORKFLOW_MODEL.search(text) for text in texts) or cyber_tier.names_cyber_tier(texts):
        return unknown
    models = _script_models(source, host_model=host_model)
    if models is None:
        return unknown
    try:
        policy = hooks.approval_policy()
        if any(hooks.potentially_gated({"model": m}, None, policy, hooks.ANTIGRAVITY_CLIENT) for m in models):
            return unknown
    except Exception:
        return unknown
    return Action(
        event="pre_action",
        kind="dispatch",
        cwd=cwd,
        dispatch_prompt="\n".join(texts),
        dispatch_model=_host_model(host_model),
        extra_models=tuple(models),
    )


def action(payload: dict[str, Any], host_model: str | None = None) -> Action:
    """`host_model` is the lead's concrete model when the launcher or host supplied one; `inherit` resolves to it."""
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
    if "name" not in tool_call and tool_call.get("mcp_server") == "basic-memory":
        mcp_tool = tool_call.get("mcp_tool")
        if isinstance(mcp_tool, str):
            tool = f"mcp__basic-memory__{mcp_tool}"
    if not isinstance(tool, str):
        return Action(event="pre_action", kind="unknown", cwd=cwd)
    args = tool_call.get("args")
    if tool == "update_focus":
        # Only the empty object is documented. Check before missing args default to {}.
        if isinstance(args, dict) and not args:
            return Action(event="pre_action", kind="read_only", cwd=cwd)
        return Action(event="pre_action", kind="unknown", cwd=cwd)
    args_malformed = args is not None and not isinstance(args, dict)
    if not isinstance(args, dict):
        args = {}

    if tool in SWARM_READ_ONLY_TOOLS:
        return Action(event="pre_action", kind="unknown" if args_malformed else "read_only", cwd=cwd)
    if tool == "swarm":
        if args_malformed:
            return Action(event="pre_action", kind="unknown", cwd=cwd)
        return _swarm_action(args, cwd, host_model)
    if tool == "run_workflow":
        return _run_workflow(args, args_malformed, cwd, host_model)
    if tool == "send_message":
        return _send_message(args, args_malformed, cwd)
    if tool == "schedule":
        return _schedule(args, args_malformed, cwd)

    if tool == "run_command":
        return Action(event="pre_action", kind="shell", cwd=cwd, command=string(args.get("CommandLine")))
    if tool in WRITE_TOOLS or tool in MCP_WRITE_TOOLS:
        keys = MCP_WRITE_PATH_KEYS if tool in MCP_WRITE_TOOLS else WRITE_PATH_KEYS
        paths = tuple(path for key in keys if isinstance(path := args.get(key), str))
        return Action(event="pre_action", kind="file_write", cwd=cwd, paths=paths)
    if tool == "invoke_subagent":
        return Action(
            event="pre_action",
            kind="dispatch",
            cwd=cwd,
            dispatch_prompt=string(args.get("Prompt")),
            dispatch_model=_invoke_model(args.get("Model"), host_model),
            dispatch_agent_type=string(args.get("TypeName")),
        )
    if (
        tool in READ_ONLY_TOOLS
        or tool in MCP_READ_ONLY_TOOLS
        or (tool == "manage_task" and args.get("Action") in ("list", "status"))
        or (tool == "manage_subagents" and args.get("Action") == "list")
    ):
        return Action(event="pre_action", kind="read_only", cwd=cwd)
    return Action(event="pre_action", kind="unknown", cwd=cwd)
