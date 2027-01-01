# SPDX-License-Identifier: Apache-2.0
"""Fail-closed Antigravity CLI hook shim for Claude-protocol SAFO guards.

Antigravity user and workspace hooks fail OPEN on non-zero exit codes (including exit 2), timeouts, crashes,
and unrecognized protojson keys. This shim always exits 0 in hook mode and translates inner guard outcomes into
valid Antigravity 1.5.31 protojson (`{"decision": "deny", "reason": "..."}` on any pre-tool failure).
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import io
import json
import math
import os
import pwd
import re
import selectors
import shlex
import signal
import stat
import subprocess
import sys
import threading
import time
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, TextIO

from safo import bounded, denialbreaker, guardlog, output, pace, router, trust
from safo.envelope import SESSION_ID, string, validated
from safo.envelope_adapters import antigravity
from safo.errors import ConfigError

EventMode = Literal["pre-tool", "session-start", "stop"]

VALID_EVENTS: tuple[EventMode, ...] = ("pre-tool", "session-start", "stop")
EXPECTED_HOOK_EVENT: dict[EventMode, str] = {
    "pre-tool": "PreToolUse",
    "session-start": "SessionStart",
    "stop": "Stop",
}

MAX_STDIN_BYTES = bounded.MAX_BYTES
MAX_STDOUT_BYTES = 262_144
MAX_STDERR_BYTES = 65_536
DEFAULT_TIMEOUT = 10.0
MAX_TIMEOUT = 120.0
GUARD_TIMEOUT_ENV = "SAFO_GUARD_TIMEOUT"
HOST_CLIENT_ENV = "SAFO_HOST_CLIENT"
MIN_GUARD_TIMEOUT_ENV = 1
MAX_GUARD_TIMEOUT_ENV = 60
MAX_REASON_CHARS = 500
MAX_INJECT_CHARS = 4_000
BG_WAIT_MS_THRESHOLD = 500
FIXED_DENY_REASON = "safo-agy-hook: denied by guard [category=guard-deny]"
FIXED_STOP_BLOCK_REASON = "safo-agy-hook: stop blocked by guard [category=guard-block]"

_LINE_BREAKS = frozenset({"\r", "\n", "\t", "\u2028", "\u2029"})
_PRE_TOOL_TOP_KEYS = frozenset(
    {"hookSpecificOutput", "systemMessage", "decision", "reason", "continue", "suppressOutput"}
)
_PRE_TOOL_HSO_KEYS = frozenset(
    {"hookEventName", "permissionDecision", "permissionDecisionReason", "additionalContext", "updatedInput"}
)
_STOP_TOP_KEYS = frozenset({"decision", "reason", "systemMessage"})


@dataclass(frozen=True)
class CliOptions:
    generate_config: bool
    command_dir: str | None
    event: EventMode | None
    timeout: float
    silent_allow: bool
    guard_argv: tuple[str, ...]
    tools_dir: str | None = None
    include_review_gate: bool = False


@dataclass(frozen=True)
class GuardResult:
    returncode: int | None
    stdout: bytes
    stderr: bytes
    timed_out: bool = False
    oversize: bool = False
    exec_error: str | None = None


class CliError(ValueError):
    """Invalid CLI flags or arguments."""


class PayloadError(ValueError):
    """Malformed, timed-out, ambiguous, or unmapped Antigravity hook stdin payload."""


def sanitize_reason(text: str, limit: int = MAX_REASON_CHARS) -> str:
    """Single-line, control-character-free, bounded reason string."""
    parts: list[str] = []
    for ch in text:
        if ch in _LINE_BREAKS:
            parts.append(" ")
        elif unicodedata.category(ch).startswith("C"):
            continue
        else:
            parts.append(ch)
    cleaned = " ".join("".join(parts).split())
    if len(cleaned) > limit:
        cleaned = cleaned[: limit - 3].rstrip() + "..."
    return cleaned


def sanitize_multiline(text: str, limit: int = MAX_INJECT_CHARS) -> str:
    """Bounded text for injected system messages with control characters stripped."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    parts: list[str] = []
    for ch in normalized:
        if ch in ("\n", "\t"):
            parts.append(ch)
        elif ch in ("\u2028", "\u2029"):
            parts.append("\n")
        elif unicodedata.category(ch).startswith("C"):
            continue
        else:
            parts.append(ch)
    cleaned = "".join(parts).strip()
    if len(cleaned) > limit:
        cleaned = cleaned[: limit - 3].rstrip() + "..."
    return cleaned


def _serialize_json_safe(obj: dict[str, Any], *, pretty: bool = False) -> str:
    """Serialize as ASCII JSON with any `::` inside string values escaped as `:\\u003a`.

    Because `safo.output.line` rewrites `::` into `:\\x3a` (which is not valid JSON), escaping `::` with the
    RFC 8259 Unicode escape `\\u003a` ensures `output.write` emits byte-for-byte valid JSON.
    """
    text = json.dumps(obj, ensure_ascii=True, indent=2 if pretty else None)
    while "::" in text:
        text = text.replace("::", ":\\u003a")
    return text


def emit_json(stream: TextIO, obj: dict[str, Any], *, pretty: bool = False) -> None:
    text = _serialize_json_safe(obj, pretty=pretty)
    for ln in text.splitlines():
        output.write(stream, ln)


# Both the text and the diagnostic code come from a closed vocabulary. Never
# interpolate a payload, exception, child process output or filesystem path.
_ROUTER_CODES = {
    "Third-party workflow concurrency must be statically bounded. Use explicit child calls.": "router-workflow",
    "Invalid or conflicting dispatch class markers.": "router-class-marker",
    f"Invalid or conflicting dispatch class markers. {pace.VALID_CLASSES_HINT}": "router-class-marker",
    "Invalid or conflicting dispatch class attestations.": "router-class-attestation",
    "This task class requires the designated Codex tier.": "router-codex-tier",
    "Swarm reservations require a valid session.": "router-swarm-session",
    "Use a fresh third-party reviewer for one PR per dispatch.": "router-3p-reviewer",
    "3p quota unavailable or locked": "router-3p-quota",
    "3p weekly limit": "router-3p-weekly-limit",
    "3p weekly elapsed unavailable": "router-3p-weekly-elapsed",
    "3p weekly pace unavailable or at limit": "router-3p-weekly-pace",
    "3p concurrency limit": "router-3p-concurrency",
    "Third-party activity unavailable.": "router-activity",
    "Legacy third-party reservations lack swarm identity.": "router-legacy",
    "Ambiguous third-party swarm target.": "router-ambiguous",
    "Third-party swarm size unavailable.": "router-swarm-size",
    "Duplicate active third-party worker name.": "router-duplicate",
    "Third-party reservation ledger full.": "router-ledger-full",
}
for _tier in router.TIERS:
    _ROUTER_CODES[f"{_tier} dispatch requires escalation proof for Neon High or Sonnet High."] = "router-escalation"

_FAILURE_CODES = {
    **_ROUTER_CODES,
    "invalid hook arguments": "invalid-arguments",
    "stdin timed out": "stdin-timeout",
    "stdin exceeds size limit": "stdin-oversize",
    "unreadable stdin": "stdin-unreadable",
    "malformed stdin JSON": "stdin-json",
    "stdin is not a JSON object": "stdin-shape",
    "unexpected hookEventName": "event-mismatch",
    "missing toolCall object": "missing-tool-call",
    "missing toolCall name": "missing-tool-name",
    "invalid toolCall args": "invalid-tool-args",
    "missing CommandLine": "missing-command",
    "ambiguous write target paths": "ambiguous-write",
    "conflicting or missing write_file content": "invalid-write",
    "conflicting or missing write_to_file content": "invalid-write",
    "unmapped write tool": "unmapped-write",
    "unmapped tool": "unmapped-tool",
    "ScriptPath needs a protected root-owned file and parents. Pass inline Script instead.": "unsafe-script",
    "missing coordination text": "coord-missing",
    "coordination text check failed": "coord-error",
    "coordination text blocked": "coord-blocked",
    "dispatch routing state unavailable": "router-unavailable",
    "unsupported guard command": "guard-command",
    "expected absolute guard path": "guard-path",
    "untrusted guard owner": "guard-owner",
    "unsafe guard directory": "guard-directory",
    "unsafe guard binary": "guard-binary",
    "guard binary is not executable": "guard-not-executable",
    "guard binary unavailable": "guard-missing",
    "execution failed": "guard-exec",
    "guard timed out": "guard-timeout",
    "timed out": "guard-timeout",
    "guard output exceeded size limit": "guard-oversize",
    "output exceeded size limit": "guard-oversize",
    "guard did not exit cleanly": "guard-abnormal",
    "abnormal exit": "guard-abnormal",
    "guard terminated by signal": "guard-signal",
    "terminated by signal": "guard-signal",
    "guard exited with error": "guard-exit",
    "non-zero exit": "guard-exit",
    "empty guard output": "guard-empty",
    "invalid guard JSON": "guard-json",
    "invalid JSON": "guard-json",
    "unrecognized guard JSON shape": "guard-shape",
    "unrecognized JSON": "guard-shape",
    "unrecognized guard decision": "guard-decision",
    "unrecognized decision": "guard-decision",
    "internal error": "internal-error",
}
for _source in ("Edits", "ReplacementChunks", "edit_file", "replace_file_content"):
    for _template in ("invalid {}", "invalid {} entry", "invalid {} fields", "conflicting {} fields"):
        _FAILURE_CODES[_template.format(_source)] = "invalid-edit"


def _diagnostic(reason: str) -> str:
    if reason not in _FAILURE_CODES:
        reason = "internal error"
    code = _FAILURE_CODES[reason]
    if code == "router-class-marker" and reason == "Invalid or conflicting dispatch class markers.":
        reason += f" {pace.VALID_CLASSES_HINT}"
    return f"{reason} [category={code}]"


def _fail_closed_pre_tool(reason: str) -> dict[str, Any]:
    return {"decision": "deny", "reason": f"safo-agy-hook fail-closed: {_diagnostic(reason)}"}


def _degraded_session_start(reason: str) -> dict[str, Any]:
    msg = f"safo-agy-hook degraded: {_diagnostic(reason)}"
    return {"injectSteps": [{"systemMessage": {"systemMessage": msg}}]}


def _fail_closed_stop(category: str, *, continuation_active: bool) -> dict[str, Any]:
    if continuation_active:
        return {}
    reason = f"safo-agy-hook fail-closed: stop guard failed ({_diagnostic(category)})"
    return {"decision": "continue", "reason": reason}


def _record_failure(diagnostic: str | None) -> str:
    if not diagnostic:
        return "record-timeout"
    if diagnostic in ("state-corrupt", "session-invalid", "state-unavailable", "state-capacity", "decision-unknown"):
        return diagnostic
    return "record-error"


def _parse_timeout(raw: str) -> float:
    try:
        value = float(raw)
    except ValueError as err:
        raise CliError("invalid timeout") from err
    if not math.isfinite(value) or value <= 0 or value > MAX_TIMEOUT:
        raise CliError("timeout out of bounds")
    return value


def _is_config_generation_invocation(raw_argv: list[str]) -> bool:
    """Config generation mode is ONLY active when --generate-config is set and neither --event nor -- is present."""
    if "--" in raw_argv:
        return False
    has_event = any(tok == "--event" or tok.startswith("--event=") for tok in raw_argv)
    return "--generate-config" in raw_argv and not has_event


def parse_argv(argv: list[str]) -> CliOptions:
    """Parse CLI arguments without argparse exit-2 side effects."""
    has_sep = "--" in argv
    if has_sep:
        sep = argv.index("--")
        opts = argv[:sep]
        guard_argv = tuple(argv[sep + 1 :])
    else:
        opts = argv
        guard_argv = ()

    generate_config = False
    without_tools_dir = False
    directories: dict[str, str] = {}
    include_review_gate = False
    event: EventMode | None = None
    timeout = DEFAULT_TIMEOUT
    timeout_set = False
    silent_allow = False

    i = 0
    while i < len(opts):
        tok = opts[i]
        if tok == "--generate-config":
            generate_config = True
            i += 1
        elif tok == "--silent-allow":
            silent_allow = True
            i += 1
        elif tok == "--event":
            if event is not None:
                raise CliError("duplicate --event")
            if i + 1 >= len(opts):
                raise CliError("missing --event value")
            val = opts[i + 1]
            if val not in VALID_EVENTS:
                raise CliError("invalid --event")
            event = val
            i += 2
        elif tok.startswith("--event="):
            if event is not None:
                raise CliError("duplicate --event")
            val = tok.split("=", 1)[1]
            if val not in VALID_EVENTS:
                raise CliError("invalid --event")
            event = val
            i += 1
        elif tok == "--timeout":
            if i + 1 >= len(opts):
                raise CliError("missing --timeout value")
            timeout = _parse_timeout(opts[i + 1])
            timeout_set = True
            i += 2
        elif tok.startswith("--timeout="):
            timeout = _parse_timeout(tok.split("=", 1)[1])
            timeout_set = True
            i += 1
        elif tok == "--without-tools-dir":
            without_tools_dir = True
            i += 1
        elif tok == "--include-review-gate":
            include_review_gate = True
            i += 1
        elif (flag := tok.partition("=")[0]) in ("--tools-dir", "--command-dir"):
            if flag in directories:
                raise CliError(f"duplicate {flag}")
            if tok == flag:
                i += 1
                if i >= len(opts):
                    raise CliError(f"missing {flag} value")
                value = opts[i]
            else:
                value = tok.split("=", 1)[1]
            if not Path(value).is_absolute() or any(unicodedata.category(ch).startswith("C") for ch in value):
                raise CliError(f"invalid {flag}")
            directories[flag] = value
            i += 1
        else:
            raise CliError("unknown option")

    if generate_config:
        if has_sep or event is not None or silent_allow or timeout_set or guard_argv:
            raise CliError("--generate-config cannot be combined with hook options")
        tools_dir = directories.get("--tools-dir")
        if without_tools_dir and tools_dir is not None:
            raise CliError("--without-tools-dir conflicts with --tools-dir")
        if not without_tools_dir:
            tools_dir = _verified_tools_dir(tools_dir)
        return CliOptions(
            generate_config=True,
            tools_dir=tools_dir,
            include_review_gate=include_review_gate,
            command_dir=directories.get("--command-dir"),
            event=None,
            timeout=timeout,
            silent_allow=False,
            guard_argv=(),
        )

    if directories or include_review_gate or without_tools_dir:
        raise CliError("configuration options require --generate-config")
    if event is None:
        raise CliError("missing --event")
    if not guard_argv or not guard_argv[0] or any("\x00" in arg for arg in guard_argv):
        raise CliError("missing or invalid guard command")
    return CliOptions(
        generate_config=False,
        command_dir=None,
        event=event,
        timeout=timeout,
        silent_allow=silent_allow,
        guard_argv=guard_argv,
    )


_PARITY_TOOLS = (
    "lead-role-guard",
    "llm-route-probe",
    "agent-dispatch-guard",
    "no-weakening-guard",
    "commit-check",
    "lead-text-guard",
    "stop-idle-guard",
)


def _trusted(info: os.stat_result) -> bool:
    if info.st_uid not in (0, os.geteuid()) or info.st_mode & stat.S_IWOTH:
        return False
    if info.st_mode & stat.S_IWGRP:
        return info.st_uid == os.geteuid() and info.st_gid == os.getegid() and trust.private_group(info.st_gid)
    return True


def _trusted_dir(info: os.stat_result) -> bool:
    return trust.trusted_directory(info, allow_sticky_root=False)


def _executable_issue(path: Path) -> str | None:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or not _trusted(info):
        return "unsafe guard binary"
    if not os.access(path, os.X_OK):
        return "guard binary is not executable"
    return None


def _trusted_ancestors(path: Path) -> bool:
    try:
        resolved = path.resolve(strict=True)
        for parent in set(path.parents).union(resolved.parents):
            if not _trusted_dir(parent.lstat()):
                return False
    except (OSError, RuntimeError):
        return False
    return True


def _verified_command_dir(directory: str | None) -> str:
    cmd_dir = Path(directory) if directory is not None else _install_dir()
    try:
        info = cmd_dir.lstat()
    except (OSError, RuntimeError) as err:
        raise CliError("missing command dir for safo-agy-hook") from err
    if not cmd_dir.is_absolute() or not _trusted_dir(info) or not _trusted_ancestors(cmd_dir):
        raise CliError("unsafe command dir for safo-agy-hook")
    shim = cmd_dir / "safo-agy-hook"
    try:
        target = shim.resolve(strict=True)
        if (
            shim.lstat().st_uid not in (0, os.geteuid())
            or not _trusted_ancestors(shim)
            or _executable_issue(target) is not None
        ):
            raise CliError("unsafe safo-agy-hook binary")
    except (OSError, RuntimeError) as err:
        raise CliError("missing or inaccessible safo-agy-hook binary") from err
    return str(cmd_dir.resolve(strict=True))


def _verified_tools_dir(directory: str | None) -> str:
    try:
        tools = Path(directory) if directory is not None else Path.home() / "dotfiles/claude/tools"
        info = tools.lstat()
    except (OSError, RuntimeError) as err:
        raise CliError("missing tools dir for parity hooks (pass --without-tools-dir for SAFO-only config)") from err
    if not tools.is_absolute() or not _trusted_dir(info) or not _trusted_ancestors(tools):
        raise CliError("unsafe tools dir for parity hooks")
    for name in _PARITY_TOOLS:
        try:
            tool_path = tools / name
            target = tool_path.resolve(strict=True)
            if (
                tool_path.lstat().st_uid not in (0, os.geteuid())
                or not _trusted_ancestors(tool_path)
                or _executable_issue(target) is not None
            ):
                raise CliError(f"unsafe parity tool: {name}")
        except (OSError, RuntimeError) as err:
            raise CliError(f"missing or inaccessible parity tool: {name}") from err
    return str(tools.resolve(strict=True))


def _install_dir() -> Path:
    return Path(sys.executable).parent.resolve()


def _cmd_path(name: str, command_dir: str) -> str:
    path = Path(command_dir) / name
    if not path.is_absolute() or any(unicodedata.category(ch).startswith("C") for ch in str(path)):
        raise CliError("invalid command path")
    return shlex.quote(str(path))


def generate_config(
    command_dir: str | None = None,
    tools_dir: str | None = None,
    include_review_gate: bool = False,
) -> dict[str, Any]:
    """Build a `.agents/hooks.json` template matching Antigravity 1.5.31 schema."""
    if command_dir is None:
        command_dir = str(_install_dir())
    shim = _cmd_path("safo-agy-hook", command_dir)
    safo_bin = _cmd_path("safo", command_dir)

    def handler(event: EventMode, command: str, timeout: int = 10) -> dict[str, Any]:
        silent = " --silent-allow" if event == "pre-tool" else ""
        return {
            "type": "command",
            "command": f"{shim} --event {event} --timeout {timeout}{silent} -- {command}",
            "timeout": timeout + 5,
        }

    start = [handler("session-start", f"{safo_bin} hooks probe")]
    stop = [handler("stop", f"{safo_bin} hooks stop"), handler("stop", _cmd_path("safo-idle-check", command_dir))]
    dispatch = [handler("pre-tool", _cmd_path("safo-pace-guard", command_dir))]
    shell: list[dict[str, Any]] = []
    pre_tool = [
        {"matcher": ".*", "hooks": [handler("pre-tool", _cmd_path("safo-guard", command_dir), 20)]},
        {
            "matcher": "invoke_subagent|swarm|run_workflow|run_command",
            "hooks": [handler("pre-tool", _cmd_path("safo-pool-guard", command_dir))],
        },
        {"matcher": "invoke_subagent", "hooks": dispatch},
    ]
    if tools_dir is not None:
        start.insert(0, handler("session-start", _cmd_path("llm-route-probe", tools_dir), 8))
        dispatch.insert(0, handler("pre-tool", _cmd_path("agent-dispatch-guard", tools_dir), 5))
        pre_tool.append(
            {
                "matcher": (
                    "write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content|run_command"
                ),
                "hooks": [
                    handler("pre-tool", _cmd_path("no-weakening-guard", tools_dir), 5),
                    handler("pre-tool", _cmd_path("lead-role-guard", tools_dir), 10),
                ],
            }
        )
        shell.extend(handler("pre-tool", _cmd_path(name, tools_dir), 5) for name in ("commit-check", "lead-text-guard"))
        stop.append(handler("stop", _cmd_path("stop-idle-guard", tools_dir)))

    shell.extend(
        handler("pre-tool", _cmd_path(name, command_dir))
        for name in ("safo-rmguard", "safo-clone-guard", "safo-detachguard", "safo-merge-hint")
    )
    if include_review_gate:
        shell.append(handler("pre-tool", _cmd_path("safo-review-gate", command_dir)))
    pre_tool.append({"matcher": "run_command", "hooks": shell})
    return {"safo": {"SessionStart": start, "PreToolUse": pre_tool, "Stop": stop}}


def read_bounded_stdin(
    stream: TextIO,
    limit: int = MAX_STDIN_BYTES,
    deadline: float | None = None,
) -> bytes:
    """Read at most `limit` bytes from stdin with an optional monotonic deadline."""
    if deadline is not None and time.monotonic() >= deadline:
        raise PayloadError("stdin timed out")
    buf = getattr(stream, "buffer", None)
    fd: int | None = None
    if buf is not None:
        with contextlib.suppress(OSError, AttributeError, io.UnsupportedOperation):
            fd = buf.fileno()

    if fd is None or deadline is None:
        raw: bytes = buf.read(limit + 1) if buf is not None else stream.read(limit + 1).encode("utf-8")
        if len(raw) > limit:
            raise PayloadError("stdin exceeds size limit")
        return raw

    try:
        mode = os.fstat(fd).st_mode
    except OSError as err:
        raise PayloadError("unreadable stdin") from err

    if stat.S_ISREG(mode):
        raw = buf.read(limit + 1) if buf is not None else os.read(fd, limit + 1)
        if len(raw) > limit:
            raise PayloadError("stdin exceeds size limit")
        return raw

    prev_blocking = os.get_blocking(fd)
    chunks: list[bytes] = []
    total = 0
    selector = selectors.PollSelector()
    try:
        os.set_blocking(fd, False)
        selector.register(fd, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise PayloadError("stdin timed out")
            events = selector.select(timeout=remaining)
            if not events:
                if time.monotonic() >= deadline:
                    raise PayloadError("stdin timed out")
                continue
            try:
                chunk = os.read(fd, min(65_536, (limit + 1) - total))
            except BlockingIOError:
                continue
            except OSError as err:
                raise PayloadError("unreadable stdin") from err
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                raise PayloadError("stdin exceeds size limit")
    finally:
        with contextlib.suppress(Exception):
            selector.close()
        with contextlib.suppress(OSError):
            os.set_blocking(fd, prev_blocking)

    return b"".join(chunks)


def _is_background_run_command(args: Mapping[str, Any]) -> bool:
    if args.get("IsDaemon") is True:
        return True
    wait_ms = args.get("WaitMsBeforeAsync")
    return type(wait_ms) is int and 0 <= wait_ms <= BG_WAIT_MS_THRESHOLD


def _edit_fields(args: object, suffix: str, source: str) -> dict[str, str]:
    if not isinstance(args, dict):
        raise PayloadError(f"invalid {source} entry")
    target = args.get("Target" + suffix)
    replacement = args.get("Replacement" + suffix)
    if not isinstance(target, str) or not isinstance(replacement, str):
        raise PayloadError(f"invalid {source} fields")
    return {"old_string": target, "new_string": replacement}


def _translate_write(tool_name: str, args: dict[str, Any], path: str) -> tuple[str, dict[str, Any]]:
    tool_input: dict[str, Any] = {"file_path": path}
    if tool_name in ("write_file", "write_to_file"):
        key, conflict = ("Content", "CodeContent") if tool_name == "write_file" else ("CodeContent", "Content")
        content = args.get(key)
        if conflict in args or not isinstance(content, str):
            raise PayloadError(f"conflicting or missing {tool_name} content")
        tool_input["content"] = content
        return "Write", tool_input

    if tool_name not in ("edit_file", "replace_file_content", "multi_replace_file_content"):
        raise PayloadError("unmapped write tool")
    suffix = "" if tool_name == "edit_file" else "Content"
    if tool_name == "multi_replace_file_content" or (tool_name == "edit_file" and "Edits" in args):
        key = "Edits" if tool_name == "edit_file" else "ReplacementChunks"
        entries = args.get(key)
        if "Target" + suffix in args or "Replacement" + suffix in args:
            raise PayloadError(f"conflicting {key} fields")
        if not isinstance(entries, list) or not entries:
            raise PayloadError(f"invalid {key}")
        tool_input["edits"] = [_edit_fields(entry, suffix, key) for entry in entries]
        return "MultiEdit", tool_input

    tool_input.update(_edit_fields(args, suffix, tool_name))
    return "Edit", tool_input


_LEDGER_TAIL = 262_144


def _ledger_path() -> Path:
    # A caller-supplied HOME must not select the identity ledger.
    return Path(pwd.getpwuid(os.geteuid()).pw_dir) / ".local/state/safo/agy-runs.jsonl"


def _active_run(run_id: str, role: str) -> bool:
    try:
        fd, info = trust._open_checked(_ledger_path(), allow_private_group=True)
        try:
            if info.st_nlink != 1:
                return False
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            # Include the preceding byte to recognize a row starting exactly at the boundary.
            start = max(0, info.st_size - _LEDGER_TAIL - 1)
            data = os.pread(fd, info.st_size - start, start)
            if len(data) != info.st_size - start or trust._snapshot(info) != trust._snapshot(os.fstat(fd)):
                return False
        finally:
            os.close(fd)
        if info.st_size > _LEDGER_TAIL:
            data = data.partition(b"\n")[2]
        if not data.endswith(b"\n"):
            return False
        active = False
        for line in data[:-1].split(b"\n"):
            row = bounded.loads(line)
            if not isinstance(row, dict) or not isinstance(row.get("run"), str):
                return False
            if row["run"] == run_id:
                if active or row.get("status") != "started" or row.get("role") != role:
                    return False
                active = True
        return active
    except (ConfigError, KeyError, OSError, ValueError):
        return False


def needs_host_client(payload: dict[str, Any]) -> bool:
    return antigravity.action(payload).kind in ("dispatch", "model_switch")


def _coord_private_terms() -> tuple[re.Pattern[str], ...]:
    """Load private terms strictly from fixed locations (never $HOME) for coordination screening."""
    from safo import gemini

    loc = gemini.fixed_locations()
    return gemini.load_private_terms(gemini.load_config(loc.config, loc.home).private_terms, loc.terms)


def _coord_inventory_private_terms() -> tuple[re.Pattern[str], ...]:
    """Load private terms for read-only inventory citations; return () only when gemini.yaml is absent."""
    from safo import gemini

    try:
        return _coord_private_terms()
    except ConfigError:
        loc = gemini.fixed_locations()
        if not loc.config.exists() and not loc.config.is_symlink():
            return ()
        raise


def _screen_coord_text(
    text: str | None,
    *,
    deadline: float | None = None,
    allow_inventory_citations: bool = False,
) -> None:
    """Screen `send_message` Message and `schedule` Prompt text with the brief guard (`prose=True`).

    Prevents paid CLI flags or unapproved material commands from being smuggled across agent
    boundaries or via scheduled prompts, while allowing benign status replies and timer prompts.
    When `allow_inventory_citations=True` (`send_message` only, never `schedule`), read-only
    repository inventory citations naming SDK package identifiers inside backticks or inventory
    bullets are distinguished from executable dispatch directives while secrets and private terms
    remain screened. Any recipient or scheduled tool execution remains gated by PreToolUse
    `safo-agy-hook`.
    """
    if not isinstance(text, str) or not text.strip():
        raise PayloadError("missing coordination text")
    check_deadline = deadline if deadline is not None else time.monotonic() + DEFAULT_TIMEOUT
    try:
        from safo import gemini, geminibrief

        found = geminibrief.findings(
            text,
            gemini.PaidOnlyThroughBroker(),
            _coord_private_terms,
            check_deadline,
            prose=True,
            coord_report=allow_inventory_citations,
            inventory_terms=_coord_inventory_private_terms if allow_inventory_citations else None,
        )
    except Exception as err:
        raise PayloadError("coordination text check failed") from err
    if found:
        raise PayloadError("coordination text blocked")


def translate_payload(
    event: EventMode,
    payload: dict[str, Any],
    env: Mapping[str, str],
    *,
    pool_guard: bool = False,
    deadline: float | None = None,
) -> dict[str, Any] | None:
    """Translate an Antigravity stdin event into a Claude-compatible SAFO guard stdin event.

    Returns None for allowlisted read-only PreToolUse tools and for validated `kind="coord"`
    (`send_message`, bounded one-shot `schedule`) calls after screening their text with the brief
    guard (recipient/scheduled tool calls remain gated by PreToolUse `safo-agy-hook`).
    Raises PayloadError for malformed events, blocked coordination text, ambiguous multi-path writes,
    or unmapped PreToolUse tools.
    """
    if not isinstance(payload, dict):
        raise PayloadError("stdin is not a JSON object")
    expected_name = EXPECTED_HOOK_EVENT[event]
    if payload.get("hookEventName") != expected_name:
        raise PayloadError("unexpected hookEventName")

    envelope = antigravity.build(payload, env)
    act = antigravity.action(payload, envelope.model)

    translated: dict[str, Any] = {"hook_event_name": expected_name}
    if envelope.session_id is not None:
        translated["session_id"] = envelope.session_id
    if act.cwd is not None:
        translated["cwd"] = act.cwd
    conv_id = validated(payload.get("conversationId"), SESSION_ID)
    if event == "pre-tool":
        # Match lead-role-guard's same-UID threat model. Antigravity's sandbox keeps
        # ~/.local/state/safo outside workspace writes, so only the ledger can confirm identity.
        run_id = envelope.run_id
        if envelope.role in ("worker", "reviewer") and run_id and _active_run(run_id, envelope.role):
            translated["agent_id"] = run_id
            translated["agent_type"] = envelope.role
        else:
            # Native child: same host-supplied check as SessionStart and Stop. A lead (equal ids) or any
            # absent or invalid id stays without agent_id.
            root_id = validated(payload.get("rootConversationId"), SESSION_ID)
            if root_id is not None and conv_id is not None and root_id != conv_id:
                translated["agent_id"] = conv_id
                translated["agent_type"] = envelope.agent_type or "subagent"
    elif envelope.role in ("worker", "reviewer"):
        translated["agent_id"] = envelope.run_id or conv_id or envelope.role
        translated["agent_type"] = envelope.agent_type or envelope.role
    else:
        root_id = validated(payload.get("rootConversationId"), SESSION_ID)
        if root_id is not None and conv_id is not None and root_id != conv_id:
            translated["agent_id"] = conv_id
            translated["agent_type"] = envelope.agent_type or "subagent"

    if event == "session-start":
        source = payload.get("source")
        if isinstance(source, str) and source:
            translated["source"] = source
        elif (
            source is None
            and "agent_id" not in translated
            and conv_id is not None
            and (
                payload.get("rootConversationId") is None
                or validated(payload.get("rootConversationId"), SESSION_ID) == conv_id
            )
        ):
            # Antigravity omits source on a fresh root SessionStart. Child sessions
            # must never create or replace the root session's repository binding.
            translated["source"] = "startup"
        return translated

    if event == "stop":
        if act.transcript_ref is not None:
            translated["transcript_path"] = act.transcript_ref
        # Antigravity can omit the final reply. An empty message skips only the research check.
        message = payload.get("lastAssistantMessage", payload.get("last_assistant_message"))
        translated["last_assistant_message"] = message if isinstance(message, str) else ""
        translated["stop_hook_active"] = payload.get("continuationActive") is True
        return translated

    if transcript := string(payload.get("transcriptPath")):
        translated["transcript_path"] = transcript
    tool_call = payload.get("toolCall")
    if not isinstance(tool_call, dict):
        raise PayloadError("missing toolCall object")
    tool_name = tool_call.get("name")
    if not isinstance(tool_name, str) or not tool_name:
        raise PayloadError("missing toolCall name")
    raw_args = tool_call.get("args")
    if raw_args is not None and not isinstance(raw_args, dict):
        raise PayloadError("invalid toolCall args")
    args: dict[str, Any] = raw_args if isinstance(raw_args, dict) else {}

    if act.kind == "read_only":
        return None
    if act.kind == "coord":
        # Never treated as read_only: screen Message / Prompt with the brief guard before allowing.
        # Any tool calls later executed by the recipient or scheduled turn remain gated by PreToolUse safo-agy-hook.
        _screen_coord_text(
            act.coord_text,
            deadline=deadline,
            allow_inventory_citations=(tool_name == "send_message"),
        )
        return None
    if act.kind == "unknown":
        if tool_name == "run_workflow" and args.get("ScriptPath") is not None:
            raise PayloadError("ScriptPath needs a protected root-owned file and parents. Pass inline Script instead.")
        raise PayloadError("unmapped tool")
    if act.kind == "model_switch":
        target = str(args.get("name") or "").strip().casefold()
        if target in ("", "coordinator", "self", "lead", "root"):
            approval = f"{envelope.session_id}:{act.dispatch_model}"
            if not envelope.session_id or env.get("SAFO_OWNER_COORDINATOR_MODEL") != approval:
                raise PayloadError("Coordinator model changes require explicit owner approval. Use /model manually.")
    if pool_guard and tool_name in ("swarm", "run_workflow"):
        translated["tool_name"] = tool_name
        translated["tool_input"] = args
        return translated
    if act.kind == "shell":
        if act.command is None:
            raise PayloadError("missing CommandLine")
        translated["tool_name"] = "Bash"
        translated["tool_input"] = {
            "command": act.command,
            "run_in_background": _is_background_run_command(args),
        }
    elif act.kind == "dispatch":
        translated["tool_name"] = "Agent"
        translated["tool_input"] = {
            "prompt": act.dispatch_prompt,
            "model": act.dispatch_model,
            "subagent_type": act.dispatch_agent_type,
        }
        if pool_guard and tool_name == "invoke_subagent" and "extra_models" in args:
            translated["tool_input"]["extra_models"] = args["extra_models"]
        elif act.extra_models:
            translated["tool_input"]["extra_models"] = list(act.extra_models)
        if role := string(args.get("Role")):
            translated["tool_input"]["description"] = role
    elif act.kind == "model_switch":
        # The guard checks the target against agents.yaml without requiring a brief.
        translated["tool_name"] = "SwarmModel"
        translated["tool_input"] = {"model": act.dispatch_model}
    elif act.kind == "file_write":
        unique_paths = set(act.paths)
        if len(unique_paths) != 1 or not act.paths[0]:
            raise PayloadError("ambiguous write target paths")
        translated["tool_name"], translated["tool_input"] = _translate_write(tool_name, args, act.paths[0])
    else:
        raise PayloadError("unmapped tool")

    return translated


_GUARD_COMMANDS: dict[EventMode, set[tuple[str, ...]]] = {
    "session-start": {("llm-route-probe",), ("safo", "hooks", "probe")},
    "pre-tool": {
        ("safo-guard",),
        ("safo-pool-guard",),
        ("safo-pace-guard",),
        ("safo-rmguard",),
        ("safo-clone-guard",),
        ("safo-detachguard",),
        ("safo-merge-hint",),
        ("safo-review-gate",),
        ("agent-dispatch-guard",),
        ("no-weakening-guard",),
        ("lead-role-guard",),
        ("commit-check",),
        ("lead-text-guard",),
    },
    "stop": {("safo", "hooks", "stop"), ("safo-idle-check",), ("stop-idle-guard",)},
}


def _validate_guard_argv(event: EventMode, argv: tuple[str, ...], env: Mapping[str, str]) -> tuple[str, ...]:
    """Accept only generated commands. Resolve bare SAFO names once before checking and launching."""
    command, *args = argv
    path = Path(command)
    if (path.name, *args) not in _GUARD_COMMANDS[event]:
        raise PayloadError("unsupported guard command")
    if not path.is_absolute():
        if command != path.name or not (command == "safo" or command.startswith("safo-")):
            raise PayloadError("expected absolute guard path")
        path = _install_dir() / command
    try:
        if path.lstat().st_uid not in (0, os.geteuid()):
            raise PayloadError("untrusted guard owner")
        target = path.resolve(strict=True)
        for parent in set(path.parents).union(target.parents):
            if not _trusted_dir(parent.lstat()):
                raise PayloadError("unsafe guard directory")
        if issue := _executable_issue(target):
            raise PayloadError(issue)
    except (OSError, RuntimeError) as err:
        raise PayloadError("guard binary unavailable") from err
    return (str(target), *args)


def _kill_group(pgid: int) -> None:
    with contextlib.suppress(ProcessLookupError):
        os.killpg(pgid, signal.SIGKILL)


def _is_owned_group_leader(pid: int) -> bool:
    """Confirm `pid` is still our unreaped child process-group leader without reaping it.

    Used only for group cleanup when `os.waitid` fails with a non-ECHILD error (never to
    authorize a guard result). On Linux with `/proc`, `/proc/<pid>/stat` stays readable for
    both running children and unreaped zombies; matching ppid, pgrp, and sid confirms direct
    child ownership. When `/proc` is unavailable (unmounted, restricted, or non-Linux), fall
    back to non-reaping POSIX `getpgid`/`getsid` checks; `run_guard` holds `SIGCHLD=SIG_DFL`
    and has not reaped `pid`, so a non-ECHILD `waitid` failure preserves the PID/PGID
    reservation until `proc.wait()` runs after `_kill_group`.
    """
    if sys.platform == "linux":
        try:
            data = Path(f"/proc/{pid}/stat").read_bytes()
        except FileNotFoundError:
            with contextlib.suppress(OSError):
                if Path("/proc/self/stat").exists():
                    return False
        except OSError:
            pass
        else:
            tail = data.rsplit(b")", 1)
            if len(tail) != 2:
                return False
            fields = tail[1].split()
            if len(fields) < 4:
                return False
            try:
                ppid = int(fields[1])
                pgrp = int(fields[2])
                sid = int(fields[3])
            except ValueError:
                return False
            return ppid == os.getpid() and pgrp == pid and sid == pid
    try:
        return os.getpgid(pid) == pid and os.getsid(pid) == pid
    except OSError:
        return False


def _wait_unreaped(pid: int, deadline: float) -> tuple[int | None, bool]:
    """Wait for child `pid` to exit without reaping it, so its PID/PGID cannot be reused yet.

    Returns `(returncode, pid_reserved)`. `pid_reserved` is False when the reservation is already lost
    (ECHILD, e.g. SIGCHLD=SIG_IGN auto-reaped the child). Other errors propagate. Signal the group
    only if the reservation is confirmed, since the PGID might otherwise have been reused.
    """
    retried = False
    while True:
        try:
            info = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT | os.WNOHANG)
        except OSError as err:
            if err.errno == errno.ECHILD:
                return (None, False)
            # Allow one retry even for an immediate cleanup probe, without spinning forever.
            if err.errno == errno.EINTR and (not retried or time.monotonic() < deadline):
                retried = True
                continue
            raise
        if info is not None:
            # Popen can synthesize success on ECHILD. Use only the observed kernel status.
            code = info.si_status if info.si_code == os.CLD_EXITED else -info.si_status
            return (code, True)
        if time.monotonic() >= deadline:
            return (None, True)
        time.sleep(0.005)


def run_guard(
    argv: tuple[str, ...],
    stdin_bytes: bytes,
    timeout: float,
    env: Mapping[str, str] | None = None,
) -> GuardResult:
    """Run a guard in the single-threaded hook, which owns child reaping.

    Cleanup covers the original process group. Descendants that change groups or call
    setsid() require Tier-2 container containment (Podman, SAFO #1132). A subreaper
    adopts orphans but cannot keep them in the group.
    """
    if timeout <= 0:
        return GuardResult(returncode=None, stdout=b"", stderr=b"", timed_out=True)
    # An inherited SIG_IGN or reaping callable handler could auto-reap the leader and discard its exit status.
    previous = signal.getsignal(signal.SIGCHLD)
    reset_sigchld = previous != signal.SIG_DFL
    if reset_sigchld:
        if previous != signal.SIG_IGN and not callable(previous):
            return GuardResult(returncode=None, stdout=b"", stderr=b"", exec_error="cannot reset SIGCHLD")
        try:
            signal.signal(signal.SIGCHLD, signal.SIG_DFL)
        except (OSError, ValueError, TypeError):
            return GuardResult(returncode=None, stdout=b"", stderr=b"", exec_error="cannot reset SIGCHLD")
    try:
        return _run_guard(argv, stdin_bytes, timeout, env)
    finally:
        if reset_sigchld:
            signal.signal(signal.SIGCHLD, previous)


def _run_guard(argv: tuple[str, ...], stdin_bytes: bytes, timeout: float, env: Mapping[str, str] | None) -> GuardResult:
    deadline = time.monotonic() + timeout
    timed_out = False
    oversize = False
    wait_for_exit = False
    exec_error: str | None = None
    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    stdout_len = 0
    stderr_len = 0
    stdin_view = memoryview(stdin_bytes)
    stdin_offset = 0
    selector: selectors.BaseSelector | None = None

    try:
        proc = subprocess.Popen(  # noqa: S603 - explicit guard argv list, never a shell
            list(argv),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            close_fds=True,
            env=dict(env) if env is not None else None,
        )
    except OSError:
        return GuardResult(returncode=None, stdout=b"", stderr=b"", exec_error="guard binary could not be executed")

    try:
        if proc.stdin is None or proc.stdout is None or proc.stderr is None:
            exec_error = "guard pipes unavailable"
        else:
            try:
                selector = selectors.DefaultSelector()
                for pipe in (proc.stdin, proc.stdout, proc.stderr):
                    os.set_blocking(pipe.fileno(), False)

                if stdin_bytes:
                    selector.register(proc.stdin, selectors.EVENT_WRITE, data="stdin")
                else:
                    with contextlib.suppress(OSError):
                        proc.stdin.close()

                selector.register(proc.stdout, selectors.EVENT_READ, data="stdout")
                selector.register(proc.stderr, selectors.EVENT_READ, data="stderr")
            except OSError:
                exec_error = "guard selector unavailable"

        if exec_error is None and selector is not None:
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    break
                events = selector.select(timeout=remaining)
                if not events:
                    if time.monotonic() >= deadline:
                        timed_out = True
                        break
                    continue
                for key, _ in events:
                    tag = key.data
                    if tag == "stdin":
                        try:
                            written = os.write(key.fd, stdin_view[stdin_offset:])
                        except BlockingIOError:
                            continue
                        except OSError:
                            selector.unregister(key.fileobj)
                            if proc.stdin is not None:
                                with contextlib.suppress(OSError):
                                    proc.stdin.close()
                            continue
                        stdin_offset += written
                        if stdin_offset >= len(stdin_bytes):
                            selector.unregister(key.fileobj)
                            if proc.stdin is not None:
                                with contextlib.suppress(OSError):
                                    proc.stdin.close()
                    elif tag == "stdout":
                        try:
                            chunk = os.read(key.fd, 65_536)
                        except BlockingIOError:
                            continue
                        except OSError:
                            selector.unregister(key.fileobj)
                            if proc.stdout is not None:
                                with contextlib.suppress(OSError):
                                    proc.stdout.close()
                            continue
                        if not chunk:
                            selector.unregister(key.fileobj)
                            if proc.stdout is not None:
                                with contextlib.suppress(OSError):
                                    proc.stdout.close()
                            continue
                        stdout_len += len(chunk)
                        if stdout_len > MAX_STDOUT_BYTES:
                            oversize = True
                            break
                        stdout_chunks.append(chunk)
                    elif tag == "stderr":
                        try:
                            chunk = os.read(key.fd, 65_536)
                        except BlockingIOError:
                            continue
                        except OSError:
                            selector.unregister(key.fileobj)
                            if proc.stderr is not None:
                                with contextlib.suppress(OSError):
                                    proc.stderr.close()
                            continue
                        if not chunk:
                            selector.unregister(key.fileobj)
                            if proc.stderr is not None:
                                with contextlib.suppress(OSError):
                                    proc.stderr.close()
                            continue
                        stderr_len += len(chunk)
                        if stderr_len > MAX_STDERR_BYTES:
                            oversize = True
                            break
                        stderr_chunks.append(chunk)
                if oversize:
                    break

            wait_for_exit = not (timed_out or oversize)
    finally:
        if selector is not None:
            with contextlib.suppress(Exception):
                selector.close()
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                with contextlib.suppress(OSError):
                    stream.close()
        # Even on early termination, probe ownership before signaling the group.
        # WNOWAIT keeps an exited leader reserved until cleanup finishes.
        returncode = None
        pid_reserved = False
        try:
            returncode, pid_reserved = _wait_unreaped(proc.pid, deadline if wait_for_exit else time.monotonic())
        except OSError as err:
            if exec_error is None:
                exec_error = f"guard waitid failed (errno {err.errno})"
            # A fresh nonblocking ownership check can recover group cleanup only.
            # Never retry a lost reservation or use a retry to authorize the action.
            if err.errno != errno.ECHILD:
                try:
                    _, pid_reserved = _wait_unreaped(proc.pid, time.monotonic())
                except OSError as retry_err:
                    if retry_err.errno != errno.ECHILD:
                        pid_reserved = _is_owned_group_leader(proc.pid)
        else:
            if not pid_reserved:
                if exec_error is None:
                    exec_error = "guard exit status unknown (ECHILD)"
            elif wait_for_exit and returncode is None:
                timed_out = True
        if pid_reserved:
            try:
                _kill_group(proc.pid)
            except OSError as err:
                if exec_error is None:
                    exec_error = (
                        f"guard group cleanup failed (errno {err.errno})"
                        if err.errno is not None
                        else "guard group cleanup failed"
                    )
            except Exception:
                if exec_error is None:
                    exec_error = "guard group cleanup failed"
            if timed_out or oversize or exec_error is not None or returncode is None:
                with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                    proc.kill()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                if exec_error is None:
                    exec_error = "guard reap timed out"
            except OSError as err:
                if exec_error is None:
                    exec_error = (
                        f"guard reap failed (errno {err.errno})" if err.errno is not None else "guard reap failed"
                    )
            except Exception:
                if exec_error is None:
                    exec_error = "guard reap failed"
        else:
            with contextlib.suppress(Exception):
                proc.poll()

    return GuardResult(
        returncode=None if (timed_out or oversize or exec_error is not None) else returncode,
        exec_error=exec_error,
        stdout=b"".join(stdout_chunks),
        stderr=b"".join(stderr_chunks),
        timed_out=timed_out,
        oversize=oversize,
    )


def _extract_deny_reason(data: dict[str, Any], *, fallback: str = FIXED_DENY_REASON) -> str:
    hso = data.get("hookSpecificOutput")
    if isinstance(hso, dict):
        reason = hso.get("permissionDecisionReason")
        if isinstance(reason, str) and (cleaned := sanitize_reason(reason)):
            return cleaned
    val = data.get("reason")
    if isinstance(val, str) and (cleaned := sanitize_reason(val)):
        return cleaned
    return fallback


def _extract_context_texts(data: dict[str, Any]) -> list[str]:
    texts: list[str] = []
    sys_msg = data.get("systemMessage")
    if isinstance(sys_msg, str) and sys_msg.strip():
        texts.append(sys_msg)
    hso = data.get("hookSpecificOutput")
    if isinstance(hso, dict):
        add_ctx = hso.get("additionalContext")
        if isinstance(add_ctx, str) and add_ctx.strip():
            texts.append(add_ctx)
    return texts


def translate_pre_tool_result(result: GuardResult, *, silent_allow: bool) -> dict[str, Any]:
    if result.exec_error is not None:
        return _fail_closed_pre_tool("execution failed")
    if result.timed_out:
        return _fail_closed_pre_tool("guard timed out")
    if result.oversize:
        return _fail_closed_pre_tool("guard output exceeded size limit")
    if result.returncode is None:
        return _fail_closed_pre_tool("guard did not exit cleanly")
    if result.returncode < 0:
        return _fail_closed_pre_tool("guard terminated by signal")

    stripped = result.stdout.strip()
    if result.returncode == 2:
        if stripped:
            try:
                parsed = bounded.loads(stripped)
            except (ValueError, UnicodeError):
                parsed = None
            if isinstance(parsed, dict):
                return {"decision": "deny", "reason": _extract_deny_reason(parsed, fallback=FIXED_DENY_REASON)}
        return {"decision": "deny", "reason": FIXED_DENY_REASON}

    if result.returncode != 0:
        return _fail_closed_pre_tool("guard exited with error")

    if not stripped:
        if silent_allow:
            return {"decision": "allow"}
        return _fail_closed_pre_tool("empty guard output")

    try:
        parsed = bounded.loads(stripped)
    except (ValueError, UnicodeError):
        return _fail_closed_pre_tool("invalid guard JSON")
    if not isinstance(parsed, dict):
        return _fail_closed_pre_tool("invalid guard JSON")

    top_keys = set(parsed.keys())
    if not top_keys or not top_keys <= _PRE_TOOL_TOP_KEYS:
        return _fail_closed_pre_tool("unrecognized guard JSON shape")
    for str_key in ("systemMessage", "decision", "reason"):
        if str_key in parsed and not isinstance(parsed[str_key], str):
            return _fail_closed_pre_tool("invalid guard JSON")
    for bool_key in ("continue", "suppressOutput"):
        if bool_key in parsed and not isinstance(parsed[bool_key], bool):
            return _fail_closed_pre_tool("invalid guard JSON")

    hso_present = "hookSpecificOutput" in parsed
    hso = parsed.get("hookSpecificOutput")
    if hso_present:
        if not isinstance(hso, dict) or not hso or not set(hso.keys()) <= _PRE_TOOL_HSO_KEYS:
            return _fail_closed_pre_tool("unrecognized guard JSON shape")
        has_perm = isinstance(hso.get("permissionDecision"), str)
        has_ctx = isinstance(hso.get("additionalContext"), str) and bool(hso["additionalContext"].strip())
        if not has_perm and not has_ctx:
            return _fail_closed_pre_tool("unrecognized guard JSON shape")

    perm_decision = hso.get("permissionDecision") if isinstance(hso, dict) else None
    top_decision = parsed.get("decision")
    top_continue = parsed.get("continue")

    if perm_decision == "deny" or top_decision == "block" or top_continue is False:
        return {"decision": "deny", "reason": _extract_deny_reason(parsed)}

    if perm_decision not in (None, "allow"):
        return _fail_closed_pre_tool("unrecognized guard decision")
    if top_decision not in (None, "allow", "approve"):
        return _fail_closed_pre_tool("unrecognized guard decision")

    has_signal = (
        perm_decision == "allow"
        or top_decision in ("allow", "approve")
        or top_continue is True
        or (
            isinstance(hso, dict)
            and isinstance(hso.get("additionalContext"), str)
            and bool(hso["additionalContext"].strip())
        )
        or (isinstance(parsed.get("systemMessage"), str) and bool(parsed["systemMessage"].strip()))
    )
    if not has_signal:
        return _fail_closed_pre_tool("unrecognized guard JSON shape")

    warnings = _extract_context_texts(parsed)
    if not warnings and isinstance(hso, dict):
        allow_reason = hso.get("permissionDecisionReason")
        if isinstance(allow_reason, str) and allow_reason.strip():
            warnings.append(allow_reason)
    if warnings:
        joined = sanitize_reason(" ".join(warnings))
        if joined:
            return {"decision": "allow", "reason": joined}
    return {"decision": "allow"}


def translate_session_start_result(result: GuardResult) -> dict[str, Any]:
    if result.exec_error is not None:
        return _degraded_session_start("execution failed")
    if result.timed_out:
        return _degraded_session_start("guard timed out")
    if result.oversize:
        return _degraded_session_start("guard output exceeded size limit")
    if result.returncode != 0:
        return _degraded_session_start("guard exited with error")
    stripped = result.stdout.strip()
    if not stripped:
        return {}
    try:
        parsed = bounded.loads(stripped)
    except (ValueError, UnicodeError):
        return _degraded_session_start("invalid guard JSON")
    if not isinstance(parsed, dict):
        return _degraded_session_start("invalid guard JSON")
    hso = parsed.get("hookSpecificOutput")
    if hso is not None and not isinstance(hso, dict):
        return _degraded_session_start("invalid guard JSON")
    texts = _extract_context_texts(parsed)
    if not texts:
        return {}
    combined = sanitize_multiline("\n".join(texts))
    if not combined:
        return {}
    return {"injectSteps": [{"systemMessage": {"systemMessage": combined}}]}


def translate_stop_result(result: GuardResult, *, continuation_active: bool = False) -> dict[str, Any]:
    if result.exec_error is not None:
        return _fail_closed_stop("execution failed", continuation_active=continuation_active)
    if result.timed_out:
        return _fail_closed_stop("timed out", continuation_active=continuation_active)
    if result.oversize:
        return _fail_closed_stop("output exceeded size limit", continuation_active=continuation_active)
    if result.returncode is None:
        return _fail_closed_stop("abnormal exit", continuation_active=continuation_active)
    if result.returncode < 0:
        return _fail_closed_stop("terminated by signal", continuation_active=continuation_active)

    stripped = result.stdout.strip()
    if result.returncode == 2:
        if continuation_active:
            return {}
        if stripped:
            try:
                parsed = bounded.loads(stripped)
            except (ValueError, UnicodeError):
                parsed = None
            if isinstance(parsed, dict):
                return {
                    "decision": "continue",
                    "reason": _extract_deny_reason(parsed, fallback=FIXED_STOP_BLOCK_REASON),
                }
        return {"decision": "continue", "reason": FIXED_STOP_BLOCK_REASON}

    if result.returncode != 0:
        return _fail_closed_stop("non-zero exit", continuation_active=continuation_active)

    if not stripped:
        return {}
    try:
        parsed = bounded.loads(stripped)
    except (ValueError, UnicodeError):
        return _fail_closed_stop("invalid JSON", continuation_active=continuation_active)
    if not isinstance(parsed, dict):
        return _fail_closed_stop("invalid JSON", continuation_active=continuation_active)
    if not parsed:
        return {}
    if not set(parsed.keys()) <= _STOP_TOP_KEYS:
        return _fail_closed_stop("unrecognized JSON", continuation_active=continuation_active)
    for str_key in ("decision", "reason", "systemMessage"):
        if str_key in parsed and not isinstance(parsed[str_key], str):
            return _fail_closed_stop("invalid JSON", continuation_active=continuation_active)
    decision = parsed.get("decision")
    if decision == "block":
        if continuation_active:
            return {}
        reason = _extract_deny_reason(parsed, fallback=FIXED_STOP_BLOCK_REASON)
        return {"decision": "continue", "reason": reason}
    if decision not in (None, "allow", "approve"):
        return _fail_closed_stop("unrecognized decision", continuation_active=continuation_active)
    return {}


def _requested_event(opts: list[str]) -> EventMode | None:
    """Return the sole unambiguous valid --event in opts, or None (fail-closed pre-tool bias) when ambiguous."""
    seen: set[EventMode] = set()
    for idx, tok in enumerate(opts):
        val: str | None = None
        if tok == "--event" and idx + 1 < len(opts):
            val = opts[idx + 1]
        elif tok.startswith("--event="):
            val = tok.split("=", 1)[1]
        if val == "pre-tool":
            seen.add("pre-tool")
        elif val == "session-start":
            seen.add("session-start")
        elif val == "stop":
            seen.add("stop")
    if len(seen) == 1:
        return next(iter(seen))
    return None


def _run_bounded_db[T](work: Callable[[], T], timeout: float) -> tuple[bool, T | None]:
    """Run denialbreaker I/O in a daemon thread capped by timeout so a stalled mount cannot hang the shim."""
    if timeout <= 0:
        return False, None
    box: list[tuple[T | None, BaseException | None]] = []

    def target() -> None:
        try:
            box.append((work(), None))
        except BaseException as exc:
            box.append((None, exc))

    worker = threading.Thread(target=target, daemon=True, name="safo-agy-db")
    worker.start()
    worker.join(max(0.0, timeout))
    if worker.is_alive() or not box:
        return False, None
    val, err = box[0]
    if err is not None:
        return False, None
    return True, val


def _db_budget(deadline: float) -> float:
    return min(denialbreaker.LOCK_SECONDS, max(0.0, deadline - time.monotonic()))


def _router_refusal(payload: dict[str, Any], env: Mapping[str, str]) -> str:
    # Classify exceptions inside the worker so they remain distinct from an expired deadline.
    try:
        from safo import router_guard

        reason = router_guard.admit(payload, env)
    except Exception:
        return "internal error"
    if type(reason) is str and (reason == "" or reason in _ROUTER_CODES):
        return reason
    return "internal error"


def main(
    argv: list[str] | None = None,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    env: Mapping[str, str] | None = None,
) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    in_stream = sys.stdin if stdin is None else stdin
    out_stream = sys.stdout if stdout is None else stdout
    err_stream = sys.stderr if stderr is None else stderr
    proc_env = os.environ if env is None else env

    try:
        options = parse_argv(raw_argv)
        if options.generate_config:
            cmd_dir = _verified_command_dir(options.command_dir)
            config = generate_config(cmd_dir, options.tools_dir, options.include_review_gate)
            emit_json(out_stream, config, pretty=True)
            return 0
    except CliError as err:
        if _is_config_generation_invocation(raw_argv):
            output.write(err_stream, f"safo-agy-hook: {err}")
            return 2
        opts_only = raw_argv[: raw_argv.index("--")] if "--" in raw_argv else raw_argv
        req_event = _requested_event(opts_only)
        if req_event == "session-start":
            emit_json(out_stream, _degraded_session_start("invalid hook arguments"))
        elif req_event == "stop":
            emit_json(out_stream, _fail_closed_stop("invalid hook arguments", continuation_active=False))
        else:
            emit_json(out_stream, _fail_closed_pre_tool("invalid hook arguments"))
        return 0

    event = options.event
    if event is None:
        emit_json(out_stream, _fail_closed_pre_tool("invalid hook arguments"))
        return 0

    continuation_active = False
    deadline = time.monotonic() + options.timeout
    try:
        raw_stdin = read_bounded_stdin(in_stream, deadline=deadline)
        try:
            payload = bounded.loads(raw_stdin)
        except (ValueError, UnicodeError) as err:
            raise PayloadError("malformed stdin JSON") from err
        if isinstance(payload, dict):
            continuation_active = payload.get("continuationActive") is True
        pool_guard = event == "pre-tool" and Path(options.guard_argv[0]).name == "safo-pool-guard"
        translated = translate_payload(event, payload, proc_env, pool_guard=pool_guard, deadline=deadline)
        db_folder = denialbreaker.state_folder(proc_env) if event == "pre-tool" else None
        db_cfg = denialbreaker.parse_config(proc_env) if event == "pre-tool" else None
        db_session: str | None = None
        db_verdict: denialbreaker.Verdict | None = None
        if event == "pre-tool" and db_cfg is not None:
            enforce = db_cfg.mode == "enforce"
            raw_sid = (
                translated.get("session_id")
                if isinstance(translated, dict)
                else antigravity.build(payload, proc_env).session_id
            )
            if not isinstance(raw_sid, str) or not raw_sid.strip():
                if enforce:
                    emit_json(
                        out_stream,
                        {
                            "decision": "deny",
                            "reason": sanitize_reason(
                                "[category=breaker-session-invalid] "
                                "Denial circuit breaker: missing or invalid session_id in enforce mode; call refused."
                            ),
                        },
                    )
                    return 0
            elif db_folder is None:
                if enforce:
                    emit_json(
                        out_stream,
                        {
                            "decision": "deny",
                            "reason": sanitize_reason(
                                "[category=breaker-state-unavailable] "
                                "Denial circuit breaker: state folder unavailable in enforce mode; call refused."
                            ),
                        },
                    )
                    return 0
            else:
                db_session = raw_sid
                folder_ref = db_folder
                session_ref = db_session
                cfg_ref = db_cfg

                def _check_db() -> denialbreaker.Verdict:
                    if enforce:
                        try:
                            guardlog.ensure_dir(folder_ref)
                        except (OSError, PermissionError, ValueError):
                            return denialbreaker.Verdict(False, False, diagnostic="state-unavailable")
                        if not os.access(folder_ref, os.W_OK | os.X_OK):
                            return denialbreaker.Verdict(False, False, diagnostic="state-unavailable")
                    return denialbreaker.check(folder_ref, session_ref, cfg_ref, now=time.time())

                done_db, checked_db = _run_bounded_db(_check_db, _db_budget(deadline))
                if not done_db or checked_db is None:
                    if enforce:
                        emit_json(
                            out_stream,
                            {
                                "decision": "deny",
                                "reason": sanitize_reason(
                                    "[category=breaker-check-timeout] "
                                    "Denial circuit breaker: state check timed out in enforce mode; call refused."
                                ),
                            },
                        )
                        return 0
                else:
                    db_verdict = checked_db
                    if (
                        db_verdict.refuse
                        or db_verdict.diagnostic == "state-corrupt"
                        or (enforce and db_verdict.diagnostic in ("session-invalid", "state-unavailable"))
                    ):
                        reason = denialbreaker.TRIP_MESSAGE
                        if db_verdict.diagnostic == "state-corrupt":
                            reason = f"{reason} (state-corrupt)"
                        elif enforce and db_verdict.diagnostic in ("session-invalid", "state-unavailable"):
                            reason = (
                                f"Denial circuit breaker: cannot verify state in enforce mode "
                                f"({db_verdict.diagnostic}); call refused."
                            )
                        code = db_verdict.diagnostic
                        if code not in ("state-corrupt", "session-invalid", "state-unavailable", "state-capacity"):
                            code = "tripped"
                        emit_json(out_stream, {"decision": "deny", "reason": f"[category=breaker-{code}] {reason}"})
                        return 0
                    if db_verdict.tripped:
                        diag_ref = db_verdict.diagnostic
                        _run_bounded_db(
                            lambda: denialbreaker.log_soak(
                                folder_ref,
                                session_ref,
                                "would-trip",
                                cfg_ref,
                                now=time.time(),
                                diagnostic=diag_ref,
                            ),
                            _db_budget(deadline),
                        )
        if translated is None:
            response: dict[str, Any] = {"decision": "allow"}
            if event == "pre-tool" and db_folder is not None and db_cfg is not None and db_session is not None:
                ro_folder, ro_session, ro_cfg = db_folder, db_session, db_cfg
                _run_bounded_db(
                    lambda: denialbreaker.record(ro_folder, ro_session, "allow", ro_cfg, now=time.time(), own=False),
                    _db_budget(deadline),
                )
        else:
            guard_argv = _validate_guard_argv(event, options.guard_argv, proc_env)
            guard_stdin = json.dumps(translated, ensure_ascii=True).encode("utf-8")
            remaining = deadline - time.monotonic()
            guard_env: dict[str, str] = dict(proc_env)
            # Pass client identity only on verified guard command lines, never in the environment or JSON.
            guard_env.pop(HOST_CLIENT_ENV, None)
            requested_name = Path(options.guard_argv[0]).name
            guard_timeout = remaining
            if event == "pre-tool":
                if (
                    pool_guard
                    or (needs_host_client(payload) and requested_name in ("safo-guard", "agent-dispatch-guard"))
                ) and Path(guard_argv[0]).name == requested_name:
                    guard_argv = (*guard_argv, "--host-client", "antigravity-cli")
                clamped_timeout = min(MAX_GUARD_TIMEOUT_ENV, max(MIN_GUARD_TIMEOUT_ENV, int(options.timeout)))
                guard_env[GUARD_TIMEOUT_ENV] = str(clamped_timeout)
                if db_cfg is not None and requested_name != "safo-guard":
                    # Reserve post-guard budget so denialbreaker.record has time even when run_guard nears deadline.
                    reserve = min(denialbreaker.LOCK_SECONDS, 1.0, max(0.0, remaining * 0.5))
                    guard_timeout = max(0.0, remaining - reserve)
            result = run_guard(guard_argv, guard_stdin, guard_timeout, env=guard_env)

            if event == "pre-tool":
                response = translate_pre_tool_result(result, silent_allow=options.silent_allow)
                if (
                    requested_name == "safo-guard"
                    and translated.get("tool_name") in ("Agent", "SwarmModel", "run_workflow")
                    and response.get("decision") == "allow"
                ):
                    checked, refusal = _run_bounded_db(
                        lambda: _router_refusal(payload, proc_env), deadline - time.monotonic()
                    )
                    if not checked or refusal:
                        response = _fail_closed_pre_tool(refusal or "dispatch routing state unavailable")
                if (
                    db_folder is not None
                    and db_cfg is not None
                    and db_session is not None
                    and requested_name != "safo-guard"
                ):
                    rec_folder, rec_session, rec_cfg = db_folder, db_session, db_cfg
                    if response.get("decision") == "deny" and not str(response.get("reason", "")).startswith(
                        "safo-agy-hook fail-closed:"
                    ):
                        rec_done, rec_diag = _run_bounded_db(
                            lambda: denialbreaker.record(
                                rec_folder, rec_session, "deny", rec_cfg, now=time.time(), own=False
                            ),
                            _db_budget(deadline),
                        )
                        if rec_cfg.mode == "enforce" and (not rec_done or rec_diag != ""):
                            fail_diag = _record_failure(rec_diag if rec_done else None)
                            trip_persisted = fail_diag in ("state-corrupt", "session-invalid")
                            if not trip_persisted:
                                trip_done, trip_ok = _run_bounded_db(
                                    lambda: denialbreaker.trip_fail_closed(rec_folder, rec_session),
                                    min(denialbreaker.LOCK_SECONDS, 0.25),
                                )
                                trip_persisted = bool(trip_done and trip_ok)
                            if trip_persisted:
                                note = (
                                    f"Denial circuit breaker: failed to persist denial in enforce mode ({fail_diag}); "
                                    "session tripped fail-closed."
                                )
                            else:
                                note = (
                                    f"Denial circuit breaker: failed to persist denial in enforce mode ({fail_diag}); "
                                    "fail-closed trip could not be persisted."
                                )
                            response["reason"] = f"[category=breaker-deny-{fail_diag}] {note}"
                    elif response.get("decision") == "allow":
                        rec_done, rec_diag = _run_bounded_db(
                            lambda: denialbreaker.record(
                                rec_folder, rec_session, "allow", rec_cfg, now=time.time(), own=False
                            ),
                            _db_budget(deadline),
                        )
                        if rec_cfg.mode == "enforce" and (not rec_done or rec_diag != ""):
                            fail_diag = _record_failure(rec_diag if rec_done else None)
                            if fail_diag not in ("state-corrupt", "session-invalid"):
                                _run_bounded_db(
                                    lambda: denialbreaker.trip_fail_closed(rec_folder, rec_session),
                                    min(denialbreaker.LOCK_SECONDS, 0.25),
                                )
                            response = {
                                "decision": "deny",
                                "reason": sanitize_reason(
                                    f"[category=breaker-allow-{fail_diag}] Denial circuit breaker: "
                                    "failed to persist allow state in enforce mode "
                                    f"({fail_diag}); call refused."
                                ),
                            }
            elif event == "session-start":
                response = translate_session_start_result(result)
                if requested_name == "safo" and "agent_id" not in translated:

                    def lead_hint() -> str:
                        from safo.lead_advice import advise_lead

                        return advise_lead(
                            translated.get("session_id", ""),
                            proc_env.get("SAFO_TASK_CLASS", ""),
                            model=payload.get("modelName", ""),
                            env=proc_env,
                        )

                    _, hint = _run_bounded_db(lead_hint, min(0.5, deadline - time.monotonic()))
                    if hint:
                        response.setdefault("injectSteps", []).append({"systemMessage": {"systemMessage": hint}})
            else:
                response = translate_stop_result(result, continuation_active=continuation_active)
                if (
                    requested_name == "safo"
                    and not response
                    and not continuation_active
                    and payload.get("fullyIdle") is True
                    and translated.get("session_id")
                    and validated(payload.get("conversationId"), SESSION_ID)
                ):

                    def release_slot() -> str:
                        from safo import router_activity, router_guard, router_telemetry

                        session = translated["session_id"]
                        if payload["conversationId"] == session:
                            router_activity.release_session(session)
                        elif router_guard.third_party(str(payload.get("modelName", ""))):
                            router_activity.release_child(session, payload["conversationId"])
                        if session != payload["conversationId"] and not payload.get("error"):
                            router_telemetry.complete(session, payload["conversationId"], payload.get("modelName", ""))
                        return ""

                    _run_bounded_db(release_slot, min(0.5, deadline - time.monotonic()))
        if (
            event == "pre-tool"
            and db_verdict is not None
            and db_verdict.tripped
            and not db_verdict.refuse
            and denialbreaker.explicit_mode(proc_env) == "report"
            and response.get("decision") == "allow"
        ):
            soak_notice = "denial-breaker (report): session would trip; no tool call refused"
            existing = response.get("reason")
            response["reason"] = sanitize_reason(f"{existing} {soak_notice}" if existing else soak_notice)
    except PayloadError as err:
        if event == "pre-tool":
            response = _fail_closed_pre_tool(str(err))
        elif event == "session-start":
            response = _degraded_session_start(str(err))
        else:
            response = _fail_closed_stop(str(err), continuation_active=continuation_active)
    except Exception:
        if event == "pre-tool":
            response = _fail_closed_pre_tool("internal error")
        elif event == "session-start":
            response = _degraded_session_start("internal error")
        else:
            response = _fail_closed_stop("internal error", continuation_active=continuation_active)

    # Only identify the configured executable, never a resolved path or an
    # arbitrary basename supplied to the CLI. Leave policy messages alone.
    failure_reason = response.get("reason")
    if isinstance(failure_reason, str) and failure_reason.startswith("safo-agy-hook fail-closed:"):
        name = Path(options.guard_argv[0]).name
        if (name, *options.guard_argv[1:]) in _GUARD_COMMANDS[event]:
            response["reason"] = sanitize_reason(f"{failure_reason} [guard={name}]")
    emit_json(out_stream, response)
    return 0


def run() -> None:
    raise SystemExit(main())


if __name__ == "__main__":
    run()
