# SPDX-License-Identifier: Apache-2.0
"""Fail-closed Antigravity CLI hook shim for Claude-protocol SAFO guards.

Antigravity user and workspace hooks fail OPEN on non-zero exit codes (including exit 2), timeouts, crashes,
and unrecognized protojson keys. This shim always exits 0 in hook mode and translates inner guard outcomes into
valid Antigravity 1.5.31 protojson (`{"decision": "deny", "reason": "..."}` on any pre-tool failure).
"""

from __future__ import annotations

import contextlib
import io
import json
import math
import os
import selectors
import shlex
import signal
import stat
import subprocess
import sys
import time
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, TextIO

from safo import bounded, output
from safo.envelope import SESSION_ID, validated
from safo.envelope_adapters import antigravity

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
MIN_GUARD_TIMEOUT_ENV = 1
MAX_GUARD_TIMEOUT_ENV = 60
MAX_REASON_CHARS = 500
MAX_INJECT_CHARS = 4_000
BG_WAIT_MS_THRESHOLD = 500
FIXED_DENY_REASON = "safo-agy-hook: denied by guard"
FIXED_STOP_BLOCK_REASON = "safo-agy-hook: stop blocked by guard"

_LINE_BREAKS = frozenset({"\r", "\n", "\t", "\u2028", "\u2029"})
_PRE_TOOL_TOP_KEYS = frozenset({"hookSpecificOutput", "systemMessage", "decision", "reason"})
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


def _fail_closed_pre_tool(reason: str) -> dict[str, Any]:
    return {"decision": "deny", "reason": sanitize_reason(f"safo-agy-hook fail-closed: {reason}")}


def _degraded_session_start(reason: str) -> dict[str, Any]:
    msg = sanitize_reason(f"safo-agy-hook degraded: {reason}")
    return {"injectSteps": [{"systemMessage": {"systemMessage": msg}}]}


def _fail_closed_stop(category: str, *, continuation_active: bool) -> dict[str, Any]:
    if continuation_active:
        return {}
    reason = sanitize_reason(f"safo-agy-hook fail-closed: stop guard failed ({category})")
    return {"decision": "continue", "reason": reason}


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
    command_dir: str | None = None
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
        elif tok == "--command-dir":
            if i + 1 >= len(opts):
                raise CliError("missing --command-dir value")
            command_dir = opts[i + 1]
            i += 2
        elif tok.startswith("--command-dir="):
            command_dir = tok.split("=", 1)[1]
            i += 1
        else:
            raise CliError("unknown option")

    if generate_config:
        if has_sep or event is not None or silent_allow or timeout_set or guard_argv:
            raise CliError("--generate-config cannot be combined with hook options")
        if command_dir is not None and (
            not command_dir or any(unicodedata.category(ch).startswith("C") for ch in command_dir)
        ):
            raise CliError("invalid --command-dir")
        return CliOptions(
            generate_config=True,
            command_dir=command_dir,
            event=None,
            timeout=timeout,
            silent_allow=False,
            guard_argv=(),
        )

    if event is None:
        raise CliError("missing --event")
    if not guard_argv or not guard_argv[0] or any("\x00" in arg for arg in guard_argv):
        raise CliError("missing or invalid guard command")
    return CliOptions(
        generate_config=False,
        command_dir=command_dir,
        event=event,
        timeout=timeout,
        silent_allow=silent_allow,
        guard_argv=guard_argv,
    )


def _cmd_path(name: str, command_dir: str | None) -> str:
    if command_dir is None:
        return name
    full = str(Path(command_dir) / name)
    return shlex.quote(full)


def generate_config(command_dir: str | None = None) -> dict[str, Any]:
    """Build a `.agents/hooks.json` template matching Antigravity 1.5.31 schema."""
    shim = _cmd_path("safo-agy-hook", command_dir)
    safo_bin = _cmd_path("safo", command_dir)
    guard_bin = _cmd_path("safo-guard", command_dir)
    rmguard_bin = _cmd_path("safo-rmguard", command_dir)
    detachguard_bin = _cmd_path("safo-detachguard", command_dir)
    merge_hint_bin = _cmd_path("safo-merge-hint", command_dir)
    pool_guard_bin = _cmd_path("safo-pool-guard", command_dir)
    idle_check_bin = _cmd_path("safo-idle-check", command_dir)

    return {
        "safo": {
            "SessionStart": [
                {
                    "type": "command",
                    "command": f"{shim} --event session-start --timeout 10 -- {safo_bin} hooks probe",
                    "timeout": 15,
                }
            ],
            "PreToolUse": [
                {
                    "matcher": ".*",
                    "hooks": [
                        {
                            "type": "command",
                            "command": f"{shim} --event pre-tool --timeout 20 --silent-allow -- {guard_bin}",
                            "timeout": 25,
                        }
                    ],
                },
                {
                    "matcher": "invoke_subagent|run_command",
                    "hooks": [
                        {
                            "type": "command",
                            "command": f"{shim} --event pre-tool --timeout 10 --silent-allow -- {pool_guard_bin}",
                            "timeout": 15,
                        }
                    ],
                },
                {
                    "matcher": "run_command",
                    "hooks": [
                        {
                            "type": "command",
                            "command": f"{shim} --event pre-tool --timeout 10 --silent-allow -- {rmguard_bin}",
                            "timeout": 15,
                        },
                        {
                            "type": "command",
                            "command": f"{shim} --event pre-tool --timeout 10 --silent-allow -- {detachguard_bin}",
                            "timeout": 15,
                        },
                        {
                            "type": "command",
                            "command": f"{shim} --event pre-tool --timeout 10 --silent-allow -- {merge_hint_bin}",
                            "timeout": 15,
                        },
                    ],
                },
            ],
            "Stop": [
                {
                    "type": "command",
                    "command": f"{shim} --event stop --timeout 10 -- {idle_check_bin}",
                    "timeout": 15,
                }
            ],
        }
    }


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


def translate_payload(event: EventMode, payload: dict[str, Any], env: Mapping[str, str]) -> dict[str, Any] | None:
    """Translate an Antigravity stdin event into a Claude-compatible SAFO guard stdin event.

    Returns None for allowlisted read-only PreToolUse tools (allowed immediately without invoking the inner guard).
    Raises PayloadError for malformed events, ambiguous multi-path writes, or unmapped PreToolUse tools.
    """
    if not isinstance(payload, dict):
        raise PayloadError("stdin is not a JSON object")
    expected_name = EXPECTED_HOOK_EVENT[event]
    if payload.get("hookEventName") != expected_name:
        raise PayloadError("unexpected hookEventName")

    envelope = antigravity.build(payload, env)
    act = antigravity.action(payload)

    translated: dict[str, Any] = {"hook_event_name": expected_name}
    if envelope.session_id is not None:
        translated["session_id"] = envelope.session_id
    if act.cwd is not None:
        translated["cwd"] = act.cwd
    if envelope.role in ("worker", "reviewer"):
        conv_id = validated(payload.get("conversationId"), SESSION_ID)
        translated["agent_id"] = envelope.run_id or conv_id or envelope.role

    if event == "session-start":
        return translated

    if event == "stop":
        if act.transcript_ref is not None:
            translated["transcript_path"] = act.transcript_ref
        translated["stop_hook_active"] = payload.get("continuationActive") is True
        return translated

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
    if act.kind == "unknown":
        raise PayloadError("unmapped tool")
    if act.kind == "shell":
        if act.command is None:
            raise PayloadError("missing CommandLine")
        translated["tool_name"] = "Bash"
        translated["tool_input"] = {
            "command": act.command,
            "run_in_background": _is_background_run_command(args),
        }
    elif act.kind == "dispatch":
        translated["host"] = "antigravity"
        translated["tool_name"] = "Agent"
        translated["tool_input"] = {
            "prompt": act.dispatch_prompt,
            "model": act.dispatch_model,
            "subagent_type": act.dispatch_agent_type,
        }
    elif act.kind == "file_write":
        unique_paths = set(act.paths)
        if len(unique_paths) != 1 or not act.paths[0]:
            raise PayloadError("ambiguous write target paths")
        translated["tool_name"] = "Write"
        translated["tool_input"] = {"file_path": act.paths[0]}
    else:
        raise PayloadError("unmapped tool")

    return translated


def run_guard(
    argv: tuple[str, ...],
    stdin_bytes: bytes,
    timeout: float,
    env: Mapping[str, str] | None = None,
) -> GuardResult:
    """Run the inner guard with non-blocking selector I/O, bounded streams, and process-group SIGKILL cleanup."""
    if timeout <= 0:
        return GuardResult(returncode=None, stdout=b"", stderr=b"", timed_out=True)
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

    deadline = time.monotonic() + timeout
    timed_out = False
    oversize = False
    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    stdout_len = 0
    stderr_len = 0
    stdin_view = memoryview(stdin_bytes)
    stdin_offset = 0

    selector = selectors.DefaultSelector()
    try:
        if proc.stdin is None or proc.stdout is None or proc.stderr is None:
            return GuardResult(returncode=None, stdout=b"", stderr=b"", exec_error="guard pipes unavailable")
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            os.set_blocking(pipe.fileno(), False)

        if stdin_bytes:
            selector.register(proc.stdin, selectors.EVENT_WRITE, data="stdin")
        else:
            with contextlib.suppress(OSError):
                proc.stdin.close()

        selector.register(proc.stdout, selectors.EVENT_READ, data="stdout")
        selector.register(proc.stderr, selectors.EVENT_READ, data="stderr")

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
                        with contextlib.suppress(OSError):
                            proc.stdin.close()
                        continue
                    stdin_offset += written
                    if stdin_offset >= len(stdin_bytes):
                        selector.unregister(key.fileobj)
                        with contextlib.suppress(OSError):
                            proc.stdin.close()
                elif tag == "stdout":
                    try:
                        chunk = os.read(key.fd, 65_536)
                    except BlockingIOError:
                        continue
                    except OSError:
                        selector.unregister(key.fileobj)
                        with contextlib.suppress(OSError):
                            proc.stdout.close()
                        continue
                    if not chunk:
                        selector.unregister(key.fileobj)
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
                        with contextlib.suppress(OSError):
                            proc.stderr.close()
                        continue
                    if not chunk:
                        selector.unregister(key.fileobj)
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

        if not timed_out and not oversize:
            remaining = max(0.0, deadline - time.monotonic())
            try:
                proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                timed_out = True
    finally:
        with contextlib.suppress(Exception):
            selector.close()
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                with contextlib.suppress(OSError):
                    stream.close()
        if timed_out or oversize or proc.poll() is None:
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                os.killpg(proc.pid, signal.SIGKILL)
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                proc.kill()
            with contextlib.suppress(Exception):
                proc.wait(timeout=2.0)

    return GuardResult(
        returncode=None if (timed_out or oversize) else proc.returncode,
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
        return _fail_closed_pre_tool(result.exec_error)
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

    if perm_decision == "deny" or top_decision == "block":
        return {"decision": "deny", "reason": _extract_deny_reason(parsed)}

    if perm_decision not in (None, "allow"):
        return _fail_closed_pre_tool("unrecognized guard decision")
    if top_decision not in (None, "allow", "approve"):
        return _fail_closed_pre_tool("unrecognized guard decision")

    has_signal = (
        perm_decision == "allow"
        or top_decision in ("allow", "approve")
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
        return _degraded_session_start(result.exec_error)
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

    if options.generate_config:
        emit_json(out_stream, generate_config(options.command_dir), pretty=True)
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
        translated = translate_payload(event, payload, proc_env)
        if translated is None:
            response: dict[str, Any] = {"decision": "allow"}
        else:
            guard_stdin = json.dumps(translated, ensure_ascii=True).encode("utf-8")
            remaining = deadline - time.monotonic()
            guard_env: Mapping[str, str] = proc_env
            if event == "pre-tool":
                clamped_timeout = min(MAX_GUARD_TIMEOUT_ENV, max(MIN_GUARD_TIMEOUT_ENV, int(options.timeout)))
                guard_env = {**proc_env, GUARD_TIMEOUT_ENV: str(clamped_timeout)}
            result = run_guard(options.guard_argv, guard_stdin, remaining, env=guard_env)

            if event == "pre-tool":
                response = translate_pre_tool_result(result, silent_allow=options.silent_allow)
            elif event == "session-start":
                response = translate_session_start_result(result)
            else:
                response = translate_stop_result(result, continuation_active=continuation_active)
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

    emit_json(out_stream, response)
    return 0


def run() -> None:
    raise SystemExit(main())


if __name__ == "__main__":
    run()
