# SPDX-License-Identifier: Apache-2.0
"""Unattended/non-interactive ask-gate preflight and bounded prompt reader (#1192, #1017).

Fail closed on every interactive approval boundary when execution is unattended or lacks an interactive
terminal, emitting a structured handoff naming the blocked action and exact owner approval command
without ever leaking credentials or environment values. Interactive prompts enforce a bounded timeout
and deny cleanly on expiry.
"""

from __future__ import annotations

import contextlib
import io
import math
import os
import selectors
import stat
import sys
import time
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from safo.errors import ConfigError

DEFAULT_PROMPT_TIMEOUT_SECONDS = 60.0
MIN_PROMPT_TIMEOUT_SECONDS = 0.05
MAX_PROMPT_TIMEOUT_SECONDS = 300.0
MAX_PROMPT_LINE_BYTES = 4096
MAX_FIELD_CHARS = 240
MAX_COMMAND_CHARS = 1024

UNATTENDED_ENV_VARS: tuple[str, ...] = (
    "SAFO_NONINTERACTIVE",
    "SAFO_UNATTENDED",
    "SAFO_GOAL_UNATTENDED",
    "NONINTERACTIVE",
    "CI",
)
FALSY_ENV_VALUES: frozenset[str] = frozenset({"", "0", "false", "no", "off"})


def _clean_field(value: str, limit: int = MAX_FIELD_CHARS) -> str:
    """Single-line, control-character-free, bounded field safe for terminal and JSON handoffs."""
    if not isinstance(value, str):
        return ""
    chars: list[str] = []
    for ch in value:
        code = ord(ch)
        if ch in ("\r", "\n", "\t"):
            chars.append(" ")
        elif code < 32 or code == 127 or unicodedata.category(ch) in ("Cc", "Cf", "Cs"):
            continue
        else:
            chars.append(ch)
    cleaned = " ".join("".join(chars).split())
    if len(cleaned) > limit:
        return cleaned[: limit - 3].rstrip() + "..."
    return cleaned


@dataclass(frozen=True)
class UnattendedState:
    unattended: bool
    reason: str
    source: str


@dataclass(frozen=True)
class HandoffNotice:
    action: str
    owner_command: str
    reason: str
    source: str

    def sanitized(self) -> HandoffNotice:
        return HandoffNotice(
            action=_clean_field(self.action, 120) or "owner approval",
            owner_command=_clean_field(self.owner_command, MAX_COMMAND_CHARS),
            reason=_clean_field(self.reason, 160) or "non-interactive execution",
            source=_clean_field(self.source, 64) or "unattended",
        )

    def format_lines(self) -> tuple[str, ...]:
        clean = self.sanitized()
        lines = [f"ASK_GATE_HANDOFF: action={clean.action} reason={clean.reason} source={clean.source}"]
        if clean.owner_command:
            lines.append(f"OWNER_APPROVAL_REQUIRED: {clean.owner_command}")
        return tuple(lines)

    def format_text(self) -> str:
        return "; ".join(self.format_lines())

    def to_dict(self) -> dict[str, str]:
        clean = self.sanitized()
        return {
            "action": clean.action,
            "owner_command": clean.owner_command,
            "reason": clean.reason,
            "source": clean.source,
        }


class AskGateHandoffError(ConfigError):
    """Fail-closed refusal when an interactive ask gate is hit in an unattended or non-TTY session."""

    def __init__(self, notice: HandoffNotice) -> None:
        self.notice = notice.sanitized()
        super().__init__(self.notice.format_text())


class PromptTimeoutError(ConfigError):
    """Fail-closed denial when an interactive owner prompt expires without an answer."""

    def __init__(self, action: str, timeout: float, owner_command: str = "") -> None:
        clean_action = _clean_field(action, 120) or "owner approval"
        clean_cmd = _clean_field(owner_command, MAX_COMMAND_CHARS)
        detail = f"ASK_GATE_TIMEOUT: action={clean_action} timed out after {timeout:g}s (denied fail-closed)"
        if clean_cmd:
            detail = f"{detail}; OWNER_APPROVAL_REQUIRED: {clean_cmd}"
        super().__init__(detail)


def terminal_available() -> bool:
    """True only when the process has an openable controlling terminal (/dev/tty)."""
    try:
        fd = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY | os.O_CLOEXEC)
        try:
            return os.isatty(fd)
        finally:
            os.close(fd)
    except OSError:
        return False


def stream_is_tty(stream: object) -> bool:
    """True only when `stream` reports a live TTY."""
    check = getattr(stream, "isatty", None)
    if not callable(check):
        return False
    try:
        return bool(check())
    except (OSError, ValueError):
        return False


def env_unattended(env: Mapping[str, str] | None) -> tuple[str, str] | None:
    """Return `(var_name, reason)` when any unattended/non-interactive environment marker is active.

    Never includes the variable's raw value in the returned reason. Unrecognized non-empty values on
    unattended markers fail closed as unattended.
    """
    if not env:
        return None
    for name in UNATTENDED_ENV_VARS:
        if name not in env:
            continue
        raw = env.get(name)
        if not isinstance(raw, str):
            return name, f"{name} is set"
        normalized = raw.strip().lower()
        if normalized not in FALSY_ENV_VALUES:
            return name, f"{name} is set"
    frontend = env.get("DEBIAN_FRONTEND")
    if isinstance(frontend, str) and frontend.strip().lower() == "noninteractive":
        return "DEBIAN_FRONTEND", "DEBIAN_FRONTEND=noninteractive is set"
    return None


def prompt_timeout(env: Mapping[str, str] | None = None, *, default: float = DEFAULT_PROMPT_TIMEOUT_SECONDS) -> float:
    """Resolve a bounded interactive prompt timeout from SAFO_PROMPT_TIMEOUT or `default`."""
    raw = env.get("SAFO_PROMPT_TIMEOUT") if env else None
    if raw is None or not str(raw).strip():
        return min(MAX_PROMPT_TIMEOUT_SECONDS, max(MIN_PROMPT_TIMEOUT_SECONDS, float(default)))
    try:
        value = float(str(raw).strip())
    except (TypeError, ValueError):
        raise ConfigError("SAFO_PROMPT_TIMEOUT must be a finite positive number of seconds") from None
    if not math.isfinite(value) or value < MIN_PROMPT_TIMEOUT_SECONDS or value > MAX_PROMPT_TIMEOUT_SECONDS:
        raise ConfigError(
            f"SAFO_PROMPT_TIMEOUT must be between {MIN_PROMPT_TIMEOUT_SECONDS:g} "
            f"and {MAX_PROMPT_TIMEOUT_SECONDS:g} seconds"
        )
    return value


def detect_unattended(
    env: Mapping[str, str] | None,
    *,
    non_interactive: bool = False,
    stdin: object = None,
    stdout: object = None,
    check_streams: bool = True,
    require_controlling_tty: bool = False,
    terminal_check: Callable[[], bool] | None = None,
) -> UnattendedState:
    """Determine whether execution is unattended/non-interactive (fail-closed)."""
    if non_interactive:
        return UnattendedState(True, "explicit --non-interactive flag", "flag")
    marker = env_unattended(env)
    if marker is not None:
        var_name, reason = marker
        return UnattendedState(True, reason, f"env:{var_name}")
    if check_streams:
        in_stream = sys.stdin if stdin is None else stdin
        out_stream = sys.stdout if stdout is None else stdout
        if not stream_is_tty(in_stream) or not stream_is_tty(out_stream):
            return UnattendedState(True, "no real terminal on stdin/stdout", "no-tty")
    if require_controlling_tty:
        checker = terminal_available if terminal_check is None else terminal_check
        try:
            has_tty = bool(checker())
        except OSError:
            has_tty = False
        if not has_tty:
            return UnattendedState(True, "no real terminal (/dev/tty) available", "no-controlling-tty")
    return UnattendedState(False, "", "interactive")


def require_interactive(
    env: Mapping[str, str] | None,
    *,
    action: str,
    owner_command: str,
    non_interactive: bool = False,
    stdin: object = None,
    stdout: object = None,
    check_streams: bool = True,
    require_controlling_tty: bool = False,
    terminal_check: Callable[[], bool] | None = None,
) -> None:
    """Fail fast with `AskGateHandoffError` whenever an interactive ask gate cannot prompt a live owner."""
    state = detect_unattended(
        env,
        non_interactive=non_interactive,
        stdin=stdin,
        stdout=stdout,
        check_streams=check_streams,
        require_controlling_tty=require_controlling_tty,
        terminal_check=terminal_check,
    )
    if state.unattended:
        raise AskGateHandoffError(
            HandoffNotice(
                action=action,
                owner_command=owner_command,
                reason=state.reason,
                source=state.source,
            )
        )


def _read_stream_line(stream: Any, max_bytes: int) -> str:
    try:
        line = stream.readline(max_bytes + 1)
    except TypeError:
        line = stream.readline()
    if not isinstance(line, str):
        return ""
    if len(line.encode("utf-8")) > max_bytes:
        raise ConfigError("interactive prompt line exceeded maximum length")
    return line


def _read_buffered_text_fd(
    stream: Any,
    fd: int,
    *,
    limit: float,
    max_bytes: int,
    action: str,
    owner_command: str,
    clock: Callable[[], float],
) -> str:
    """Read one bounded line from a buffered TextIOBase backed by `fd`, draining buffered text before polling `fd`."""
    deadline = clock() + limit
    prev_blocking = os.get_blocking(fd)
    selector = selectors.PollSelector()
    chunks: list[str] = []
    total_bytes = 0
    try:
        os.set_blocking(fd, False)
        selector.register(fd, selectors.EVENT_READ)
        while True:
            piece = stream.readline(max_bytes + 1 - total_bytes)
            if isinstance(piece, str) and piece:
                chunks.append(piece)
                total_bytes += len(piece.encode("utf-8"))
                if total_bytes > max_bytes:
                    raise ConfigError("interactive prompt line exceeded maximum length")
                if piece.endswith("\n"):
                    return "".join(chunks)
                continue

            remaining = deadline - clock()
            if remaining <= 0:
                raise PromptTimeoutError(action, limit, owner_command)
            events = selector.select(timeout=remaining)
            if not events:
                if clock() >= deadline:
                    raise PromptTimeoutError(action, limit, owner_command)
                continue

            piece = stream.readline(max_bytes + 1 - total_bytes)
            if isinstance(piece, str) and piece:
                chunks.append(piece)
                total_bytes += len(piece.encode("utf-8"))
                if total_bytes > max_bytes:
                    raise ConfigError("interactive prompt line exceeded maximum length")
                if piece.endswith("\n"):
                    return "".join(chunks)
            else:
                return "".join(chunks)
    finally:
        selector.close()
        with contextlib.suppress(OSError):
            os.set_blocking(fd, prev_blocking)


def read_line_bounded(
    stream: Any,
    *,
    timeout: float | None = None,
    env: Mapping[str, str] | None = None,
    max_bytes: int = MAX_PROMPT_LINE_BYTES,
    action: str = "interactive prompt",
    owner_command: str = "",
    clock: Callable[[], float] = time.monotonic,
) -> str:
    """Read one line from an interactive stream with a bounded timeout; denies cleanly on timeout or unattended env."""
    marker = env_unattended(env)
    if marker is not None:
        var_name, reason = marker
        raise AskGateHandoffError(
            HandoffNotice(
                action=action,
                owner_command=owner_command,
                reason=reason,
                source=f"env:{var_name}",
            )
        )
    limit = prompt_timeout(env) if timeout is None else float(timeout)
    if not math.isfinite(limit) or limit < MIN_PROMPT_TIMEOUT_SECONDS or limit > MAX_PROMPT_TIMEOUT_SECONDS:
        raise ConfigError(
            f"prompt timeout must be between {MIN_PROMPT_TIMEOUT_SECONDS:g} and {MAX_PROMPT_TIMEOUT_SECONDS:g} seconds"
        )
    if max_bytes <= 0 or max_bytes > 65_536:
        raise ConfigError("invalid prompt read bound")

    fd: int | None = None
    try:
        raw_fd = stream.fileno()
        if isinstance(raw_fd, int) and raw_fd >= 0:
            fd = raw_fd
    except (AttributeError, OSError, io.UnsupportedOperation, ValueError):
        fd = None

    if fd is None:
        return _read_stream_line(stream, max_bytes)

    try:
        mode = os.fstat(fd).st_mode
    except OSError:
        return ""

    if stat.S_ISREG(mode):
        return _read_stream_line(stream, max_bytes)

    if isinstance(stream, io.TextIOBase) and getattr(stream, "buffer", None) is not None:
        return _read_buffered_text_fd(
            stream,
            fd,
            limit=limit,
            max_bytes=max_bytes,
            action=action,
            owner_command=owner_command,
            clock=clock,
        )

    deadline = clock() + limit
    buf = bytearray()
    selector = selectors.PollSelector()
    try:
        selector.register(fd, selectors.EVENT_READ)
        while len(buf) <= max_bytes:
            remaining = deadline - clock()
            if remaining <= 0:
                raise PromptTimeoutError(action, limit, owner_command)
            events = selector.select(timeout=remaining)
            if not events:
                if clock() >= deadline:
                    raise PromptTimeoutError(action, limit, owner_command)
                continue
            try:
                chunk = os.read(fd, 1)
            except BlockingIOError:
                continue
            except OSError:
                break
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > max_bytes:
                raise ConfigError("interactive prompt line exceeded maximum length")
            if chunk == b"\n":
                break
    finally:
        selector.close()

    return bytes(buf).decode("utf-8", errors="replace")
