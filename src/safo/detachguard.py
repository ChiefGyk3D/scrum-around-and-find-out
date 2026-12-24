# SPDX-License-Identifier: Apache-2.0
"""Fail-open guard for detached long jobs. Command text is never executed."""

from __future__ import annotations

import contextlib
import json
import os
import re
import stat
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from safo import bounded

CONFIG_CAP = 1_048_576  # matches idlecheck.INPUT_CAP without importing the board reconciler

MAX_COMMAND = 65536
MAX_DEPTH = 16
MAX_WORDS = 128
MAX_WORD_LENGTH = 128
MAX_WORK = 32768
MAX_TOKENS = 4096
MESSAGE = (
    "A detached job never wakes the lead. Relaunch it as a Bash call with "
    "run_in_background true whose command is itself the job."
)
LONG_JOBS = frozenset(
    {
        "tick-wake",
        "wait-any",
        "chain.sh",
        "safo-ship",
        "safo-codex-run",
        "daybreak-run",
        "gate-wt",
        "gate-shit",
        "pytest",
        "ruff",
        "mypy",
        "codex exec",
    }
)


def arithmetic_end(
    command: str, start: int, level: int, state: dict[str, Any], visit: Callable[[str, int], None] | None = None
) -> int:
    """Skip a balanced arithmetic expansion without interpreting its operators."""
    charge(state, 3)
    depth = 2
    i = start + 3
    quote = ""
    while i < len(command):
        c = command[i]
        charge(state, 1)
        if c == "\\" and quote != "'":
            charge(state, min(1, len(command) - i - 1))
            i += 2
            continue
        if quote != "'" and command.startswith("$((", i):
            if level + 1 > MAX_DEPTH:
                raise ScanBudgetError
            state["work"] -= 1
            i = arithmetic_end(command, i, level + 1, state, visit)
            continue
        if quote != "'" and (command.startswith("$(", i) or c == "`"):
            state["work"] -= 1
            body, i = substitution(command, i, level + 1, state)
            if visit is not None:
                visit(body, level + 1)
            continue
        if c in "'\"":
            if not quote:
                quote = c
            elif quote == c:
                quote = ""
        elif not quote:
            if c == "(":
                depth += 1
                if depth + level - 2 > MAX_DEPTH:
                    raise ScanBudgetError
            elif c == ")":
                depth -= 1
                if not depth:
                    return i + 1
        i += 1
    raise ValueError("arithmetic")


def substitution(command: str, start: int, level: int, state: dict[str, Any]) -> tuple[str, int]:
    """Extract a shell substitution, respecting nested quotes and substitutions."""
    if level > MAX_DEPTH:
        raise ValueError("depth")
    backtick = command[start] == "`"
    i = start + (1 if backtick else 2)
    charge(state, i - start)
    begin = i
    quote = ""
    parens = 0
    pending: list[tuple[str, bool]] = []
    while i < len(command):
        c = command[i]
        charge(state, 1)
        if not quote and command.startswith("<<<", i):
            charge(state, 2)
            i += 3
            continue
        if not quote and command.startswith("<<", i):
            charge(state, 1)
            i += 2
            strip = i < len(command) and command[i] == "-"
            i += int(strip)
            charge(state, int(strip))
            while i < len(command) and command[i] in " \t":
                charge(state, 1)
                i += 1
            delim: list[str] = []
            q = ""
            while i < len(command) and (q or command[i] not in " \t\r\n;|&<>()"):
                x = command[i]
                charge(state, 1)
                if x in "'\"":
                    if not q:
                        q = x
                    elif q == x:
                        q = ""
                    else:
                        delim.append(x)
                elif x == "\\" and q != "'":
                    i += 1
                    if i >= len(command):
                        raise ValueError("heredoc")
                    charge(state, 1)
                    delim.append(command[i])
                else:
                    delim.append(x)
                i += 1
            if q or not delim:
                raise ValueError("heredoc")
            pending.append(("".join(delim), strip))
            continue
        if not quote and c == "\n" and pending:
            i += 1
            for delimiter, strip in pending:
                while True:
                    end = command.find("\n", i)
                    line = command[i:] if end < 0 else command[i:end]
                    next_i = len(command) if end < 0 else end + 1
                    charge(state, next_i - i)
                    i = next_i
                    if (line.lstrip("\t") if strip else line) == delimiter:
                        break
                    if end < 0:
                        raise ValueError("heredoc")
            pending.clear()
            continue
        if c == "\\" and quote != "'":
            charge(state, min(1, len(command) - i - 1))
            i += 2
            continue
        if quote != "'" and command.startswith("$((", i):
            state["work"] -= 1
            i = arithmetic_end(command, i, level, state)
            continue
        if quote != "'" and (command.startswith("$(", i) or c == "`"):
            if backtick and c == "`" and not quote:
                return command[begin:i], i + 1
            state["work"] -= 1
            _, i = substitution(command, i, level + 1, state)
            continue
        if c in "'\"":
            if not quote:
                quote = c
            elif quote == c:
                quote = ""
        elif not quote and not backtick:
            if c == "(":
                parens += 1
            elif c == ")":
                if not parens:
                    return command[begin:i], i + 1
                parens -= 1
        i += 1
    raise ValueError("substitution")


def long_job_config() -> frozenset[str]:
    home = os.environ.get("HOME")
    if not home:
        raise ValueError("missing home")
    path = Path(home) / ".config" / "safo" / "idle-check.json"
    data: Any
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        data = {}
    else:
        with os.fdopen(fd, "rb") as config:
            info = os.fstat(config.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_size > CONFIG_CAP:
                raise ValueError("unsafe config")
            raw = config.read(CONFIG_CAP + 1)
        if len(raw) > CONFIG_CAP:
            raise ValueError("oversize config")
        data = bounded.loads(raw) if raw else {}
    cfg = data if isinstance(data, dict) else {}
    idle = cfg.get("idle")
    if isinstance(idle, dict):
        cfg = {**cfg, **idle}
    value = cfg.get("long_jobs", list(LONG_JOBS))
    if "SAFO_DETACH_LONG_JOBS" in os.environ:
        value = bounded.loads(os.environ["SAFO_DETACH_LONG_JOBS"])
    if (
        not isinstance(value, list)
        or len(value) > MAX_WORDS
        or any(
            not isinstance(item, str)
            or len(item) > MAX_WORD_LENGTH
            or len(item.split(" ")) > 8
            or any(not word or any(c.isspace() for c in word) for word in item.split(" "))
            for item in value
        )
    ):
        raise ValueError("long jobs config")
    return frozenset(value)


class DetachedScanError(Exception):
    """Scanning failed after an unquoted background operator."""


class ScanBudgetError(Exception):
    """The scanner exhausted its bounded work allowance."""


def charge(state: dict[str, Any], amount: int) -> None:
    state["work"] += amount
    if state["work"] > MAX_WORK:
        raise ScanBudgetError


def check(command: str, long_jobs: frozenset[str] = LONG_JOBS, _level: int = 0) -> bool:
    """Find detach constructs and long-job sequences anywhere in the command."""
    if len(command.encode("utf-8", "surrogatepass")) > MAX_COMMAND:
        raise ScanBudgetError
    patterns = {tuple(entry.split(" ")) for entry in long_jobs}
    prefixes = {pattern[:i] for pattern in patterns for i in range(1, len(pattern) + 1)}
    state: dict[str, Any] = {"work": 0, "tokens": 0, "detach": False, "long": False, "active": set()}
    try:
        _scan(command, patterns, prefixes, state, _level)
    except (ScanBudgetError, ValueError):
        raise
    except Exception as exc:
        if state["detach"]:
            raise DetachedScanError from exc
        raise
    return bool(state["detach"] and state["long"])


def _scan(
    command: str, patterns: set[tuple[str, ...]], prefixes: set[tuple[str, ...]], state: dict[str, Any], level: int
) -> None:
    if level > MAX_DEPTH:
        raise ScanBudgetError
    charge(state, len(command))
    word: list[str] = []
    segment: list[tuple[str, bool]] = []
    started = False
    unquoted = True
    pending: list[tuple[str, bool]] = []
    quote = ""
    depth = 0
    i = 0

    def flush() -> None:
        nonlocal started, unquoted
        if not started:
            return
        state["tokens"] += 1
        if state["tokens"] > MAX_TOKENS:
            raise ScanBudgetError
        value = "".join(word)
        segment.append((value, unquoted))
        name = value.rsplit("/", 1)[-1]
        if name in {"nohup", "setsid"} or value == "disown" or (unquoted and value == "coproc"):
            state["detach"] = True
        active = {(*sequence, name) for sequence in state["active"]}
        active.add((name,))
        state["active"] = active & prefixes
        if state["active"] & patterns:
            state["long"] = True
        word.clear()
        started = False
        unquoted = True

    def end_segment() -> None:
        if len(segment) == 1 and segment[0][1]:
            match = re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9]*=([a-zA-Z0-9_./-]+)", segment[0][0])
            if match:
                literal = match.group(1)
                if literal in {"nohup", "setsid", "disown", "coproc"}:
                    state["detach"] = True
                if (literal.rsplit("/", 1)[-1],) in patterns:
                    state["long"] = True
        segment.clear()

    while i < len(command):
        c = command[i]
        if quote != "'" and command.startswith("$((", i):
            started = True
            unquoted = False
            i = arithmetic_end(
                command, i, level, state, lambda body, nested: _scan(body, patterns, prefixes, state, nested)
            )
            continue
        if quote != "'" and (command.startswith("$(", i) or c == "`"):
            flush()
            try:
                body, end = substitution(command, i, level + 1, state)
            except ValueError as exc:
                if str(exc) == "depth":
                    raise ScanBudgetError from exc
                raise
            _scan(body, patterns, prefixes, state, level + 1)
            started = True
            unquoted = False
            i = end
            continue
        if quote:
            if c == quote:
                quote = ""
            elif c == "\\" and quote == '"':
                i += 1
                if i >= len(command):
                    raise ValueError("escape")
                if command[i] != "\n":
                    if command[i] not in '$`"\\':
                        word.append("\\")
                    word.append(command[i])
            else:
                word.append(c)
            i += 1
            continue
        if c in "'\"":
            started = True
            unquoted = False
            quote = c
        elif c == "\\":
            i += 1
            if i >= len(command):
                raise ValueError("escape")
            if command[i] != "\n":
                started = True
                unquoted = False
                word.append(command[i])
        elif c == "#" and not started:
            end = command.find("\n", i)
            i = len(command) if end < 0 else end
            continue
        elif command.startswith("<<<", i):
            flush()
            i += 3
            continue
        elif command.startswith("<<", i):
            flush()
            i += 2
            strip = i < len(command) and command[i] == "-"
            i += int(strip)
            while i < len(command) and command[i] in " \t":
                i += 1
            delim: list[str] = []
            q = ""
            while i < len(command) and (q or command[i] not in " \t\r\n;|&<>"):
                x = command[i]
                if x in "'\"":
                    if not q:
                        q = x
                    elif q == x:
                        q = ""
                    else:
                        delim.append(x)
                elif x == "\\" and q != "'":
                    i += 1
                    if i >= len(command):
                        raise ValueError("heredoc")
                    delim.append(command[i])
                else:
                    delim.append(x)
                i += 1
            if q or not delim:
                raise ValueError("heredoc")
            pending.append(("".join(delim), strip))
            continue
        elif c == "\n":
            flush()
            end_segment()
            state["active"] = set()
            i += 1
            for delimiter, strip in pending:
                while True:
                    end = command.find("\n", i)
                    line = command[i:] if end < 0 else command[i:end]
                    i = len(command) if end < 0 else end + 1
                    if (line.lstrip("\t") if strip else line) == delimiter:
                        break
                    if end < 0:
                        raise ValueError("heredoc")
            pending.clear()
            continue
        elif c == "&":
            flush()
            end_segment()
            if i + 1 < len(command) and command[i + 1] in "&>":
                i += 1
                if command[i] == ">" and i + 1 < len(command) and command[i + 1] == ">":
                    i += 1
            elif not i or command[i - 1] not in "><|":
                state["detach"] = True
            state["active"] = set()
        elif c in "();|{}<> \t\r":
            flush()
            if c in "({":
                depth += 1
                if depth + level > MAX_DEPTH:
                    raise ScanBudgetError
            elif c in ")}":
                # A case arm can close with an unmatched parenthesis.
                depth = max(0, depth - 1)
            if c in ";|(){}":
                end_segment()
                state["active"] = set()
        else:
            started = True
            word.append(c)
        i += 1
    flush()
    end_segment()
    if quote or depth or pending:
        raise ValueError("incomplete")


def record(denied: bool, diagnostic: str = "") -> None:
    import datetime as dt

    from safo import guardlog, hooks

    folder = guardlog.state_dir(os.environ)
    if folder is None:
        return
    row = hooks.log_record(
        dt.datetime.now(dt.UTC).replace(tzinfo=None, microsecond=0).isoformat(),
        "deny" if denied else "warn",
        "block",
        None,
        False,
        "healthy" if denied else "degraded",
        diagnostic if denied else diagnostic or "detached-parse",
    )
    if denied:
        row["rules"] = ["detached-launch"]
    hooks.append_log(folder / guardlog.LOG_NAME, row)


def conservative(command: str, long_jobs: frozenset[str]) -> bool:
    """Use raw text only when scanning cannot decide."""
    detach = re.search(r"(?<!\w)(?:nohup|setsid|disown|coproc)(?!\w)|(?<![&><|])&(?![&>])", command)
    return bool(detach and any(re.search(r"(?<!\w)" + re.escape(job) + r"(?!\w)", command) for job in long_jobs))


def main() -> int:
    try:
        event = bounded.loads(sys.stdin.read(bounded.MAX_BYTES + 1))
        if not isinstance(event, dict) or event.get("tool_name") != "Bash":
            return 0
        data = event.get("tool_input")
        if not isinstance(data, dict) or data.get("run_in_background") is True:
            return 0
        command = data.get("command")
        if not isinstance(command, str):
            raise ValueError("command")
        try:
            long_jobs = long_job_config()
        except Exception:
            with contextlib.suppress(Exception):
                record(False, "detached-config")
            long_jobs = LONG_JOBS
        parse_failed = False
        try:
            denied = check(command, long_jobs)
        except Exception:
            parse_failed = True
            denied = conservative(command, long_jobs)
            if not denied:
                with contextlib.suppress(Exception):
                    record(False, "detached-parse")
        if denied:
            from safo import output

            output.write(
                sys.stdout,
                json.dumps(
                    {
                        "hookSpecificOutput": {
                            "hookEventName": "PreToolUse",
                            "permissionDecision": "deny",
                            "permissionDecisionReason": MESSAGE
                            + ("\nThe command could not be parsed." if parse_failed else ""),
                        }
                    }
                ),
            )
            with contextlib.suppress(Exception):
                if parse_failed:
                    record(True, "detached-parse-conservative")
                else:
                    record(True)
    except Exception:
        with contextlib.suppress(Exception):
            record(False)
    return 0


def run() -> None:
    raise SystemExit(main())
