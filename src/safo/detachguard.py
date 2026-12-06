# SPDX-License-Identifier: Apache-2.0
"""Fail-open guard for detached long jobs. Command text is never executed."""

from __future__ import annotations

import contextlib
import datetime as dt
import itertools
import json
import os
import sys

from safo import bounded, guardlog, hooks, output

MAX_COMMAND = 65536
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


def check(command: str, long_jobs: frozenset[str] = LONG_JOBS) -> bool:
    """Tokenize common shell syntax; raise ValueError for unsupported or incomplete input."""
    if len(command) > MAX_COMMAND:
        raise ValueError("oversize")
    words: list[str] = []
    word: list[str] = []
    pending: list[tuple[str, bool]] = []
    detached = False
    quote = ""
    depth = 0
    i = 0

    def flush() -> None:
        if word:
            words.append("".join(word))
            word.clear()

    while i < len(command):
        c = command[i]
        if quote:
            if c == quote:
                quote = ""
            elif c == "\\" and quote == '"':
                i += 1
                if i >= len(command):
                    raise ValueError("escape")
                word.append(command[i])
            else:
                word.append(c)
            i += 1
            continue
        if c in "'\"":
            quote = c
        elif c == "\\":
            i += 1
            if i >= len(command):
                raise ValueError("escape")
            if command[i] != "\n":
                word.append(command[i])
        elif c == "#" and not word:
            end = command.find("\n", i)
            i = len(command) if end < 0 else end
            continue
        elif command.startswith("<<", i) and not command.startswith("<<<", i):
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
            i += 1
            for delimiter, strip in pending:
                while True:
                    end = command.find("\n", i)
                    if end < 0:
                        raise ValueError("heredoc")
                    line = command[i:end]
                    i = end + 1
                    if (line.lstrip("\t") if strip else line) == delimiter:
                        break
            pending.clear()
            continue
        elif c == "&":
            flush()
            if i + 1 < len(command) and command[i + 1] in "&>":
                i += 1
                if i + 1 < len(command) and command[i] == ">" and command[i + 1] == ">":
                    i += 1
            elif i and command[i - 1] in "><":
                pass
            else:
                detached = True
        elif c in "();|<> \t\r":
            flush()
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth < 0:
                    raise ValueError("parentheses")
        elif c == "`":
            raise ValueError("backtick")
        else:
            word.append(c)
        i += 1
    flush()
    if quote or depth or pending:
        raise ValueError("incomplete")
    names = [w.rsplit("/", 1)[-1] for w in words]
    long = any(w in long_jobs for w in names) or any(f"{a} {b}" in long_jobs for a, b in itertools.pairwise(names))
    return long and (detached or any(w in {"nohup", "setsid", "disown", "coproc"} for w in names))


def record(denied: bool) -> None:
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
        "" if denied else "detached-parse",
    )
    if denied:
        row["rules"] = ["detached-launch"]
    hooks.append_log(folder / guardlog.LOG_NAME, row)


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
        if check(command):
            record(True)
            output.write(
                sys.stdout,
                json.dumps(
                    {
                        "hookSpecificOutput": {
                            "hookEventName": "PreToolUse",
                            "permissionDecision": "deny",
                            "permissionDecisionReason": MESSAGE,
                        }
                    }
                ),
            )
    except Exception:
        with contextlib.suppress(Exception):
            record(False)
    return 0


def run() -> None:
    raise SystemExit(main())
