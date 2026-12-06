# SPDX-License-Identifier: Apache-2.0
"""Fail-open guard for detached long jobs. Command text is never executed."""

from __future__ import annotations

import contextlib
import datetime as dt
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any

from safo import bounded, guardlog, hooks, idlecheck, output

MAX_COMMAND = 65536
MAX_DEPTH = 16
MAX_WORDS = 128
MAX_WORD_LENGTH = 128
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


def substitution(command: str, start: int, level: int) -> tuple[str, int]:
    """Extract a shell substitution, respecting nested quotes and substitutions."""
    if level > MAX_DEPTH:
        raise ValueError("depth")
    backtick = command[start] == "`"
    i = start + (1 if backtick else 2)
    begin = i
    quote = ""
    parens = 0
    while i < len(command):
        c = command[i]
        if c == "\\" and quote != "'":
            i += 2
            continue
        if quote != "'" and (command.startswith("$(", i) or c == "`"):
            if backtick and c == "`" and not quote:
                return command[begin:i], i + 1
            _, i = substitution(command, i, level + 1)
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
    path = Path(os.environ.get("HOME", "")) / ".config" / "safo" / "idle-check.json"
    data: Any
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        data = {}
    else:
        with os.fdopen(fd, "rb") as config:
            info = os.fstat(config.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_size > idlecheck.INPUT_CAP:
                raise ValueError("unsafe config")
            raw = config.read(idlecheck.INPUT_CAP + 1)
        if len(raw) > idlecheck.INPUT_CAP:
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


def check(command: str, long_jobs: frozenset[str] = LONG_JOBS, _level: int = 0) -> bool:
    """Tokenize common shell syntax; report errors after a background operator."""
    seen_background = [False]
    try:
        return _scan(command, long_jobs, _level, seen_background)
    except DetachedScanError:
        raise
    except Exception as exc:
        if seen_background[0]:
            raise DetachedScanError from exc
        raise


def _scan(command: str, long_jobs: frozenset[str], _level: int, seen_background: list[bool]) -> bool:
    if _level > MAX_DEPTH or len(command.encode("utf-8", "surrogatepass")) > MAX_COMMAND:
        raise ValueError("oversize")
    words: list[str] = []
    word: list[str] = []
    word_started = False
    pending: list[tuple[str, bool]] = []
    denied = False
    groups: list[list[str]] = []
    detached_substitution = False
    quote = ""
    depth = 0
    i = 0

    def flush() -> None:
        nonlocal word_started
        if word_started:
            words.append("".join(word))
            word.clear()
            word_started = False

    def segment(background: bool = False) -> None:
        nonlocal denied
        flush()
        names = [w.rsplit("/", 1)[-1] for w in words]
        long = any(
            names[i : i + len(parts)] == parts
            for entry in long_jobs
            for parts in [entry.split(" ")]
            for i in range(len(names) - len(parts) + 1)
        )
        command_words = names[:]
        while command_words and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", command_words[0]):
            command_words.pop(0)
        wrapper = bool(command_words and command_words[0] in {"nohup", "setsid", "disown", "coproc"})
        denied |= long and (background or wrapper)
        if groups:
            groups[-1].extend(words)
        words.clear()

    while i < len(command):
        c = command[i]
        if quote != "'" and (command.startswith("$(", i) or c == "`"):
            body, end = substitution(command, i, _level + 1)
            if check(body, long_jobs, _level + 1):
                detached_substitution = True
            flush()
            words.extend(re.findall(r"[A-Za-z0-9_./-]+", body))
            word_started = True
            i = end
            continue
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
            word_started = True
            quote = c
        elif c == "\\":
            i += 1
            if i >= len(command):
                raise ValueError("escape")
            if command[i] != "\n":
                word_started = True
                word.append(command[i])
        elif c == "#" and not word_started:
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
            segment()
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
                if command[i + 1] == "&":
                    segment()
                i += 1
                if i + 1 < len(command) and command[i] == ">" and command[i + 1] == ">":
                    i += 1
            elif i and command[i - 1] in "><|":
                pass
            else:
                segment(background=True)
                seen_background[0] = True
        elif c in "();|{}<> \t\r":
            flush()
            if c in "({":
                depth += 1
                groups.append([])
            elif c in ")}":
                if not groups:
                    raise ValueError("parentheses")
                segment()
                grouped = groups.pop()
                words.extend(grouped)
                depth -= 1
            elif c in ";|":
                segment()
        elif c == "`":
            raise ValueError("backtick")
        else:
            word_started = True
            word.append(c)
        i += 1
    flush()
    if quote or depth or pending:
        raise ValueError("incomplete")
    segment()
    return detached_substitution or denied


def record(denied: bool, diagnostic: str = "detached-parse") -> None:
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
        "" if denied else diagnostic,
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
        try:
            long_jobs = long_job_config()
        except Exception:
            with contextlib.suppress(Exception):
                record(False, "detached-config")
            long_jobs = LONG_JOBS
        try:
            denied = check(command, long_jobs)
        except DetachedScanError:
            with contextlib.suppress(Exception):
                record(False, "unexpected")
            return 0
        if denied:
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
            with contextlib.suppress(Exception):
                record(True)
    except Exception:
        with contextlib.suppress(Exception):
            record(False)
    return 0


def run() -> None:
    raise SystemExit(main())
