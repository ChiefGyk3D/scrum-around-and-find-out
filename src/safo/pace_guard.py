# SPDX-License-Identifier: Apache-2.0
"""Advisory PreToolUse pace hook; failures always allow the dispatch."""

from __future__ import annotations

import contextlib
import datetime as dt
import json
import os
import re
import stat
import sys
from pathlib import Path

from safo import output, pace

_CLASSES = frozenset({"implementer", "copy", "review", "security-review", "design-judgment"})
_SHIFTABLE = frozenset({"implementer", "copy", "review"})
_MARKER = re.compile(r"^\s*task-class\s*:\s*([^\s]*)\s*$", re.IGNORECASE)


def task_class(prompt: str) -> str | None:
    """Use the first marker outside fenced examples, including an invalid marker."""
    fenced = False
    for line in prompt.splitlines():
        if line.lstrip().startswith("```"):
            fenced = not fenced
        elif not fenced and (match := _MARKER.fullmatch(line)):
            value = match.group(1).lower()
            return value if value in _CLASSES else None
    return None


def append_decision(mode: str, task: str | None, warned: bool) -> None:
    base = os.environ.get("XDG_STATE_HOME", "")
    state = (
        Path(base)
        if base and Path(base).is_absolute()
        else Path(os.environ.get("HOME", str(Path.home()))) / ".local" / "state"
    )
    directory = state / "safo"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = directory / "pace-guard.jsonl"
    row = {"ts": dt.datetime.now(dt.UTC).isoformat(), "mode": mode, "class": task, "warned": warned}
    data = (json.dumps(row, separators=(",", ":")) + "\n").encode()
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            raise OSError("invalid log file")
        os.fchmod(fd, 0o600)
        if os.write(fd, data) != len(data):
            raise OSError("short log write")
    finally:
        os.close(fd)


def main() -> int:
    with contextlib.suppress(Exception):
        event = json.load(sys.stdin)
        if not isinstance(event, dict) or event.get("tool_name") != "Agent":
            return 0
        tool_input = event.get("tool_input")
        prompt = tool_input.get("prompt") if isinstance(tool_input, dict) else None
        task = task_class(prompt) if isinstance(prompt, str) else None
        decision = pace.current_decision()
        if decision is None:
            return 0
        mode = decision.mode if decision.mode in pace.MODES else "unknown"
        warned = mode in {"shift", "lean", "hard", "lockdown"} and task in _SHIFTABLE
        append_decision(mode, task, warned)
        if warned:
            multiplier = f"{decision.pace:.2f}x" if decision.pace is not None else "unknown"
            warning = f"Claude pace is {multiplier}, mode {mode}; {task} should go to Codex via safo-codex-run."
            result = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": warning}}
            output.write(sys.stderr, warning)
            output.write(sys.stdout, json.dumps(result))
    return 0


def run() -> None:
    raise SystemExit(main())


if __name__ == "__main__":
    run()
