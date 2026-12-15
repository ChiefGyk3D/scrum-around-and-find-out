# SPDX-License-Identifier: Apache-2.0
"""Write surface (#1104, epic #1100): which client tools can change a file, and whether SAFO can see the change.

A check that reads edits (the no-weakening check, a commit check) only sees a tool whose call shape it understands. A
write tool it cannot read is a silent bypass. This module keeps one table per client of the tools that can write, and
for each one a normalizer to the same shape, `(path, old, new)`, or the word UNSUPPORTED with a reason. A tool that is
not in the table, a client that is not known and a call that does not have the expected shape are all UNSUPPORTED:
never "clean". Shapes come only from what is verified in this repository; the Codex and Antigravity rows stay
UNSUPPORTED until captured payloads exist (#1103 Step 0).

`weakening()` is one reader built on the shape: it flags an edit to a CI workflow that adds the YAML key whose name is
`CONTINUE_KEY`. The key name is a constant so no line of this file reads as a weakened check.
"""

from __future__ import annotations

import posixpath
import re
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Literal

CONTINUE_KEY = "continue-on-error"
Status = Literal["covered", "unsupported"]
Outcome = Literal["flagged", "clean", "unsupported"]


@dataclass(frozen=True)
class Edit:
    """One change to one file. `old` is None when the call does not say what it replaces (a whole-file write)."""

    path: str
    old: str | None
    new: str


@dataclass(frozen=True)
class Unsupported:
    reason: str


@dataclass(frozen=True)
class Surface:
    client: str
    tool: str
    status: Status
    reason: str


@dataclass(frozen=True)
class Verdict:
    status: Outcome
    detail: str
    edits: tuple[Edit, ...] = ()


Normalized = tuple[Edit, ...] | Unsupported


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _claude_edit(inputs: Mapping[str, Any]) -> Normalized:
    path, old, new = _text(inputs.get("file_path")), _text(inputs.get("old_string")), _text(inputs.get("new_string"))
    if not path or old is None or new is None:
        return Unsupported("Edit call without string file_path, old_string and new_string")
    return (Edit(path, old, new),)


def _claude_write(inputs: Mapping[str, Any]) -> Normalized:
    path, content = _text(inputs.get("file_path")), _text(inputs.get("content"))
    if not path or content is None:
        return Unsupported("Write call without string file_path and content")
    return (Edit(path, None, content),)


def _claude_multiedit(inputs: Mapping[str, Any]) -> Normalized:
    path, pairs = _text(inputs.get("file_path")), inputs.get("edits")
    if not path or not isinstance(pairs, list) or not pairs:
        return Unsupported("MultiEdit call without file_path and a list of edits")
    edits: list[Edit] = []
    for pair in pairs:
        old = _text(pair.get("old_string")) if isinstance(pair, dict) else None
        new = _text(pair.get("new_string")) if isinstance(pair, dict) else None
        if old is None or new is None:
            return Unsupported("MultiEdit entry without string old_string and new_string")
        edits.append(Edit(path, old, new))
    return tuple(edits)


def _claude_notebook(inputs: Mapping[str, Any]) -> Normalized:
    path, source = _text(inputs.get("notebook_path")), _text(inputs.get("new_source"))
    if not path or source is None:
        return Unsupported("NotebookEdit call without string notebook_path and new_source")
    return (Edit(path, None, source),)


_CLAUDE: dict[str, Callable[[Mapping[str, Any]], Normalized]] = {
    "Edit": _claude_edit,
    "Write": _claude_write,
    "MultiEdit": _claude_multiedit,
    "NotebookEdit": _claude_notebook,
}

# Tools that can write and have no normalizer yet, with the reason. Keep each reason true to what is verified here.
_PENDING = "payload shape not captured (#1103 Step 0); nothing reads this tool's edits"
_UNSUPPORTED: dict[str, dict[str, str]] = {
    "claude-code": {
        "Bash": "a shell call is a command, not an edit shape; only the command checks see what it writes",
    },
    "codex-cli": {
        "apply_patch": _PENDING,
        "shell": "a shell call is a command, not an edit shape; only the command checks see what it writes",
    },
    "antigravity-cli": {
        "(any write tool)": "no tool names or shapes are verified for this client (#1103); every write is unseen",
    },
}
CLIENTS = ("claude-code", "codex-cli", "antigravity-cli")


def normalize(client: str, tool: str, tool_input: object) -> Normalized:
    if not isinstance(tool, str):
        return Unsupported("tool name is not a string")
    if client == "claude-code":
        handler = _CLAUDE.get(tool)
        if handler is None:
            return Unsupported(
                _UNSUPPORTED["claude-code"].get(tool) or f"no normalizer for tool {tool!r} on claude-code"
            )
        if not isinstance(tool_input, dict):
            return Unsupported(f"{tool} call without an object input")
        return handler(tool_input)
    if client in _UNSUPPORTED:
        return Unsupported(_UNSUPPORTED[client].get(tool) or f"no normalizer for tool {tool!r} on {client}")
    return Unsupported(f"unknown client {client!r}")


_WORKFLOW = re.compile(r"(^|/)\.github/workflows/[^/]+\.ya?ml$")
_KEY_LINE = re.compile(rf"(^|[\s\"'-])[\w-]*{CONTINUE_KEY}[\"']?\s*:\s*(?P<value>[^\n]*)", re.IGNORECASE)


def _is_workflow(path: str) -> bool:
    return bool(_WORKFLOW.search(posixpath.normpath(path.replace("\\", "/"))))


def _strip_comment(line: str) -> str:
    """The line without a YAML comment: a `#` starts one only outside quotes and at the start or after whitespace."""
    quote = ""
    for index, char in enumerate(line):
        if quote:
            if char == quote:
                quote = ""
        elif char in "\"'":
            quote = char
        elif char == "#" and (index == 0 or line[index - 1].isspace()):
            return line[:index]
    return line


_MAPPING_START = re.compile(r"^(?:-\s+)?(?P<name>[\w.-]+)\s*:\s*$")


def _enabled(text: str) -> Counter[tuple[tuple[str, ...], str]]:
    """Each line that sets the key to anything but a plain false (true, yes, an expression, a quoted value), counted
    by where it sits: the chain of enclosing mapping keys (by indentation) and the normalized value."""
    found: Counter[tuple[tuple[str, ...], str]] = Counter()
    parents: list[tuple[int, str]] = []
    for raw in text.splitlines():
        line = _strip_comment(raw).rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        while parents and parents[-1][0] >= indent:
            parents.pop()
        match = _KEY_LINE.search(line)
        if match is not None:
            value = match.group("value").strip().strip("'\"").lower()
            if value != "false":
                found[(tuple(name for _, name in parents), value)] += 1
            continue
        start = _MAPPING_START.match(line.strip())
        if start is not None:
            parents.append((indent, start.group("name")))
    return found


def weakening(edit: Edit) -> str | None:
    """A reason when this edit adds an enabled occurrence of the key to a workflow, else None. The occurrences are
    compared by location, so removing one and adding another elsewhere is still an addition. A whole-file write has
    no old text, so any enabled occurrence in it counts (the stricter reading)."""
    if not _is_workflow(edit.path):
        return None
    before = Counter[tuple[tuple[str, ...], str]]() if edit.old is None else _enabled(edit.old)
    if _enabled(edit.new) - before:
        return f"{CONTINUE_KEY} added to {edit.path}"
    return None


def check(client: str, tool: str, tool_input: object) -> Verdict:
    result = normalize(client, tool, tool_input)
    if isinstance(result, Unsupported):
        return Verdict("unsupported", result.reason)
    for edit in result:
        reason = weakening(edit)
        if reason:
            return Verdict("flagged", reason, result)
    return Verdict("clean", "no weakening found in the edit", result)


def coverage() -> list[Surface]:
    rows = [Surface("claude-code", tool, "covered", "") for tool in _CLAUDE]
    for client in CLIENTS:
        rows.extend(Surface(client, tool, "unsupported", why) for tool, why in _UNSUPPORTED.get(client, {}).items())
    return rows


def report_text(rows: list[Surface]) -> str:
    lines = ["write surface: tools that can change a file, per client"]
    for client in CLIENTS:
        lines.append(f"{client}:")
        for row in (r for r in rows if r.client == client):
            note = "covered" if row.status == "covered" else f"UNSUPPORTED ({row.reason})"
            lines.append(f"  {row.tool}: {note}")
    uncovered = sum(1 for r in rows if r.status == "unsupported")
    lines.append(f"{uncovered} uncovered surface(s): edits through them are not read by any check")
    return "\n".join(lines)
