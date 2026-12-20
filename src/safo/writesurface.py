# SPDX-License-Identifier: Apache-2.0
"""Write surface (#1104, epic #1100): which client tools can change a file, and whether SAFO can see the change.

A check that reads edits (the no-weakening check, a commit check) only sees a tool whose call shape it understands. A
write tool it cannot read is a silent bypass. This module keeps one table per client of the tools that can write, and
for each one a normalizer to the same shape, `(path, old, new)`, or the word UNSUPPORTED with a reason. A tool that is
not in the table, a client that is not known and a call that does not have the expected shape are all UNSUPPORTED:
never "clean". Shapes come only from what is verified in this repository; the Codex and Antigravity rows stay
UNSUPPORTED until captured payloads exist (#1103 Step 0).

`weakening()` is one reader built on the shape: it applies the edits to the current file, parses the before and after
documents with the strict YAML loader, and flags a CI workflow change that adds the YAML key whose name is
`CONTINUE_KEY`. Anything it cannot read with certainty is UNSUPPORTED. The key name is a constant so no line of
this file reads as a weakened check.
"""

from __future__ import annotations

import os
import posixpath
import re
import stat
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from io import StringIO
from pathlib import Path
from typing import Any, Literal

import yaml

from safo.errors import ConfigError
from safo.schema import _MAX_YAML_SIZE, _SafeLoader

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
_MISSING = object()


class _WorkflowLoader(_SafeLoader):
    """The repo's strict loader (no duplicate keys, anchors, aliases or merge keys; size and depth bounds) with YAML
    1.2 booleans: only true and false are booleans, so a workflow's `on:` key stays a string and `yes`, `no` and
    `off` are plain strings (never a boolean False, so they read as enabled)."""


_WorkflowLoader.yaml_implicit_resolvers = {
    first: [(tag, regexp) for tag, regexp in resolvers if tag != "tag:yaml.org,2002:bool"]
    for first, resolvers in _SafeLoader.yaml_implicit_resolvers.items()
}
_WorkflowLoader.add_implicit_resolver(
    "tag:yaml.org,2002:bool", re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"), list("tTfF")
)


def _is_workflow(path: str) -> bool:
    return bool(_WORKFLOW.search(posixpath.normpath(path.replace("\\", "/"))))


def _parse(text: str) -> object:
    if len(text) > _MAX_YAML_SIZE:
        raise ValueError("workflow exceeds the size limit")
    return _WorkflowLoader(StringIO(text), "workflow").get_single_data()


def repo_root(start: Path | None = None) -> Path:
    """The top of the git work tree the working directory is in (the nearest parent holding a `.git` entry), resolved
    once. Raises ValueError when there is none."""
    here = Path(os.path.realpath(start or Path.cwd()))
    for folder in (here, *here.parents):
        if (folder / ".git").exists():
            return folder
    raise ValueError("the working directory is not inside a git repository")


def _workflow_parts(path: str, root: Path) -> tuple[str, str, str]:
    """The three names (.github, workflows, file) a path spells below the caller's root, read lexically and judged
    against the root, never against the path itself. Nothing is resolved here: the walk below refuses every symlink."""
    given = path.replace("\\", "/")
    # No normalization: `sub/../.github/...` would be judged on one file while the client writes through `sub`, which
    # may be a symlink to somewhere else. A `.` or `..` segment, or an empty one, is refused as written.
    if any(seg in (".", "..") for seg in given.split("/")) or "//" in given:
        raise ValueError("the workflow path has a dot or empty segment")
    real_root = posixpath.normpath(str(root))
    if given.startswith("/"):
        if not given.startswith(real_root.rstrip("/") + "/"):
            raise ValueError("the workflow path is outside the repository")
        given = given[len(real_root.rstrip("/")) + 1 :]
    parts = tuple(given.split("/"))
    if len(parts) != 3 or parts[:2] != (".github", "workflows") or parts[2] in ("", ".", ".."):
        raise ValueError("the workflow path is not inside the repository's .github/workflows")
    return parts[0], parts[1], parts[2]


def _read_current(path: str, root: Path) -> str | None:
    """The file as it is now, None when it does not exist. Raises ValueError when it cannot be trusted: a symlink
    anywhere on the way, not a regular file, outside the repository root, too large, or not UTF-8.

    The walk holds directory descriptors: the root is opened once (realpath of the caller's root), then each of
    `.github` and `workflows` is opened relative to the descriptor before it with O_NOFOLLOW | O_DIRECTORY, then the
    file relative to the last one with O_NOFOLLOW | O_NONBLOCK, and its type is asked of that descriptor. No path is
    ever reopened, so swapping a folder for a symlink after any step cannot redirect a later step: the descriptors
    already name the real folders."""
    names = _workflow_parts(path, root)
    fds: list[int] = []
    try:
        fds.append(os.open(os.path.realpath(root), os.O_RDONLY | os.O_DIRECTORY))
        for name in names[:2]:
            fds.append(os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fds[-1]))
        fds.append(os.open(names[2], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fds[-1]))
        if not stat.S_ISREG(os.fstat(fds[-1]).st_mode):
            raise ValueError("the workflow file is not a regular file")
        chunks: list[bytes] = []
        total = 0
        while total <= _MAX_YAML_SIZE:
            chunk = os.read(fds[-1], min(65_536, _MAX_YAML_SIZE + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ValueError(f"the workflow file cannot be read ({exc.__class__.__name__})") from None
    finally:
        for fd in fds:
            os.close(fd)
    try:
        return b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("the workflow file is not UTF-8") from None


Found = dict[tuple[object, ...], tuple[object, object]]


def _collect(doc: object) -> Found:
    """Every continue-on-error value by path, with the whole mapping that holds it: a job's, a step's, and any
    `*-continue-on-error` key under `with:` (held by the job or step that carries the `with:`)."""
    found: Found = {}

    def scan(where: tuple[object, ...], node: object) -> None:
        if not isinstance(node, dict):
            return
        if CONTINUE_KEY in node:
            found[(*where, CONTINUE_KEY)] = (node[CONTINUE_KEY], _holder(node))
        inputs = node.get("with")
        if isinstance(inputs, dict):
            for name, value in inputs.items():
                if isinstance(name, str) and name.lower().endswith(CONTINUE_KEY):
                    found[(*where, "with", name)] = (value, _holder(node))

    jobs = doc.get("jobs") if isinstance(doc, dict) else None
    if isinstance(jobs, dict):
        for job_id, job in jobs.items():
            scan(("jobs", job_id), job)
            steps = job.get("steps") if isinstance(job, dict) else None
            if isinstance(steps, list):
                for index, step in enumerate(steps):
                    scan(("jobs", job_id, "steps", index), step)
    return found


def _holder(node: dict[Any, Any]) -> dict[Any, Any]:
    """The mapping compared before and after: a step whole, a job without its `steps` (each step is its own holder)."""
    return {k: v for k, v in node.items() if k != "steps"}


def _strict_equal(a: object, b: object) -> bool:
    """Equality that never lets 1, 1.0 and True stand for each other: the types must match at every node."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict) and isinstance(b, dict):
        # keys are paired by (type, value): the key 1 is not the key True and not the key 1.0
        typed_a = {(type(k), k): v for k, v in a.items()}
        typed_b = {(type(k), k): v for k, v in b.items()}
        return typed_a.keys() == typed_b.keys() and all(_strict_equal(typed_a[k], typed_b[k]) for k in typed_a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_strict_equal(x, y) for x, y in zip(a, b, strict=True))
    return a == b


_WATCHED = ("jobs", "steps", "with", CONTINUE_KEY)


def _odd_case(node: object) -> str | None:
    """A mapping key that is one of the watched names (or ends in `-continue-on-error`) only when case is ignored,
    anywhere in the document: the reader matches exactly, so such a key is not read with certainty."""
    if isinstance(node, dict):
        for key, value in node.items():
            if isinstance(key, str):
                low = key.lower()
                exact = key in _WATCHED or key.endswith(f"-{CONTINUE_KEY}")
                if (low in _WATCHED or low.endswith(f"-{CONTINUE_KEY}")) and not exact:
                    return key
            found = _odd_case(value)
            if found:
                return found
    elif isinstance(node, list):
        for item in node:
            found = _odd_case(item)
            if found:
                return found
    return None


def _document(text: str | None) -> object:
    return {} if text is None or not text.strip() else _parse(text)


def _after(current: str | None, edits: list[Edit]) -> str:
    text = current
    for edit in edits:
        if edit.old is None:
            text = edit.new
            continue
        if text is None or text.count(edit.old) != 1:
            raise ValueError("an old text is not found exactly once in the current file")
        text = text.replace(edit.old, edit.new)
    return text or ""


def weakening(edits: Sequence[Edit], root: Path | None = None) -> str | Unsupported | None:
    """A reason when the edits to one workflow add an enabled occurrence of the key, an Unsupported when the change
    cannot be read with certainty, else None. The before and after files are parsed and compared by path: a value that
    is not boolean False and differs from what the same path held before (absent counts) is an addition. `root` is the
    repository the caller works in (default: the git top level of the working directory); the path never sets it."""
    path = edits[0].path
    if not _is_workflow(path):
        return None
    try:
        current = _read_current(path, root or repo_root())
        before_doc = _document(current)
        after_doc = _document(_after(current, list(edits)))
        for doc in (before_doc, after_doc):
            odd = _odd_case(doc)
            if odd:
                raise ValueError(f"key {odd!r} differs from a watched name only in case")
        before, after = _collect(before_doc), _collect(after_doc)
    except (ValueError, ConfigError, yaml.YAMLError, RecursionError) as exc:
        return Unsupported(f"{path}: cannot read the change with certainty ({exc})")
    changed = not _strict_equal(before_doc, after_doc)
    for where, (value, holder) in after.items():
        if value is False:
            continue
        was = before.get(where)
        if was is None or not _strict_equal(was[0], value) or not _strict_equal(was[1], holder):
            return f"{CONTINUE_KEY} added to {path}"
        if not isinstance(value, bool) and changed:  # an expression can turn true through a change elsewhere
            return f"{CONTINUE_KEY} expression in {path} with the document changed"
    return None


def check(client: str, tool: str, tool_input: object, root: Path | None = None) -> Verdict:
    result = normalize(client, tool, tool_input)
    if isinstance(result, Unsupported):
        return Verdict("unsupported", result.reason)
    by_path: dict[str, list[Edit]] = {}
    for edit in result:
        by_path.setdefault(edit.path, []).append(edit)
    for edits in by_path.values():
        verdict = weakening(edits, root)
        if isinstance(verdict, Unsupported):
            return Verdict("unsupported", verdict.reason, result)
        if verdict:
            return Verdict("flagged", verdict, result)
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
