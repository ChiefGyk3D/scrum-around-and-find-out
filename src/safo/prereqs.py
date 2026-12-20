# SPDX-License-Identifier: Apache-2.0
"""What SAFO leans on outside this package, and the read-only checks that say whether each is there.

The table is the single source for `safo doctor` and for the minimums in docs/prerequisites.md (a test holds the two
together). A probe is `<tool> --version` and nothing else, run with a closed stdin, a clean environment (so no token
reaches the child) and a short timeout; only the digits of the version are ever kept or printed.
"""

from __future__ import annotations

import os
import re
import shlex
import stat
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from safo.bounded import loads, read_bounded

Status = Literal["present", "missing", "too old", "unreadable"]
Version = tuple[int, int, int]
PROBE_TIMEOUT_SECONDS = 5
MAX_PLUGIN_FILE = 1_048_576
PYTHON_MINIMUM: Version = (3, 11, 0)  # pyproject.toml: requires-python = ">=3.11"
_VERSION = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?")


@dataclass(frozen=True)
class Tool:
    name: str
    required: bool
    minimum: Version | None
    probe: bool = True  # False: presence only, because the program has no version flag we may call


# gh 2.57.0 added `gh auth status --active` (release notes, checked 2026-10-29); SAFO's own calls need less, the
# helpers that read the active account need that. codex 0.164.0 is the maintainer's rule for the cyber-program flag.
TOOLS: tuple[Tool, ...] = (
    Tool("git", True, (2, 5, 0)),
    Tool("gh", True, (2, 57, 0)),
    Tool("jq", False, None),
    Tool("doppler", False, None),
    Tool("ollama", False, None),
    Tool("codex", False, (0, 164, 0)),
    Tool("claude", False, None),
    Tool("agy", False, None, probe=False),
    Tool("safo-agy-hook", False, None, probe=False),
    Tool("safo-agy-run", False, None, probe=False),
    Tool("llm-local", False, None, probe=False),
)

PLUGINS = (
    ("superpowers", "superpowers@"),
    ("codex-plugin", "codex@"),
    ("ollama-plugin", "ollama@"),
)
PACKS = (
    "pack-python-untrusted-input",
    "pack-gha-security-dast",
    "pack-threat-model",
    "pack-rf-emcomm",
    "pack-linux-platform",
    "pack-local-llm-routing",
)


@dataclass(frozen=True)
class Result:
    name: str
    status: Status
    required: bool
    version: Version | None = None
    minimum: Version | None = None
    note: str = ""

    @property
    def failing(self) -> bool:
        return self.required and self.status != "present"


def dotted(version: Version | None) -> str:
    return ".".join(map(str, version)) if version else ""


def parse_version(text: str) -> Version | None:
    found = _VERSION.search(text)
    if found is None:
        return None
    return (int(found[1]), int(found[2]), int(found[3] or 0))


def find_tool(name: str, env: Mapping[str, str]) -> str | None:
    """The first executable file called `name` on the absolute PATH entries of `env`. A relative or empty entry is the
    current directory, which a hostile checkout controls, so it is never searched; neither is a candidate whose real
    path is inside the current directory."""
    cwd = os.getcwd()
    for entry in env.get("PATH", "").split(os.pathsep):
        if not os.path.isabs(entry):
            continue
        candidate = os.path.join(entry, name)
        if not (os.path.isfile(candidate) and os.access(candidate, os.X_OK)):
            continue
        real = os.path.realpath(candidate)
        if real == cwd or real.startswith(cwd + os.sep):
            continue
        return candidate
    return None


def check_tool(tool: Tool, env: Mapping[str, str], run: Callable[..., Any] = subprocess.run) -> Result:
    path = find_tool(tool.name, env)
    if path is None:
        return Result(tool.name, "missing", tool.required, minimum=tool.minimum)
    if not tool.probe:
        return Result(tool.name, "present", tool.required, note="presence only; not run")
    # PATH, HOME (doppler refuses to print a version without one) and a locale: no token, no GH_HOST, nothing to leak
    clean = {k: env[k] for k in ("PATH", "HOME") if k in env} | {"LC_ALL": "C"}
    try:
        done = run(  # argument list, an absolute executable found above, no shell
            [path, "--version"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
            timeout=PROBE_TIMEOUT_SECONDS,
            env=clean,
        )
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return Result(tool.name, "unreadable", tool.required, minimum=tool.minimum)
    version = parse_version(done.stdout) if done.returncode == 0 and isinstance(done.stdout, str) else None
    if version is None:
        return Result(tool.name, "unreadable", tool.required, minimum=tool.minimum)
    if tool.minimum is not None and version < tool.minimum:
        return Result(tool.name, "too old", tool.required, version, tool.minimum)
    return Result(tool.name, "present", tool.required, version, tool.minimum)


def check_python(version: Sequence[int] = tuple(sys.version_info[:3])) -> Result:
    have: Version = (version[0], version[1], version[2] if len(version) > 2 else 0)
    status: Status = "present" if have >= PYTHON_MINIMUM else "too old"
    return Result("python", status, True, have, PYTHON_MINIMUM)


def _installed_plugins(home: Path | None) -> list[str]:
    """The keys of ~/.claude/plugins/installed_plugins.json. Anything unreadable or oddly shaped is no plugins."""
    if home is None:
        return []
    try:
        raw = read_bounded(home / ".claude" / "plugins" / "installed_plugins.json", MAX_PLUGIN_FILE)
        document = loads(raw)
    except (OSError, ValueError):
        return []
    plugins = document.get("plugins") if isinstance(document, dict) else None
    return [k for k in plugins if isinstance(k, str)] if isinstance(plugins, dict) else []


def _agy_handler(value: object) -> bool:
    """Match a command handler, including the nested handlers under PreToolUse matchers."""
    if isinstance(value, list):
        return any(_agy_handler(item) for item in value)
    if not isinstance(value, dict):
        return False
    command = value.get("command")
    if isinstance(command, str) and len(command) <= 4096 and value.get("type", "command") == "command":
        try:
            argv = shlex.split(command)
        except ValueError:
            return False
        return bool(argv) and os.path.basename(argv[0]) == "safo-agy-hook"
    return _agy_handler(value.get("hooks"))


def _agy_hooks(path: Path) -> Result:
    try:
        doc = loads(read_bounded(path, MAX_PLUGIN_FILE + 1), MAX_PLUGIN_FILE)
    except FileNotFoundError:
        return Result(path.name, "missing", False)
    except (OSError, ValueError):
        return Result(path.name, "unreadable", False, note="cannot read valid Antigravity JSON")
    if isinstance(doc, dict):
        for group in (doc, *doc.values()):
            if isinstance(group, dict) and any(
                _agy_handler(group.get(event)) for event in ("SessionStart", "PreToolUse", "Stop")
            ):
                return Result(path.name, "present", False, note="safo-agy-hook wired")
    return Result(path.name, "missing", False, note="no safo-agy-hook wiring")


def _agy_config(path: Path) -> Result:
    """Check the same descriptor we read. Never run or report the configured binary."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600
            ):
                return Result(path.name, "unreadable", False, note="expected owner-only regular file (0600, one link)")
            with os.fdopen(fd, "rb", closefd=False) as handle:
                doc = loads(handle.read(4097), 4096)
        finally:
            os.close(fd)
    except FileNotFoundError:
        return Result(path.name, "missing", False)
    except (OSError, ValueError):
        return Result(path.name, "unreadable", False, note="cannot read valid JSON")
    agy = doc.get("agy") if isinstance(doc, dict) else None
    if not isinstance(agy, str) or not os.path.isabs(agy) or "\0" in agy or not os.path.basename(agy):
        return Result(path.name, "unreadable", False, note="expected an absolute agy path")
    return Result(path.name, "present", False, note="0600, valid configuration structure")


def check_extras(home: Path | None) -> list[Result]:
    """Optional Antigravity files, plugins and skill packs never change the exit code."""
    keys = _installed_plugins(home)
    results = [
        Result(label, "present" if any(k.startswith(prefix) for k in keys) else "missing", False)
        for label, prefix in PLUGINS
    ]
    if home is None:
        results.extend(Result(name, "missing", False) for name in ("hooks.json", "agy-run.json"))
    else:
        results.append(_agy_hooks(home / ".gemini/config/hooks.json"))
        results.append(_agy_config(home / ".config/safo/agy-run.json"))
    for pack in PACKS:
        skill = home / ".claude" / "skills" / pack / "SKILL.md" if home is not None else None
        results.append(Result(pack, "present" if skill is not None and skill.is_file() else "missing", False))
    return results
