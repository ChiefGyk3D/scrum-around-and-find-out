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

from safo import __version__, trust
from safo.bounded import loads, read_bounded
from safo.guardlog import config_dir

Status = Literal["present", "missing", "too old", "unreadable"]
Version = tuple[int, int, int]
PROBE_TIMEOUT_SECONDS = 5
MAX_PLUGIN_FILE = 1_048_576
PYTHON_MINIMUM: Version = (3, 13, 0)  # pyproject.toml: requires-python = ">=3.13"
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
    Tool("safo", False, None),
    Tool("safo-agy-hook", False, None, probe=False),
    Tool("safo-agy-run", False, None, probe=False),
    Tool("llm-local", False, None, probe=False),
    Tool("git-bouncer", False, None, probe=False),
    Tool("podman", False, None),
    Tool("bwrap", False, None),
    Tool("ruff", False, None),
    Tool("mypy", False, None),
    Tool("shellcheck", False, None),
    Tool("ssh-keygen", False, None, probe=False),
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


def _trusted_component(info: os.stat_result) -> bool:
    if info.st_uid not in (0, trust.effective_uid()) or info.st_mode & stat.S_IWOTH:
        return False
    if info.st_mode & stat.S_IWGRP:
        return info.st_uid == trust.effective_uid() and info.st_gid == os.getegid() and trust.private_group(info.st_gid)
    return True


def _trusted_directory(directory: Path) -> bool:
    info = directory.stat()
    return stat.S_ISDIR(info.st_mode) and _trusted_component(info)


def find_tool(name: str, env: Mapping[str, str]) -> str | None:
    """Return a canonical executable outside the checkout, checking both the PATH entry and its target."""
    if not name or Path(name).name != name:
        return None
    cwd = Path.cwd()
    for entry in env.get("PATH", "").split(os.pathsep):
        if not os.path.isabs(entry):
            continue
        candidate = Path(entry) / name
        try:
            resolved = candidate.resolve(strict=True)
            if cwd != Path("/") and (candidate.is_relative_to(cwd) or resolved.is_relative_to(cwd)):
                continue
            info = resolved.lstat()
            if not stat.S_ISREG(info.st_mode) or not _trusted_component(info) or not os.access(resolved, os.X_OK):
                continue
            if all(_trusted_directory(parent) for parent in set(candidate.parents).union(resolved.parents)):
                return str(resolved)
        except (OSError, RuntimeError, ValueError):
            continue
    return None


def sandbox_hides_config(env: Mapping[str, str]) -> bool:
    markers = ("CODEX_SANDBOX", "CODEX_SANDBOX_NETWORK_DISABLED", "CLAUDE_CODE_SANDBOX")
    if not any(env.get(key) for key in markers):
        return False
    directory = config_dir(env)
    try:
        return directory is None or not directory.is_dir() or not os.access(directory, os.R_OK | os.X_OK)
    except OSError:
        return True


def check_tool(tool: Tool, env: Mapping[str, str], run: Callable[..., Any] = subprocess.run) -> Result:
    path = find_tool(tool.name, env)
    if path is None:
        return Result(tool.name, "missing", tool.required, minimum=tool.minimum)
    if not tool.probe:
        return Result(tool.name, "present", tool.required, note="presence only; not run")
    # A script using /usr/bin/env must not search rejected PATH entries for its interpreter.
    clean = {"PATH": os.defpath, "LC_ALL": "C"}
    if "HOME" in env:  # Doppler requires HOME even for --version.
        clean["HOME"] = env["HOME"]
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
    if tool.name == "safo":
        expected = parse_version(__version__)
        if expected is not None and version < expected:
            return Result(tool.name, "too old", tool.required, version, expected, note=f"package is {dotted(expected)}")
        if expected is not None and version != expected:
            return Result(tool.name, "present", tool.required, version, note=f"package is {dotted(expected)}")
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
        primary_hooks = home / ".gemini/antigravity-cli/hooks.json"
        legacy_hooks = home / ".gemini/config/hooks.json"
        hooks_path = (
            primary_hooks if os.path.lexists(primary_hooks) or not os.path.lexists(legacy_hooks) else legacy_hooks
        )
        results.append(_agy_hooks(hooks_path))
        results.append(_agy_config(home / ".config/safo/agy-run.json"))
    for pack in PACKS:
        if home is None:
            present = False
        else:
            primary_skill = home / ".agents" / "skills" / pack / "SKILL.md"
            legacy_skill = home / ".claude" / "skills" / pack / "SKILL.md"
            present = primary_skill.is_file() or legacy_skill.is_file()
        results.append(Result(pack, "present" if present else "missing", False))
    return results
