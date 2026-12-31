# SPDX-License-Identifier: Apache-2.0
"""Read-only doctor diagnostics. Never execute or echo a configured command."""

from __future__ import annotations

import os
import shlex
import stat
from collections.abc import Iterator, Mapping
from functools import partial
from pathlib import Path

from safo import hooks, prereqs, rmguard, routing_health

_TIMEOUT = 2.0
_CONFIG = "check Git config syntax, ownership, permissions and includes"
_HELPER = "credential.helper rejected by rmguard. Use an allowed helper and a trusted executable search path"
_PERMISSIONS = "restrict write access to the owner or user-private group"


def _git(env: Mapping[str, str], home: Path) -> list[str]:
    checker = rmguard.Checker(str(home), None, None)
    paths = {
        home / ".gitconfig": "~/.gitconfig",
        home / ".config/git/config": "user Git config",
        Path(rmguard.SYSTEM_GITCONFIG): "system Git config",
    }
    for key in ("XDG_CONFIG_HOME", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM"):
        if value := env.get(key):
            paths.setdefault(Path(value) / "git/config" if key == "XDG_CONFIG_HOME" else Path(value), key)
    seen: set[Path] = set()
    findings: list[str] = []

    def helper_ok(value: str) -> bool:
        return rmguard.credential_helper_ok(value, zones=checker.zones, search_path=env.get("PATH", ""))

    # Git's quoted parameter list can supply both includes and helpers.
    if "GIT_CONFIG_PARAMETERS" in env:
        findings.append("unverified via GIT_CONFIG_PARAMETERS")

    try:
        count = int(env.get("GIT_CONFIG_COUNT", "0"))
        if not 0 <= count <= 64:
            raise ValueError
        for index in range(count):
            key = env[f"GIT_CONFIG_KEY_{index}"].lower()
            value = env[f"GIT_CONFIG_VALUE_{index}"]
            if key == "include.path" or (key.startswith("includeif.") and key.endswith(".path")):
                findings.append("unverified via env include")
            elif key.startswith("credential.") and key.endswith(".helper") and not helper_ok(value):
                findings.append(f"Git environment {_HELPER}")
    except (KeyError, ValueError):
        findings.append("check GIT_CONFIG_COUNT and its numbered keys and values")

    cwd = Path.cwd()
    for base in (cwd, *cwd.parents):
        try:
            (base / ".git").lstat()
        except FileNotFoundError:
            continue
        local = checker.git_dir_config_paths(str(base))
        if local is None:
            findings.append("check repository Git config and worktree registration")
        else:
            for filename in local:
                paths[Path(filename)] = "repository"
        break

    def inspect(path: Path, label: str, depth: int) -> None:
        if depth > 2 or len(seen) >= 64 or not path.is_absolute() or ".." in path.parts:
            raise ValueError
        if path in seen:
            raise ValueError
        seen.add(path)
        parsed = checker._read_gitconfig_with_stat(str(path))
        if parsed is False:
            return
        repo = label == "repository"
        if parsed is None or not rmguard._stat_user_gitconfig_safe(
            parsed[0], str(path), None if repo else checker.zones, None
        ):
            raise ValueError
        if not routing_health._check_ancestors_trusted(path):
            raise ValueError
        for section, _, key, value in parsed[1]:
            if section in ("include", "includeif") and key == "path":
                if repo:
                    findings.append("remove repository Git config includes")
                    continue
                target = checker._resolve_user_git_include(str(path), value, "")
                if target is None:
                    findings.append(f"{label} {_CONFIG}")
                    continue
                try:
                    inspect(Path(target), f"{label} include", depth + 1)
                except (OSError, ValueError):
                    findings.append(f"{label} include {_CONFIG}")
            elif section == "credential" and key == "helper":
                if repo:
                    findings.append("remove repository credential.helper and configure a trusted user helper")
                elif not helper_ok(value):
                    findings.append(f"{label} {_HELPER}")

    for path, label in paths.items():
        seen.clear()
        try:
            inspect(path, label, 0)
        except (OSError, ValueError):
            findings.append(f"{label} {_CONFIG}")
    return list(dict.fromkeys(findings))


def _commands(node: object, *, root: bool = False) -> Iterator[object]:
    if isinstance(node, list):
        for item in node:
            yield from _commands(item)
    elif isinstance(node, dict):
        if "command" in node or node.get("type") == "command":
            yield node.get("command")
        else:
            for key, value in node.items():
                if root and key == "hooks":
                    if not isinstance(value, dict):
                        raise ValueError
                elif key in ("hooks", "PreToolUse", "PostToolUse", "SessionStart", "SessionEnd", "Stop") and (
                    not isinstance(value, list) or not all(isinstance(item, dict) for item in value)
                ):
                    raise ValueError
                yield from _commands(value)


def _binaries(command: object) -> Iterator[str]:
    if not isinstance(command, str) or not command.strip() or len(command) > 8192:
        raise ValueError
    plain = hooks.unwrap_guarded(command) or command
    if any(char in plain for char in "|&;<>$`\n"):
        raise ValueError
    words = shlex.split(plain)
    while words:
        yield words[0]
        launcher = Path(words[0]).name
        if launcher in ("bash", "sh", "env", "zsh"):
            raise ValueError
        if launcher != "safo-agy-hook" and words[1:3] != ["-m", "safo.failclosed"]:
            return
        words = words[words.index("--") + 1 :]
    raise ValueError


def _binary_problem(command: str, env: Mapping[str, str]) -> str | None:
    """Check each link before following it, including intermediate targets of pipx links."""
    if not command or command.endswith("/") or ("/" in command and not command.startswith("/")):
        return "invalid command. Use an absolute path or a bare command name"
    dirs = [""] if command.startswith("/") else env.get("PATH", "").split(os.pathsep)
    for directory in dirs:
        path = Path(directory) / command
        for hop in range(9):
            if not routing_health._check_ancestors_trusted(path):
                if hop:
                    return f"unsafe link target directory. Check ownership and {_PERMISSIONS}"
                return f"missing or unsafe directory. Check ownership and {_PERMISSIONS}"
            try:
                info = path.lstat()
            except FileNotFoundError:
                if hop:
                    return "broken link. Restore its executable target"
                break
            if not stat.S_ISLNK(info.st_mode):
                if not stat.S_ISREG(info.st_mode):
                    return "not a regular file. Point the command to a regular executable"
                if not prereqs._trusted_component(info):
                    return f"unsafe file. Check ownership and {_PERMISSIONS}"
                if not info.st_mode & 0o111 or not os.access(path, os.X_OK):
                    return "not executable. Verify the file and restore execute permission (+x)"
                return None
            if info.st_uid not in (0, os.geteuid()):
                return "untrusted link owner. Use an owner-controlled launcher"
            target = rmguard._resolve_trusted_symlink(str(path.parent), os.readlink(path))
            if target is None:
                return "unsafe link. Use a direct executable path"
            path = Path(target)
        else:
            return "too many links. Use a direct executable path"
    return "missing. Restore the executable or correct its configured path"


def _hooks(env: Mapping[str, str], home: Path) -> list[str]:
    configs = [
        ("Codex", routing_health.codex_hooks_path(env)),
        ("Claude", home / ".claude/settings.json"),
        ("SAFO", home / ".config/safo/hooks.json"),
        *(("Antigravity", p) for p in routing_health.antigravity_hooks_paths(env)),
    ]
    findings: list[str] = []
    for client, path in configs:
        try:
            doc = routing_health._read_hook_json_trusted(path)
        except FileNotFoundError:
            continue
        except (OSError, ValueError):
            findings.append(f"{client} check hook config syntax, ownership and permissions")
            continue
        try:
            if not isinstance(doc, dict):
                raise ValueError
            # Settings wrap the event map in hooks, while standalone configs
            # may use a direct event map or an Antigravity namespace.
            events = {"hooks": doc.get("hooks", {})} if client == "Claude" else doc
            for index, command in enumerate(_commands(events, root=True), 1):
                if index > 256:
                    raise ValueError
                try:
                    for position, binary in enumerate(_binaries(command), 1):
                        if problem := _binary_problem(binary, env):
                            findings.append(f"{client} command {index} binary {position} {problem}")
                except (OSError, ValueError):
                    findings.append(f"{client} command {index} unverified. Check syntax and use a direct launcher")
        except (OSError, ValueError):
            findings.append(f"{client} check hook command syntax and configuration limits")
    return findings


def report(env: Mapping[str, str]) -> Iterator[str]:
    """Keep the two checks independent even if a filesystem read hangs."""
    from safo.modes.hooks import run_bounded

    home = Path(env.get("HOME", ""))
    for label, check in (("Git credential.helper", _git), ("Hook binaries", _hooks)):
        if not home.is_absolute():
            yield f"WARN {label} unavailable. Set an absolute HOME"
            continue
        try:
            done, findings = run_bounded(partial(check, env, home), _TIMEOUT)
        except Exception:
            yield f"WARN {label} check failed. Inspect local configuration"
            continue
        if not done or findings is None:
            yield f"WARN {label} check timed out. Check local file access"
        elif findings:
            for finding in findings[:16]:
                yield f"WARN {label} {finding}"
            if len(findings) > 16:
                yield f"WARN {label} additional findings omitted"
        else:
            yield f"{label} preflight: PASS"
