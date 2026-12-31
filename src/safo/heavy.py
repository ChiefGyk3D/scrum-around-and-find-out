# SPDX-License-Identifier: Apache-2.0
"""safo-suite: run one heavy command (a full test suite, a mutation loop) for a worktree on the configured target.

The work leaves the workstation through an adapter. `runner-ra-remote` sends a detached checkout of the exact commit to
the CI runner through the `ra-remote` tool; `local` runs it here. Offload is optional (`enabled: false`), and a future
cluster target is one more entry in `ADAPTERS` (docs/heavy-offload.md).

What it does, in order: reads the config, resolves the worktree and the commit, makes (or reuses) a detached checkout of
that commit under the allowed dev folder, prints the plan (ra-remote's own `--plan`, which connects nowhere), runs,
streams everything to a log, and prints the real exit code and the log path. If the target is unreachable, busy or
refuses, it stops and says which; the one fallback, `--local`, runs only when the caller passes it, niced at 10,
one local heavy job at a time through a lock file.

Boundaries: every external command is an argument list, never a shell string. It writes only inside the checkout folder
it was given and the log folder. It never reads or writes the ra-remote deny file or allow list, the ssh config or keys.
Exit codes: the command's own code when it ran; 2 a refusal or bad usage; 75 the target is unavailable or the local job
slot is taken (nothing ran).
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import fcntl
import hashlib
import math
import os
import pwd
import re
import secrets
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
import tomllib
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import IO, NoReturn

from safo import gitconfig, idea_gate_io, output, safegit
from safo.errors import ConfigError, SafoError
from safo.heavy_report import (
    DEFAULT_MAXFAIL,
    MAX_EXTRA_REQUIRED_TOOLS,
    OPTIONAL_TOOLS,
    REQUIRED_TOOLS,
    TOOL_NAME_RE,
    Summary,
    compact_command,
    parse_probe,
    probe_command,
)
from safo.schema import Reader, _safe_load
from safo.trust import read_trusted_regular_file

EXIT_OK, EXIT_REFUSED, EXIT_PREREQ, EXIT_UNAVAILABLE = 0, 2, 3, 75
EXIT_TIMEOUT, EXIT_INTERRUPTED = 124, 130
NICE_LEVEL = 10
MAX_CONFIG_BYTES = 65_536
MAX_PYPROJECT_BYTES = 262_144
MAX_LOG_BYTES = 256 * 1024 * 1024
GIT_TIMEOUT = 120.0
PLAN_WALL_SECONDS = 300.0
PROBE_WALL_SECONDS = 60.0
PROBE_MAX_BYTES = 65_536
TUNNEL_CHECK_SECONDS = 5.0
TUNNEL_CHECK_MAX_BYTES = 4096
MAX_SYMLINK_HOPS = 8
WALL_SLACK_SECONDS = 600.0  # ra-remote enforces the timeout itself; this only bounds a hung client
TARGET_RA_REMOTE = "runner-ra-remote"
TARGET_LOCAL = "local"
PYTHONS = ("3.11", "3.12", "3.13")
PROFILES = ("py311", "py312", "py313", "node", "visual")
MAX_WAIT_SECONDS = 3600
LOCK_NAME = "heavy-local.lock"
DEFAULT_PRUNE_HOURS = 1.0
MAX_PRUNE_HOURS = 87_600.0
MAX_GIT_FILE_BYTES = 4096
MANAGED_MARKER_NAME = "safo-suite-managed"
MAX_MANAGED_MARKER_BYTES = 256
MAX_SIZE_SCAN_ENTRIES = 50_000
MAX_SIZE_SCAN_BYTES = 16 * 1024 * 1024 * 1024
MAX_SIZE_SCAN_SECONDS = 5.0

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_BACKEND = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
_COMMAND = re.compile(r"/?[A-Za-z0-9._][A-Za-z0-9._/-]{0,200}")
_MEMORY = re.compile(r"([1-9][0-9]?)g")
_HEX_SHA = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
_SUITE_CHECKOUT_NAME = re.compile(r"^suite-[0-9a-f]{16}$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_UNSUPPORTED_PROBE_LINE = re.compile(
    r"^(?:ra-remote:\s*)?(?:unknown|unrecognized|invalid)\s+option:?\s+['\"]?--probe['\"]?$",
    re.IGNORECASE,
)
_UNSUPPORTED_PROBE_ARGPARSE_LINE = re.compile(
    r"^(?:[A-Za-z0-9._-]+:\s*)?error:\s+unrecognized arguments:\s+--probe$",
    re.IGNORECASE,
)
_PROBE_USAGE_LINE = re.compile(r"^usage:\s+\S+", re.IGNORECASE)
_PROBE_WARNING_LINE = re.compile(
    r"^ra-remote:\s*warning:\s+\S+\s+is absent;\s+using the per-user file\s+\S+$",
)
_PROBE_STATUS_LINE = re.compile(
    r"^backend=([a-z0-9][a-z0-9-]{0,31}) state=(ready|busy|unreachable)(?: exit=[0-9]{1,3})?$"
)
_TUNNEL_OFFLINE_TOKENS = frozenset({"offline", "authenticating", "disconnected", "stopped", "starting", "stopping"})
TUNNEL_SEARCH_DIRS: tuple[Path, ...] = (Path("/usr/bin"), Path("/usr/local/bin"))


class Refused(SafoError):
    """A request this command will not carry out; printed as one sentence, exit 2."""


def refuse(message: str) -> NoReturn:
    raise Refused(message)


# -- config -------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Limits:
    timeout: int = 3600
    cpus: int = 8
    memory: str = "32g"
    python: str = "3.13"
    no_deps: bool = False
    no_editable: bool = False
    profile: str = ""
    wait_seconds: int = 0


@dataclass(frozen=True)
class RaRemoteSettings:
    command: str = "ra-remote"
    host: str = ""  # the ssh config alias of the runner; empty means take RA_RUNNER_HOST or backends/order
    key: str = ""  # path to the key made for the runner only; empty means RA_RUNNER_KEY or backends/order
    user: str = ""  # account on the runner; empty means RA_RUNNER_USER or backends/order
    backend: str = ""  # optional backend name from the configured backend list


@dataclass(frozen=True)
class PytestSettings:
    compact: bool = True  # add quiet output, one-line tracebacks and a failure cap to remote pytest runs
    maxfail: int = DEFAULT_MAXFAIL


@dataclass(frozen=True)
class HeavyConfig:
    enabled: bool = True
    preflight: bool = True  # check the target for the tools the tests call before a remote run
    preflight_required_tools: tuple[str, ...] = ()
    pytest: PytestSettings = field(default_factory=PytestSettings)
    target: str = TARGET_RA_REMOTE
    checkout_root: str = "~/.local/share/safo-dev/agents"
    limits: Limits = field(default_factory=Limits)
    ra_remote: RaRemoteSettings = field(default_factory=RaRemoteSettings)


@dataclass(frozen=True)
class CheckoutPyproject:
    """Bounded, fail-closed summary of a checkout's Python packaging and suite tool metadata."""

    present: bool
    has_build_system: bool
    has_setup_file: bool
    required_tools: tuple[str, ...] = ()
    setup_files: tuple[tuple[str, str], ...] = ()
    pyproject_sha256: str = ""


def limit_problem(limits: Limits) -> tuple[str, str] | None:
    """The first field of the limits that is out of range, as (field, message), or None."""
    if not 5 <= limits.timeout <= 7200:
        return "timeout_seconds", "expected 5 to 7200"
    if not 1 <= limits.cpus <= 16:
        return "cpus", "expected 1 to 16"
    found = _MEMORY.fullmatch(limits.memory)
    if not found or not 1 <= int(found.group(1)) <= 64:
        return "memory", "expected 1g to 64g"
    if limits.python not in PYTHONS:
        return "python", f"expected one of {', '.join(PYTHONS)}"
    if limits.profile and limits.profile not in PROFILES:
        return "profile", f"expected one of {', '.join(PROFILES)}"
    if not 0 <= limits.wait_seconds <= MAX_WAIT_SECONDS:
        return "wait_seconds", f"expected 0 to {MAX_WAIT_SECONDS}"
    return None


def _expanded(text: str, where: str, reader: Reader) -> str:
    if _CONTROL.search(text) or len(text) > 4096 or not (text.startswith("/") or text.startswith("~/")):
        raise reader.fail(where, "expected an absolute path (or one that starts with ~/)")
    return text


def _flag(reader: Reader, value: object, where: str) -> bool:
    if not isinstance(value, bool):
        raise reader.fail(where, "expected true or false")
    return value


def _validate_tool_list(raw: object, where: str, *, config_reader: Reader | None = None) -> tuple[str, ...]:
    """Validate a bounded list of external tool names, failing closed on any invalid entry."""

    def _fail(msg: str) -> NoReturn:
        if config_reader is not None:
            raise config_reader.fail(where, msg)
        refuse(f"{where}: {msg}")

    if not isinstance(raw, list):
        _fail("expected a list of tool names")
    if len(raw) > MAX_EXTRA_REQUIRED_TOOLS:
        _fail(f"at most {MAX_EXTRA_REQUIRED_TOOLS} extra required tools are allowed")
    seen: list[str] = []
    seen_set: set[str] = set()
    for idx, item in enumerate(raw):
        if not isinstance(item, str) or not TOOL_NAME_RE.fullmatch(item):
            _fail(f"entry {idx} must be a plain tool name matching [A-Za-z0-9][A-Za-z0-9._+-]{{0,63}}")
        if item not in seen_set:
            seen_set.add(item)
            seen.append(item)
    return tuple(seen)


def effective_required_tools(*extra_lists: Sequence[str]) -> tuple[str, ...]:
    """Merge default REQUIRED_TOOLS with validated extra lists, deduplicated and capped."""
    result: list[str] = list(REQUIRED_TOOLS)
    seen: set[str] = set(result)
    extras = 0
    for tools in extra_lists:
        for tool in tools:
            if not isinstance(tool, str) or not TOOL_NAME_RE.fullmatch(tool):
                refuse("preflight required tool must be a plain tool name")
            if tool in seen:
                continue
            extras += 1
            if extras > MAX_EXTRA_REQUIRED_TOOLS:
                refuse(f"at most {MAX_EXTRA_REQUIRED_TOOLS} extra required tools are allowed")
            seen.add(tool)
            result.append(tool)
    return tuple(result)


def parse_config(data: object, source: str) -> HeavyConfig:
    reader = Reader(source)
    top = reader.mapping(data, "", {"version", "heavy_work"}, {"version"})
    if top["version"] != 1 or isinstance(top["version"], bool):
        raise reader.fail("version", "expected 1")
    section = reader.mapping(
        top.get("heavy_work", {}),
        "heavy_work",
        {
            "enabled",
            "preflight",
            "preflight_required_tools",
            "pytest",
            "target",
            "checkout_root",
            "limits",
            "ra_remote",
        },
    )
    cfg = HeavyConfig()
    enabled = _flag(reader, section["enabled"], "heavy_work.enabled") if "enabled" in section else cfg.enabled
    preflight = _flag(reader, section["preflight"], "heavy_work.preflight") if "preflight" in section else cfg.preflight
    preflight_required_tools = (
        _validate_tool_list(
            section["preflight_required_tools"], "heavy_work.preflight_required_tools", config_reader=reader
        )
        if "preflight_required_tools" in section
        else cfg.preflight_required_tools
    )
    pytest_cfg = cfg.pytest
    if "pytest" in section:
        raw_py = reader.mapping(section["pytest"], "heavy_work.pytest", {"compact", "maxfail"})
        maxfail = (
            reader.integer(raw_py["maxfail"], "heavy_work.pytest.maxfail", minimum=1)
            if "maxfail" in raw_py
            else pytest_cfg.maxfail
        )
        if maxfail > 100_000:
            raise reader.fail("heavy_work.pytest.maxfail", "expected 1 to 100000")
        compact = (
            _flag(reader, raw_py["compact"], "heavy_work.pytest.compact") if "compact" in raw_py else pytest_cfg.compact
        )
        pytest_cfg = PytestSettings(compact=compact, maxfail=maxfail)
    target = cfg.target
    if "target" in section:
        target = reader.string(section["target"], "heavy_work.target")
        if not _NAME.fullmatch(target):
            raise reader.fail("heavy_work.target", "expected a short name")
    root = cfg.checkout_root
    if "checkout_root" in section:
        root = _expanded(
            reader.string(section["checkout_root"], "heavy_work.checkout_root"), "heavy_work.checkout_root", reader
        )
    limits = cfg.limits
    if "limits" in section:
        raw = reader.mapping(
            section["limits"],
            "heavy_work.limits",
            {"timeout_seconds", "cpus", "memory", "python", "no_deps", "no_editable", "profile", "wait_seconds"},
        )
        limits = Limits(
            timeout=reader.integer(raw["timeout_seconds"], "heavy_work.limits.timeout_seconds")
            if "timeout_seconds" in raw
            else limits.timeout,
            cpus=reader.integer(raw["cpus"], "heavy_work.limits.cpus") if "cpus" in raw else limits.cpus,
            memory=reader.string(raw["memory"], "heavy_work.limits.memory") if "memory" in raw else limits.memory,
            python=reader.string(raw["python"], "heavy_work.limits.python") if "python" in raw else limits.python,
            no_deps=_flag(reader, raw["no_deps"], "heavy_work.limits.no_deps") if "no_deps" in raw else limits.no_deps,
            no_editable=_flag(reader, raw["no_editable"], "heavy_work.limits.no_editable")
            if "no_editable" in raw
            else limits.no_editable,
            profile=reader.string(raw["profile"], "heavy_work.limits.profile", empty=True)
            if "profile" in raw
            else limits.profile,
            wait_seconds=reader.integer(raw["wait_seconds"], "heavy_work.limits.wait_seconds")
            if "wait_seconds" in raw
            else limits.wait_seconds,
        )
        problem = limit_problem(limits)
        if problem:
            raise reader.fail(f"heavy_work.limits.{problem[0]}", problem[1])
    ra = cfg.ra_remote
    if "ra_remote" in section:
        raw = reader.mapping(
            section["ra_remote"], "heavy_work.ra_remote", {"command", "host", "key", "user", "backend"}
        )
        command = reader.string(raw["command"], "heavy_work.ra_remote.command") if "command" in raw else ra.command
        if not _COMMAND.fullmatch(command) or ".." in command.split("/"):
            raise reader.fail("heavy_work.ra_remote.command", "expected a command name or an absolute path")
        values = {}
        for key in ("host", "user"):
            text = reader.string(raw[key], f"heavy_work.ra_remote.{key}") if key in raw else getattr(ra, key)
            if text and not _NAME.fullmatch(text):
                raise reader.fail(f"heavy_work.ra_remote.{key}", "expected letters, digits, dot, dash or underscore")
            values[key] = text
        backend = (
            reader.string(raw["backend"], "heavy_work.ra_remote.backend", empty=True)
            if "backend" in raw
            else ra.backend
        )
        if backend and not _BACKEND.fullmatch(backend):
            raise reader.fail("heavy_work.ra_remote.backend", "expected lowercase letters, digits or dash (max 32)")
        key_path = reader.string(raw["key"], "heavy_work.ra_remote.key") if "key" in raw else ra.key
        if key_path:
            _expanded(key_path, "heavy_work.ra_remote.key", reader)
        ra = RaRemoteSettings(command=command, host=values["host"], key=key_path, user=values["user"], backend=backend)
    return HeavyConfig(
        enabled=enabled,
        preflight=preflight,
        preflight_required_tools=preflight_required_tools,
        pytest=pytest_cfg,
        target=target,
        checkout_root=root,
        limits=limits,
        ra_remote=ra,
    )


def config_path(explicit: str | Path | None) -> tuple[Path, bool]:
    """The file to read and whether it must exist (it must when the caller named it)."""
    if explicit is not None:
        return Path(explicit), True
    named = os.environ.get("SAFO_HEAVY_CONFIG")
    if named:
        return Path(named), True
    try:
        home = Path.home()
    except RuntimeError:
        # With HOME unset, Path.home() itself needs a working passwd lookup.
        refuse("cannot determine the home directory for the heavy-work config")
    return home / ".config" / "safo" / "heavy.yaml", False


def load_config(path: str | Path | None) -> HeavyConfig:
    """The config at `path`, SAFO_HEAVY_CONFIG or the default file; the defaults when the default file is absent."""
    target, required = config_path(path)
    if not required and not _default_config_present(target):
        return HeavyConfig()
    return _read_config_file(target)


def _default_config_present(target: Path) -> bool:
    """True when the default heavy.yaml exists (a link counts: the reader then refuses it); False only when it is
    cleanly absent. An absence that cannot be trusted (a link or a plain file where the config folder should be, a
    dangling link, any other lookup error) raises, so a hidden config is never read as the remote default."""
    try:
        os.lstat(target)
    except FileNotFoundError:
        for folder in (target.parent.parent, target.parent):  # ~/.config, then ~/.config/safo
            try:
                info = os.lstat(folder)
            except FileNotFoundError:
                return False  # genuinely missing from here down
            if not stat.S_ISDIR(info.st_mode):
                raise ConfigError("heavy-work config: a config folder is a link or not a directory") from None
        return False
    return True


def _read_config_file(target: Path) -> HeavyConfig:
    """Read, decode and validate one heavy.yaml through the trusted-file reader (fails closed on anything off)."""
    raw = read_trusted_regular_file(target, MAX_CONFIG_BYTES)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ConfigError("heavy-work config: not valid UTF-8") from None
    return parse_config(_safe_load(text, "heavy-work config"), "heavy-work config")


# -- the per-machine offload mode (#1356) -------------------------------------------------------------------------
# One answer to "does this machine offload heavy work?", shared by safo-suite, the SessionStart runner probe,
# safo-runner-check, `safo doctor` and the offload guard (#1268). Desktop with headroom: local. Lightweight laptop:
# remote. The mode comes only from the trusted local heavy.yaml (or SAFO_HEAVY_CONFIG) and the optional SAFO_HEAVY_MODE
# override; shared synced dotfiles stay identical across hosts. A file or override that cannot be trusted is `invalid`,
# never quietly `local`. This module never changes which repositories may leave the machine: the data_class gates
# (private and sensitive work stays local) run in their own places and are not consulted here.

MODE_ENV = "SAFO_HEAVY_MODE"
MODE_REMOTE = "remote"
MODE_LOCAL = "local"
MODE_INVALID = "invalid"
MODE_SOURCE_DEFAULT = "default"
MODE_SOURCE_FILE = "heavy.yaml"
MODE_SOURCE_ENV = MODE_ENV
MAX_MODE_DETAIL_CHARS = 120


@dataclass(frozen=True)
class MachineOffload:
    """The machine's heavy-work mode: remote, local, or invalid (a config that could not be trusted)."""

    mode: str
    source: str
    detail: str = ""  # one sanitized line explaining an invalid mode; empty otherwise
    config: HeavyConfig | None = None  # the validated file settings; None when invalid
    unreadable: bool = False  # invalid only because the config could not be looked up (permission denied)
    probe_only: bool = False  # local override without a local suite route in both trusted and active settings

    @property
    def local(self) -> bool:
        return self.mode == MODE_LOCAL

    @property
    def remote(self) -> bool:
        return self.mode == MODE_REMOTE

    @property
    def invalid(self) -> bool:
        return self.mode == MODE_INVALID


def mode_override(env: Mapping[str, str]) -> str | None:
    """The SAFO_HEAVY_MODE override ('local' or 'remote'), None when unset or empty; ConfigError on any other value."""
    raw = env.get(MODE_ENV, "")
    if raw == "":
        return None
    if raw not in (MODE_LOCAL, MODE_REMOTE):
        raise ConfigError(f"{MODE_ENV} must be 'local' or 'remote'")
    return raw


def config_path_for_env(env: Mapping[str, str], *, ignore_named: bool = False) -> tuple[Path | None, bool]:
    """The heavy.yaml to read for `env` and whether it must exist; None when there is no absolute HOME to look in.
    `ignore_named` skips SAFO_HEAVY_CONFIG and gives the default per-user file."""
    named = "" if ignore_named else env.get("SAFO_HEAVY_CONFIG", "")
    if named:
        return Path(named), True
    home = env.get("HOME", "")
    if not home or not os.path.isabs(home):
        return None, False
    return Path(home) / ".config" / "safo" / "heavy.yaml", False


def load_config_for_env(env: Mapping[str, str], *, ignore_named: bool = False) -> HeavyConfig:
    """The active heavy-work config for `env` (never the process environment); the defaults when the default file is
    absent. A present file that is unreadable, untrusted or malformed raises, as `load_config` does."""
    target, required = config_path_for_env(env, ignore_named=ignore_named)
    if target is None:
        return HeavyConfig()
    if not required and not _default_config_present(target):
        return HeavyConfig()
    return _read_config_file(target)


def _mode_detail(text: str) -> str:
    line = output.line(" ".join(text.split()))
    return line if len(line) <= MAX_MODE_DETAIL_CHARS else line[: MAX_MODE_DETAIL_CHARS - 3].rstrip() + "..."


def routes_local(cfg: HeavyConfig) -> bool:
    """True when this config sends heavy work to this machine (`enabled: false` or `target: local`)."""
    return not cfg.enabled or cfg.target == TARGET_LOCAL


def machine_offload(env: Mapping[str, str]) -> MachineOffload:
    """This machine's heavy-work mode. The single source of truth for local versus remote offload (#1356).

    Order: a bad SAFO_HEAVY_MODE or a present-but-untrusted heavy.yaml is `invalid` (fail closed, visible); then a valid
    SAFO_HEAVY_MODE wins; then the file (`enabled: false` or `target: local` is local); no file is remote, the
    documented default. Never raises on a bad file or override: those are the `invalid` mode."""
    try:
        override = mode_override(env)
    except ConfigError as err:
        return MachineOffload(MODE_INVALID, MODE_SOURCE_ENV, _mode_detail(str(err)))
    try:
        cfg = load_config_for_env(env)
        # An env-selected config (SAFO_HEAVY_CONFIG) is validated, but it can never make the machine local: the
        # PreToolUse guard cannot see an environment exported by an earlier shell call. Local needs the default file.
        judged = load_config_for_env(env, ignore_named=True) if env.get("SAFO_HEAVY_CONFIG", "") else cfg
    except OSError as err:
        return MachineOffload(
            MODE_INVALID,
            MODE_SOURCE_FILE,
            _mode_detail(f"heavy-work config: {err.strerror or type(err).__name__}"),
            unreadable=isinstance(err, PermissionError),
        )
    except (SafoError, UnicodeError, ValueError, RecursionError) as err:
        return MachineOffload(MODE_INVALID, MODE_SOURCE_FILE, _mode_detail(str(err) or type(err).__name__))
    if override is not None:
        probe_only = override == MODE_LOCAL and not (routes_local(judged) and routes_local(cfg))
        return MachineOffload(override, MODE_SOURCE_ENV, config=cfg, probe_only=probe_only)
    if routes_local(judged):
        return MachineOffload(MODE_LOCAL, MODE_SOURCE_FILE, config=cfg)
    return MachineOffload(MODE_REMOTE, MODE_SOURCE_DEFAULT, config=cfg)


def machine_offload_mode(env: Mapping[str, str]) -> str:
    """Just the mode string: `remote`, `local` or `invalid` (see `machine_offload`)."""
    return machine_offload(env).mode


# -- the job and the adapters -------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Job:
    checkout: Path
    command: tuple[str, ...]
    limits: Limits
    fetch: tuple[str, ...] = ()
    with_uncommitted: bool = False
    backend: str = ""
    worktree: Path | None = None


class Adapter(ABC):
    """Where heavy work runs. To add a target (a cluster pool): subclass this, register a factory in `ADAPTERS`, and add
    whatever settings it needs to `parse_config`. Every method returns argument lists, never shell strings."""

    name: str = ""
    local: bool = False  # a local adapter runs niced and one at a time (the lock file)

    @abstractmethod
    def plan_argv(self, job: Job) -> list[str] | None:
        """A command that prints what would be sent and run and connects nowhere, or None when there is none."""

    @abstractmethod
    def run_argv(self, job: Job) -> list[str]:
        """The command that does the work."""

    @abstractmethod
    def environment(self, job: Job) -> dict[str, str]:
        """Environment names to set for the child; the rest comes from the caller's environment."""

    def wall_seconds(self, job: Job) -> float:
        return float(job.limits.timeout) + WALL_SLACK_SECONDS

    def unavailable(self, returncode: int, *, planning: bool) -> str | None:
        """Why the target is unavailable ('unreachable', 'busy', 'refused'), or None when the exit is the job's own."""
        return None


class RaRemoteAdapter(Adapter):
    name = TARGET_RA_REMOTE

    def __init__(self, settings: RaRemoteSettings) -> None:
        self.settings = settings

    @staticmethod
    def _exclude_roots(job: Job) -> tuple[Path, ...]:
        return (job.checkout, job.worktree) if job.worktree is not None else (job.checkout,)

    def _binary(self, *, exclude_roots: Sequence[Path] = ()) -> str:
        cmd = self.settings.command
        if "/" in cmd:
            if not os.path.isabs(cmd):
                refuse(f"the ra-remote command '{cmd}' must be a bare name or an absolute path")
            found = _trusted_exec_path(Path(cmd), exclude_roots=exclude_roots)
            if found is None:
                refuse(f"the ra-remote command '{cmd}' is not a trusted executable outside the worktree")
            return found
        seen: set[Path] = set()
        for entry in os.environ.get("PATH", "").split(os.pathsep):
            if not entry or not os.path.isabs(entry):
                continue
            folder = Path(entry)
            if folder in seen:
                continue
            seen.add(folder)
            found = _trusted_exec_path(folder / cmd, exclude_roots=exclude_roots)
            if found is not None:
                return found
        refuse(f"the ra-remote command '{cmd}' is not a trusted executable on PATH")

    def _argv(self, job: Job, *, plan: bool) -> list[str]:
        limits = job.limits
        argv = [self._binary(exclude_roots=self._exclude_roots(job))]
        backend = job.backend or self.settings.backend
        if backend:
            argv += ["--backend", backend]
        argv += [
            "--timeout",
            str(limits.timeout),
            "--cpus",
            str(limits.cpus),
            "--memory",
            limits.memory,
        ]
        if limits.profile:
            argv += ["--profile", limits.profile]
        else:
            argv += ["--py", limits.python]
        if limits.wait_seconds > 0:
            argv += ["--wait", str(limits.wait_seconds)]
        if limits.no_deps:
            argv.append("--no-deps")
        elif limits.no_editable:
            argv.append("--no-editable")
        for rel in job.fetch:
            argv += ["--fetch", rel]
        if job.with_uncommitted:
            argv.append("--with-uncommitted")
        if plan:
            argv.append("--plan")
        return [*argv, str(job.checkout), "--", *job.command]

    def probe_argv(self, backend: str = "", *, exclude_roots: Sequence[Path] = ()) -> list[str]:
        chosen = backend or self.settings.backend
        binary = self._binary(exclude_roots=exclude_roots)
        if chosen:
            return [binary, "--backend", chosen, "--probe"]
        return [binary, "--probe"]

    def plan_argv(self, job: Job) -> list[str] | None:
        return self._argv(job, plan=True)

    def run_argv(self, job: Job) -> list[str]:
        return self._argv(job, plan=False)

    def environment(self, job: Job) -> dict[str, str]:
        s = self.settings
        pairs = {"RA_RUNNER_HOST": s.host, "RA_RUNNER_KEY": os.path.expanduser(s.key), "RA_RUNNER_USER": s.user}
        return {name: value for name, value in pairs.items() if value}

    def wall_seconds(self, job: Job) -> float:
        return float(job.limits.timeout + job.limits.wait_seconds) + WALL_SLACK_SECONDS

    def unavailable(self, returncode: int, *, planning: bool) -> str | None:
        # ra-remote: 255 ssh failure (runner unreachable), 75 runner busy or disk low, 2 refused locally
        if returncode == 255:
            return "unreachable"
        if returncode == 75:
            return "busy"
        if planning and returncode != 0:
            return "refused"
        return None


def _enclosing_repo_roots(path: Path) -> list[Path]:
    """All enclosing git repository or worktree roots (directories containing a `.git` entry) up to `/`."""
    try:
        cur = Path(os.path.realpath(path))
    except OSError:
        return []
    found: list[Path] = []
    while True:
        try:
            os.lstat(cur / ".git")
            found.append(cur)
        except OSError:
            pass
        if cur == cur.parent:
            break
        cur = cur.parent
    return found


def _under_excluded(path: Path, exclude_roots: Sequence[Path]) -> bool:
    try:
        real = Path(os.path.realpath(path))
        bases: list[Path] = [Path(os.path.realpath(os.getcwd()))]
        for root in exclude_roots:
            bases.append(Path(os.path.realpath(root)))
    except OSError:
        return True
    if _enclosing_repo_roots(real.parent) or _enclosing_repo_roots(path.parent):
        return True
    roots: list[Path] = list(bases)
    for base in bases:
        roots.extend(_enclosing_repo_roots(base))
    return any(path == root or path.is_relative_to(root) or real == root or real.is_relative_to(root) for root in roots)


def _trusted_exec_path(path: Path, *, exclude_roots: Sequence[Path] = ()) -> str | None:
    """Verify an absolute executable path by walking every component with O_NOFOLLOW from root."""
    if not path.is_absolute() or ".." in path.parts or len(path.parts) < 2 or path.parts[0] != "/":
        return None
    if _under_excluded(path, exclude_roots):
        return None
    uid = os.geteuid()
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    parts = path.parts
    parents = parts[1:-1]
    leaf = parts[-1]
    dir_fd = -1
    try:
        dir_fd = os.open(parts[0], dir_flags)
        root_st = os.fstat(dir_fd)
        if (
            not stat.S_ISDIR(root_st.st_mode)
            or root_st.st_uid not in (0, uid)
            or root_st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        ):
            return None
        for idx, part in enumerate(parents):
            next_fd = os.open(part, dir_flags, dir_fd=dir_fd)
            os.close(dir_fd)
            dir_fd = next_fd
            st = os.fstat(dir_fd)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, uid):
                return None
            is_last_parent = idx == len(parents) - 1
            sticky_root = bool(st.st_mode & stat.S_ISVTX) and st.st_uid == 0
            if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH) and (is_last_parent or not sticky_root):
                return None
        file_fd = os.open(leaf, file_flags, dir_fd=dir_fd)
        try:
            fst = os.fstat(file_fd)
        finally:
            os.close(file_fd)
    except OSError:
        return None
    finally:
        if dir_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(dir_fd)
    if (
        not stat.S_ISREG(fst.st_mode)
        or fst.st_uid not in (0, uid)
        or fst.st_mode & (stat.S_IWGRP | stat.S_IWOTH | stat.S_ISUID | stat.S_ISGID)
        or not (fst.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
        or not os.access(path, os.X_OK)
    ):
        return None
    return str(path)


def _trusted_ai_run(*, exclude_roots: Sequence[Path] = ()) -> str | None:
    """Return a trusted `ai-run` executable when a user systemd session bus is reachable, else None."""
    if os.environ.get("SAFO_LOCAL_NO_AI_RUN"):
        return None
    if not (os.environ.get("DBUS_SESSION_BUS_ADDRESS") or Path(f"/run/user/{os.geteuid()}/bus").exists()):
        return None
    dirs: list[Path] = [Path(e) for e in os.environ.get("PATH", "").split(os.pathsep) if e and os.path.isabs(e)]
    dirs.append(Path.home() / ".local" / "bin")
    seen: set[Path] = set()
    for folder in dirs:
        if folder in seen:
            continue
        seen.add(folder)
        found = _trusted_exec_path(folder / "ai-run", exclude_roots=exclude_roots)
        if found is not None:
            return found
    return None


@dataclass(frozen=True)
class TunnelStatus:
    """Sanitized result of a bounded read-only tunnel health check."""

    state: str
    guidance: str


def _resolve_trusted_tunnel_binary(path: Path, *, exclude_roots: Sequence[Path] = ()) -> str | None:
    """Verify an absolute tunnel-client executable with descriptor walks from root.

    Follows bounded root-or-self-owned symlinks (e.g. Debian alternatives chains) by re-verifying
    every hop and every ancestor directory from root with O_NOFOLLOW, and accepts root:root 0775
    binaries packaged by vendor installers while rejecting any group/world write by non-root accounts.
    """
    uid = os.geteuid()
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    current = path
    for _ in range(MAX_SYMLINK_HOPS + 1):
        if not current.is_absolute() or ".." in current.parts or len(current.parts) < 2 or current.parts[0] != "/":
            return None
        if _under_excluded(current, exclude_roots):
            return None
        parts = current.parts
        parents = parts[1:-1]
        leaf = parts[-1]
        dir_fd = -1
        next_target: Path | None = None
        try:
            dir_fd = os.open(parts[0], dir_flags)
            root_st = os.fstat(dir_fd)
            root_group_only = root_st.st_uid == 0 and root_st.st_gid == 0
            if (
                not stat.S_ISDIR(root_st.st_mode)
                or root_st.st_uid not in (0, uid)
                or (root_st.st_mode & stat.S_IWOTH)
                or ((root_st.st_mode & stat.S_IWGRP) and not root_group_only)
            ):
                return None
            for idx, part in enumerate(parents):
                next_fd = os.open(part, dir_flags, dir_fd=dir_fd)
                os.close(dir_fd)
                dir_fd = next_fd
                st = os.fstat(dir_fd)
                if not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, uid):
                    return None
                is_last_parent = idx == len(parents) - 1
                sticky_root = bool(st.st_mode & stat.S_ISVTX) and st.st_uid == 0
                grp_root = st.st_uid == 0 and st.st_gid == 0
                if (st.st_mode & stat.S_IWOTH) and (is_last_parent or not sticky_root):
                    return None
                if (st.st_mode & stat.S_IWGRP) and not grp_root and (is_last_parent or not sticky_root):
                    return None
            lst = os.stat(leaf, dir_fd=dir_fd, follow_symlinks=False)
            if stat.S_ISLNK(lst.st_mode):
                if lst.st_uid not in (0, uid):
                    return None
                raw_link = os.readlink(leaf, dir_fd=dir_fd)
                if not raw_link or "\x00" in raw_link:
                    return None
                if os.path.isabs(raw_link):
                    next_target = Path(os.path.normpath(raw_link))
                else:
                    next_target = Path(os.path.normpath(str(Path(*parts[:-1]) / raw_link)))
            else:
                file_fd = os.open(leaf, file_flags, dir_fd=dir_fd)
                try:
                    fst = os.fstat(file_fd)
                finally:
                    os.close(file_fd)
                file_grp_root = fst.st_uid == 0 and fst.st_gid == 0
                if (
                    not stat.S_ISREG(fst.st_mode)
                    or fst.st_uid not in (0, uid)
                    or (fst.st_mode & (stat.S_ISUID | stat.S_ISGID | stat.S_IWOTH))
                    or ((fst.st_mode & stat.S_IWGRP) and not file_grp_root)
                    or not (fst.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
                    or not os.access(current, os.X_OK)
                ):
                    return None
                if _under_excluded(current, exclude_roots):
                    return None
                return str(current)
        except OSError:
            return None
        finally:
            if dir_fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(dir_fd)
        if next_target is None:
            return None
        current = next_target
    return None


def _trusted_tunnel_binary(*, exclude_roots: Sequence[Path] = ()) -> str | None:
    """Locate a trusted `twingate` binary ONLY in fixed system directories (never caller PATH)."""
    seen: set[Path] = set()
    for folder in TUNNEL_SEARCH_DIRS:
        if folder in seen or not folder.is_absolute():
            continue
        seen.add(folder)
        found = _resolve_trusted_tunnel_binary(folder / "twingate", exclude_roots=exclude_roots)
        if found is not None:
            return found
    return None


def check_tunnel_status(*, exclude_roots: Sequence[Path] = ()) -> TunnelStatus:
    """Run a bounded read-only `twingate status` check and return a sanitized classification.

    Never echoes raw subprocess output and never reports `not-running` as a confirmed host outage,
    because restricted sandboxes cause `twingate status` to print `not-running` even while the host
    daemon is online.
    """
    binary = _trusted_tunnel_binary(exclude_roots=exclude_roots)
    if binary is None:
        return TunnelStatus(
            state="unavailable",
            guidance=(
                "Trusted twingate client binary was not found. Check Twingate client and connector routing on the "
                "host first (another reachable homelab service does not prove Twingate connectivity to a different "
                "connector or resource), then check runner host DHCP lease and sshd."
            ),
        )
    tunnel_env = {
        "PATH": "/usr/bin:/bin",
        "LC_ALL": "C",
    }
    try:
        ran = idea_gate_io.run_bounded(
            [binary, "status"],
            env=tunnel_env,
            out_cap=TUNNEL_CHECK_MAX_BYTES,
            err_cap=TUNNEL_CHECK_MAX_BYTES,
            timeout=TUNNEL_CHECK_SECONDS,
        )
    except SafoError:
        return TunnelStatus(
            state="unverified",
            guidance=(
                "Tunnel status check could not start (possible sandbox or permission restriction). Verify on the host "
                "first with 'twingate status', check Twingate connector/resource routing (another reachable homelab "
                "service does not prove Twingate connectivity to a different connector or resource), and check runner "
                "host DHCP lease and sshd."
            ),
        )
    if ran.timed_out:
        return TunnelStatus(
            state="timeout",
            guidance=(
                "twingate status timed out. Verify Twingate on the host with 'twingate status' (restart with "
                "'sudo systemctl restart twingate' if stuck), check Twingate connector/resource routing (another "
                "reachable homelab service does not prove Twingate connectivity to a different connector or "
                "resource), and check runner host DHCP lease and sshd."
            ),
        )
    if ran.out_capped or ran.err_capped:
        return TunnelStatus(
            state="unverified",
            guidance=(
                "twingate status output exceeded the bounded limit. Verify Twingate on the host first with "
                "'twingate status', check Twingate connector/resource routing (another reachable homelab service does "
                "not prove Twingate connectivity to a different connector or resource), and check runner host DHCP "
                "lease and sshd."
            ),
        )
    cleaned = _ANSI_RE.sub("", ran.out.decode("utf-8", "replace"))
    lines = [ln.strip().lower() for ln in cleaned.splitlines() if ln.strip()]
    status_word = lines[0] if len(lines) == 1 else ""
    if ran.rc == 0 and status_word == "online":
        return TunnelStatus(
            state="online",
            guidance=(
                "Twingate client reports online, yet the runner is unreachable. Check Twingate connector/resource "
                "routing for this target first (another reachable homelab service does not prove Twingate "
                "connectivity to a different connector or resource); if online-but-timing-out, run "
                "'sudo systemctl restart twingate' on the host, then check runner host power, DHCP lease, and sshd."
            ),
        )
    if status_word == "not-running":
        return TunnelStatus(
            state="not-running-or-sandboxed",
            guidance=(
                "twingate status reported not-running (this occurs both when the daemon is stopped and inside a "
                "restricted sandbox where the host daemon is unreachable; do not treat this as confirmed downtime). "
                "Verify on the host with 'twingate status', start/authenticate or run "
                "'sudo systemctl restart twingate' if needed, check connector/resource routing (another reachable "
                "homelab service does not prove Twingate connectivity to a different connector or resource), and "
                "check runner host DHCP lease and sshd."
            ),
        )
    if ran.rc == 0 and status_word in _TUNNEL_OFFLINE_TOKENS:
        return TunnelStatus(
            state="offline",
            guidance=(
                "Twingate client is not online. Authenticate or reconnect Twingate on the host until "
                "'twingate status' reports online, check connector/resource routing (another reachable homelab "
                "service does not prove Twingate connectivity to a different connector or resource), and verify "
                "runner host DHCP lease and sshd."
            ),
        )
    return TunnelStatus(
        state="unverified",
        guidance=(
            "Tunnel status could not be verified (command error or sandbox restriction). Verify Twingate on the host "
            "first with 'twingate status' (another reachable homelab service does not prove Twingate connectivity to "
            "a different connector or resource; restart with 'sudo systemctl restart twingate' if "
            "online-but-timing-out), then check runner host DHCP lease and sshd."
        ),
    )


def _is_unsupported_probe_output(out_text: str, err_text: str) -> bool:
    """True only when stdout is empty and stderr consists strictly of optional harmless per-user fallback warnings
    (max 2) followed by either an exact unknown/unrecognized/invalid `--probe` option error or a standard argparse
    `usage: ...` line plus `error: unrecognized arguments: --probe`."""
    if out_text.strip():
        return False
    lines = [ln.strip() for ln in err_text.splitlines() if ln.strip()]
    if not lines:
        return False
    idx = 0
    while idx < len(lines) and idx < 2 and _PROBE_WARNING_LINE.fullmatch(lines[idx]):
        idx += 1
    rest = lines[idx:]
    if len(rest) == 1:
        return bool(_UNSUPPORTED_PROBE_LINE.fullmatch(rest[0]))
    if len(rest) == 2:
        return bool(_PROBE_USAGE_LINE.match(rest[0]) and _UNSUPPORTED_PROBE_ARGPARSE_LINE.fullmatch(rest[1]))
    return False


def _is_unsupported_option_output(lines: Sequence[str], flag: str) -> bool:
    """True only when `lines` (ignoring up to 2 harmless per-user fallback warnings) indicate `ra-remote`
    rejected `flag` as an unknown/unrecognized/invalid option, including wrapped multiline argparse usage."""
    escaped = re.escape(flag)
    opt_re = re.compile(
        rf"^(?:ra-remote:\s*)?(?:unknown|unrecognized|invalid)\s+option:?\s+['\"]?{escaped}['\"]?$",
        re.IGNORECASE,
    )
    argparse_re = re.compile(
        rf"^(?:[A-Za-z0-9._-]+:\s*)?error:\s+unrecognized arguments:\s+{escaped}$",
        re.IGNORECASE,
    )
    non_empty = [ln.rstrip("\r\n") for ln in lines if ln.strip()]
    if not non_empty:
        return False
    idx = 0
    while idx < len(non_empty) and idx < 2 and _PROBE_WARNING_LINE.fullmatch(non_empty[idx].strip()):
        idx += 1
    rest = non_empty[idx:]
    if len(rest) == 1:
        return bool(opt_re.fullmatch(rest[0].strip()))
    if 2 <= len(rest) <= 21 and _PROBE_USAGE_LINE.match(rest[0].strip()) and argparse_re.fullmatch(rest[-1].strip()):
        return all(line[:1] in (" ", "\t") and not _PROBE_USAGE_LINE.match(line.strip()) for line in rest[1:-1])
    return False


def _read_bounded_fd(fd: int, limit: int) -> bytes:
    """Read up to `limit + 1` bytes from an open file descriptor."""
    chunks: list[bytes] = []
    total = 0
    while total <= limit:
        chunk = os.read(fd, min(65_536, limit + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


def _inspect_checkout_pyproject(checkout: Path) -> CheckoutPyproject:
    """Inspect `checkout`'s packaging files (`pyproject.toml`, `setup.py`, `setup.cfg`) safely and fail closed.

    Opens the checkout directory with O_NOFOLLOW, checks `setup.py`/`setup.cfg` without following symlinks,
    and reads `pyproject.toml` with O_NOFOLLOW + O_NONBLOCK + fstat regular-file and size-cap checks before
    parsing with stdlib `tomllib`.
    """
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        dir_fd = os.open(checkout, dir_flags)
    except OSError:
        refuse("checkout directory could not be opened safely for packaging inspection")
    raw: bytes | None = None
    found_setup: list[tuple[str, str]] = []
    try:
        for setup_name in ("setup.py", "setup.cfg"):
            try:
                setup_fd = os.open(setup_name, file_flags, dir_fd=dir_fd)
            except FileNotFoundError:
                continue
            except OSError:
                refuse(f"{setup_name} in checkout is a symlink or cannot be opened safely")
            try:
                st = os.fstat(setup_fd)
                if not stat.S_ISREG(st.st_mode):
                    refuse(f"{setup_name} in checkout is a symlink or not a regular file")
                if st.st_size > MAX_PYPROJECT_BYTES:
                    refuse(f"{setup_name} in checkout exceeds maximum size ({MAX_PYPROJECT_BYTES} bytes)")
                raw_setup = _read_bounded_fd(setup_fd, MAX_PYPROJECT_BYTES)
            finally:
                os.close(setup_fd)
            if len(raw_setup) > MAX_PYPROJECT_BYTES:
                refuse(f"{setup_name} in checkout exceeds maximum size ({MAX_PYPROJECT_BYTES} bytes)")
            found_setup.append((setup_name, hashlib.sha256(raw_setup).hexdigest()))
        setup_files = tuple(found_setup)
        has_setup_file = bool(setup_files)
        try:
            py_fd = os.open("pyproject.toml", file_flags, dir_fd=dir_fd)
        except FileNotFoundError:
            return CheckoutPyproject(
                present=False, has_build_system=False, has_setup_file=has_setup_file, setup_files=setup_files
            )
        except OSError:
            refuse("pyproject.toml in checkout is a symlink or cannot be opened safely")
        try:
            fst = os.fstat(py_fd)
            if not stat.S_ISREG(fst.st_mode):
                refuse("pyproject.toml in checkout is not a regular file")
            if fst.st_size > MAX_PYPROJECT_BYTES:
                refuse(f"pyproject.toml in checkout exceeds maximum size ({MAX_PYPROJECT_BYTES} bytes)")
            raw = _read_bounded_fd(py_fd, MAX_PYPROJECT_BYTES)
        finally:
            os.close(py_fd)
    finally:
        os.close(dir_fd)

    if len(raw) > MAX_PYPROJECT_BYTES:
        refuse(f"pyproject.toml in checkout exceeds maximum size ({MAX_PYPROJECT_BYTES} bytes)")
    pyproject_sha256 = hashlib.sha256(raw).hexdigest()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        refuse("pyproject.toml in checkout is not valid UTF-8")
    try:
        parsed = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError, ValueError):
        refuse("pyproject.toml in checkout is not valid TOML")

    has_build_system = False
    if "build-system" in parsed:
        build_system = parsed["build-system"]
        if not isinstance(build_system, dict):
            refuse("pyproject.toml has a malformed [build-system] table")
        requires = build_system.get("requires")
        if requires is not None and (
            not isinstance(requires, list) or not all(isinstance(r, str) and bool(r.strip()) for r in requires)
        ):
            refuse("pyproject.toml has a malformed [build-system].requires entry")
        backend = build_system.get("build-backend")
        if backend is not None and (not isinstance(backend, str) or not backend.strip()):
            refuse("pyproject.toml has a malformed [build-system].build-backend entry")
        has_build_system = bool(requires) or bool(backend)

    required_tools: tuple[str, ...] = ()
    if "tool" in parsed:
        tool_tbl = parsed["tool"]
        if not isinstance(tool_tbl, dict):
            refuse("pyproject.toml has a malformed [tool] table")
        if "safo" in tool_tbl:
            safo_tbl = tool_tbl["safo"]
            if not isinstance(safo_tbl, dict):
                refuse("pyproject.toml has a malformed [tool.safo] table")
            if "suite" in safo_tbl:
                suite_tbl = safo_tbl["suite"]
                if not isinstance(suite_tbl, dict):
                    refuse("pyproject.toml has a malformed [tool.safo.suite] table")
                unknown = sorted(set(suite_tbl) - {"required_tools"})
                if unknown:
                    refuse(f"pyproject.toml [tool.safo.suite] has unknown key(s): {', '.join(unknown)}")
                if "required_tools" in suite_tbl:
                    required_tools = _validate_tool_list(
                        suite_tbl["required_tools"], "pyproject.toml [tool.safo.suite].required_tools"
                    )

    return CheckoutPyproject(
        present=True,
        has_build_system=has_build_system,
        has_setup_file=has_setup_file,
        required_tools=required_tools,
        setup_files=setup_files,
        pyproject_sha256=pyproject_sha256,
    )


def _verify_checkout_pyproject_unchanged(checkout: Path, baseline: CheckoutPyproject) -> None:
    """Re-inspect a live `--with-uncommitted` worktree right before transfer and fail closed on any drift."""
    current = _inspect_checkout_pyproject(checkout)
    if current != baseline:
        refuse("packaging metadata in worktree changed during the run; aborting before remote transfer")


class LocalAdapter(Adapter):
    name = TARGET_LOCAL
    local = True

    def plan_argv(self, job: Job) -> list[str] | None:
        return None

    def run_argv(self, job: Job) -> list[str]:
        excludes = (job.checkout, job.worktree) if job.worktree is not None else (job.checkout,)
        ai_run = _trusted_ai_run(exclude_roots=excludes)
        if ai_run is not None:
            return [ai_run, *job.command]
        nice = shutil.which("nice")
        if not nice:
            refuse("the nice command is not on PATH, so a local heavy job cannot be niced")
        return [nice, "-n", str(NICE_LEVEL), "--", *job.command]

    def environment(self, job: Job) -> dict[str, str]:
        return {}

    def wall_seconds(self, job: Job) -> float:
        return float(job.limits.timeout)


def _make_ra_remote(cfg: HeavyConfig) -> Adapter:
    for key, value in (("host", cfg.ra_remote.host), ("key", cfg.ra_remote.key), ("user", cfg.ra_remote.user)):
        if "REPLACE" in value:
            raise ConfigError(f"heavy_work.ra_remote.{key} is still a placeholder: set it in your own config")
    return RaRemoteAdapter(cfg.ra_remote)


# The extension point: target name -> factory. A future pool target registers here.
ADAPTERS: dict[str, Callable[[HeavyConfig], Adapter]] = {
    TARGET_RA_REMOTE: _make_ra_remote,
    TARGET_LOCAL: lambda cfg: LocalAdapter(),
}


def make_adapter(cfg: HeavyConfig) -> Adapter:
    factory = ADAPTERS.get(cfg.target)
    if factory is None:
        known = ", ".join(sorted(ADAPTERS))
        raise ConfigError(f"unknown heavy-work target '{output.line(cfg.target)}' (known: {known})")
    return factory(cfg)


# -- git: the exact commit in a detached checkout -----------------------------------------------------------------


def _git_bytes(cwd: Path, *args: str) -> bytes:
    """git on a worktree that may be an untrusted checkout, through `safegit` (no fsmonitor, no hooks, pinned git)."""
    try:
        done = safegit.run(cwd, *args, timeout=GIT_TIMEOUT, text=False, user_config=True)
    except gitconfig.GitConfigRefused as err:
        refuse(str(err))
    except safegit.GitUnavailable as err:
        refuse(str(err))
    if done.returncode != 0:
        refuse(f"git {args[0]} failed")
    return done.stdout if isinstance(done.stdout, bytes) else os.fsencode(done.stdout)


def git(cwd: Path, *args: str) -> str:
    """git on a worktree that may be an untrusted checkout, through `safegit` (no fsmonitor, no hooks, pinned git)."""
    return os.fsdecode(_git_bytes(cwd, *args)).strip()


def resolve_worktree(arg: str) -> Path:
    try:
        real = Path(arg).resolve(strict=True)
    except (OSError, RuntimeError, ValueError):
        refuse("the worktree path does not exist")
    if not real.is_dir():
        refuse("the worktree is not a directory")
    top = Path(git(real, "rev-parse", "--show-toplevel")).resolve()
    if top != real:
        refuse("the path is not the root of a git worktree")
    return real


def resolve_commit(worktree: Path, ref: str) -> str:
    if not ref or ref.startswith("-") or _CONTROL.search(ref) or len(ref) > 200:
        refuse("the commit is not a usable revision")
    sha = git(worktree, "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}")
    if not _HEX_SHA.fullmatch(sha):
        refuse("git did not return a commit id")
    return sha


def checkout_root(cfg: HeavyConfig) -> Path:
    return Path(os.path.expanduser(cfg.checkout_root))


def strictly_under(path: Path, root: Path) -> bool:
    return path != root and path.is_relative_to(root)


def _same_repo(a: Path, b: Path) -> bool:
    common = [Path(git(p, "rev-parse", "--path-format=absolute", "--git-common-dir")).resolve() for p in (a, b)]
    return common[0] == common[1]


def _verified(checkout: Path, root_real: Path, worktree: Path, sha: str) -> bool:
    if checkout.is_symlink() or not checkout.is_dir() or checkout.resolve().parent != root_real:
        refuse("the checkout location is a link or not a directory inside the allowed folder")
    if git(checkout, "rev-parse", "HEAD") != sha or not _same_repo(checkout, worktree):
        refuse("a checkout with this name exists but is not this repository at this commit")
    if git(checkout, "status", "--porcelain", "--untracked-files=all", "--ignored"):
        refuse("the suite checkout is not clean")
    # Index flags can hide changes from both status and diff.
    entries = _git_bytes(checkout, "ls-files", "-v", "-z").split(b"\0")
    if entries.pop() or any(not entry.startswith(b"H ") for entry in entries):
        refuse("the suite checkout is not clean")
    git(checkout, "diff", "--no-ext-diff", "--quiet", "HEAD")
    git(checkout, "diff", "--cached", "--no-ext-diff", "--quiet", "HEAD")
    return True


def _verify_private_root(root: Path, *, create: bool) -> bool:
    """Verify `root` has no symlink below HOME, is owned by this user and closed to others' writes.

    Returns False only when `create=False` and `root` does not exist yet.
    """
    home = Path.home()
    here = root
    while here != here.parent and here != home:
        if here.is_symlink():
            refuse("the allowed folder, or a folder above it, is a link")
        here = here.parent
    if not create and not root.exists() and not root.is_symlink():
        return False
    if create:
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        dir_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        refuse("the allowed folder is not a real directory owned by this user and closed to others' writes")
    try:
        info = os.fstat(dir_fd)
    finally:
        os.close(dir_fd)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        refuse("the allowed folder is not a directory owned by this user and closed to others' writes")
    return True


def private_root(root: Path) -> None:
    """The allowed folder must be a real directory (no link in its path below the home folder) owned by this user and
    closed to others' writes, before a checkout is made or reused in it."""
    _verify_private_root(root, create=True)


def ensure_checkout(worktree: Path, sha: str, root: Path) -> Path:
    """A detached checkout of `sha` under `root`, named by the commit; made once and reused. The caller is untouched."""
    private_root(root)
    root_real = root.resolve()
    checkout = root_real / f"suite-{sha[:16]}"
    if checkout.is_symlink() or checkout.exists():
        _verified(checkout, root_real, worktree, sha)
        return checkout
    try:
        git(worktree, "worktree", "add", "--detach", str(checkout), sha)
    except Refused:
        if checkout.exists():  # another run made it first
            _verified(checkout, root_real, worktree, sha)
            return checkout
        raise
    _verified(checkout, root_real, worktree, sha)
    _write_managed_marker(checkout, sha)
    return checkout


def _write_managed_marker(checkout: Path, sha: str) -> None:
    """Record managed provenance inside the worktree's gitdir (never inside the working tree)."""
    if not _HEX_SHA.fullmatch(sha):
        refuse("invalid commit id for suite checkout marker")
    gitdir = _read_worktree_gitdir(checkout)
    if gitdir is None:
        refuse("could not verify linked gitdir for suite checkout")
    uid = os.geteuid()
    dir_fd = -1
    marker_fd = -1
    try:
        dir_fd = os.open(gitdir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        dst = os.fstat(dir_fd)
        if not stat.S_ISDIR(dst.st_mode) or dst.st_uid != uid:
            refuse("suite checkout gitdir ownership check failed")
        marker_fd = os.open(
            MANAGED_MARKER_NAME,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=dir_fd,
        )
        mst = os.fstat(marker_fd)
        if not stat.S_ISREG(mst.st_mode) or mst.st_uid != uid:
            refuse("suite checkout provenance marker is not a regular file owned by this user")
        payload = f"safo-suite {sha}\n".encode("ascii")
        view = memoryview(payload)
        while view:
            written = os.write(marker_fd, view)
            view = view[written:]
    except OSError as err:
        refuse(f"could not record suite checkout provenance ({err.strerror or type(err).__name__})")
    finally:
        if marker_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(marker_fd)
        if dir_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(dir_fd)


def _is_managed_suite_worktree(checkout: Path, gitdir: Path, head_sha: str) -> bool:
    """True only when `checkout` matches `suite-<16hex>`, HEAD matches its prefix, and gitdir holds our marker."""
    if not _SUITE_CHECKOUT_NAME.fullmatch(checkout.name) or not _HEX_SHA.fullmatch(head_sha):
        return False
    expected_prefix = checkout.name[len("suite-") :]
    if not head_sha.startswith(expected_prefix):
        return False
    uid = os.geteuid()
    dir_fd = -1
    marker_fd = -1
    try:
        dir_fd = os.open(gitdir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        dst = os.fstat(dir_fd)
        if not stat.S_ISDIR(dst.st_mode) or dst.st_uid != uid:
            return False
        marker_fd = os.open(
            MANAGED_MARKER_NAME,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            dir_fd=dir_fd,
        )
        mst = os.fstat(marker_fd)
        if (
            not stat.S_ISREG(mst.st_mode)
            or mst.st_uid != uid
            or (mst.st_mode & (stat.S_IWGRP | stat.S_IWOTH))
            or mst.st_size > MAX_MANAGED_MARKER_BYTES
        ):
            return False
        raw = os.read(marker_fd, MAX_MANAGED_MARKER_BYTES + 1)
    except OSError:
        return False
    finally:
        if marker_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(marker_fd)
        if dir_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(dir_fd)
    if len(raw) > MAX_MANAGED_MARKER_BYTES:
        return False
    try:
        marker_text = raw.decode("ascii")
    except UnicodeDecodeError:
        return False
    if marker_text != f"safo-suite {head_sha}\n":
        return False
    try:
        live_head = safegit.run(
            checkout, "rev-parse", "--verify", "HEAD", timeout=GIT_TIMEOUT, text=True, user_config=True
        )
    except (gitconfig.GitConfigRefused, safegit.GitUnavailable, OSError):
        return False
    if live_head.returncode != 0:
        return False
    return str(live_head.stdout).strip() == head_sha


def _is_clean_suite_checkout(checkout: Path) -> bool:
    """True only when `checkout` has no modified, staged, untracked, ignored, or index-hidden files (fail closed)."""
    try:
        status = safegit.run(
            checkout,
            "status",
            "--porcelain",
            "--untracked-files=all",
            "--ignored",
            timeout=GIT_TIMEOUT,
            text=False,
            user_config=True,
        )
        if status.returncode != 0 or status.stdout:
            return False
        ls_files = safegit.run(checkout, "ls-files", "-v", "-z", timeout=GIT_TIMEOUT, text=False, user_config=True)
        if ls_files.returncode != 0:
            return False
        raw_entries = ls_files.stdout if isinstance(ls_files.stdout, bytes) else os.fsencode(ls_files.stdout)
        entries = raw_entries.split(b"\0")
        if entries.pop() or any(not entry.startswith(b"H ") for entry in entries):
            return False
        diff_wt = safegit.run(
            checkout, "diff", "--no-ext-diff", "--quiet", "HEAD", timeout=GIT_TIMEOUT, text=False, user_config=True
        )
        if diff_wt.returncode != 0:
            return False
        diff_idx = safegit.run(
            checkout,
            "diff",
            "--cached",
            "--no-ext-diff",
            "--quiet",
            "HEAD",
            timeout=GIT_TIMEOUT,
            text=False,
            user_config=True,
        )
        return diff_idx.returncode == 0
    except (gitconfig.GitConfigRefused, safegit.GitUnavailable, OSError):
        return False


def _open_checkout_lock(directory: Path, name: str, *, create: bool) -> int | None:
    """Open the per-checkout advisory lock file for `suite-<16hex>` with O_NOFOLLOW."""
    if not _SUITE_CHECKOUT_NAME.fullmatch(name):
        refuse("invalid suite checkout lock name")
    flags = (os.O_RDWR | os.O_CREAT) if create else os.O_RDONLY
    try:
        fd = os.open(directory / f"checkout-{name}.lock", flags | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o600)
    except FileNotFoundError:
        if not create:
            return None
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
            refuse("the suite checkout lock is not a regular file owned by this user")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _read_worktree_gitdir(checkout: Path) -> Path | None:
    """Return the resolved gitdir for a linked git worktree, or None if not a valid linked worktree."""
    uid = os.geteuid()
    try:
        dir_fd = os.open(checkout, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        dst = os.fstat(dir_fd)
        if not stat.S_ISDIR(dst.st_mode) or dst.st_uid != uid:
            return None
        try:
            git_fd = os.open(".git", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)
        except OSError:
            return None
        try:
            fst = os.fstat(git_fd)
            if not stat.S_ISREG(fst.st_mode) or fst.st_uid != uid or fst.st_size > MAX_GIT_FILE_BYTES:
                return None
            raw = os.read(git_fd, MAX_GIT_FILE_BYTES + 1)
        finally:
            os.close(git_fd)
    except OSError:
        return None
    finally:
        os.close(dir_fd)
    if len(raw) > MAX_GIT_FILE_BYTES:
        return None
    try:
        text = raw.decode("utf-8").strip()
    except UnicodeDecodeError:
        return None
    if not text.startswith("gitdir:") or "\n" in text or "\r" in text:
        return None
    target_text = text[len("gitdir:") :].strip()
    if not target_text or _CONTROL.search(target_text):
        return None
    candidate = Path(target_text)
    if not candidate.is_absolute():
        candidate = checkout / candidate
    try:
        resolved = candidate.resolve(strict=True)
        gst = os.lstat(resolved)
    except (OSError, RuntimeError, ValueError):
        return None
    if not stat.S_ISDIR(gst.st_mode) or gst.st_uid != uid or resolved.parent.name != "worktrees":
        return None
    return resolved


def _is_git_worktree_locked(gitdir: Path) -> bool:
    """True when git's `locked` marker exists in `gitdir` or cannot be safely checked (fail closed)."""
    try:
        os.lstat(gitdir / "locked")
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return True


def _common_repo_for_gitdir(gitdir: Path) -> Path | None:
    """Resolve the owning repository working tree (or bare git dir) for a linked worktree gitdir."""
    uid = os.geteuid()
    common_git: Path | None = None
    try:
        gfd = os.open(gitdir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        gst = os.fstat(gfd)
        if not stat.S_ISDIR(gst.st_mode) or gst.st_uid != uid:
            return None
        try:
            cfd = os.open("commondir", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=gfd)
        except FileNotFoundError:
            common_git = gitdir.parent.parent
        except OSError:
            return None
        else:
            try:
                cst = os.fstat(cfd)
                if not stat.S_ISREG(cst.st_mode) or cst.st_uid != uid or cst.st_size > MAX_GIT_FILE_BYTES:
                    return None
                raw = os.read(cfd, MAX_GIT_FILE_BYTES + 1)
            finally:
                os.close(cfd)
            if len(raw) > MAX_GIT_FILE_BYTES:
                return None
            rel = raw.decode("utf-8", "strict").strip()
            if not rel or "\n" in rel or _CONTROL.search(rel):
                return None
            common_git = Path(rel) if os.path.isabs(rel) else (gitdir / rel)
    except (OSError, UnicodeDecodeError):
        return None
    finally:
        os.close(gfd)
    try:
        common_real = common_git.resolve(strict=True)
        st = os.lstat(common_real)
        head_st = os.lstat(common_real / "HEAD")
    except (OSError, RuntimeError, ValueError):
        return None
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != uid or not stat.S_ISREG(head_st.st_mode):
        return None
    if common_real.name == ".git" and common_real.parent.is_dir():
        return common_real.parent
    return common_real


@dataclass(frozen=True)
class _WorktreeInfo:
    head: str
    detached: bool
    locked: bool


def _porcelain_worktree_info(repo_cwd: Path) -> dict[Path, _WorktreeInfo] | None:
    """Parse `git worktree list --porcelain -z` for `repo_cwd`, or None on error (fail closed)."""
    try:
        done = safegit.run(
            repo_cwd, "worktree", "list", "--porcelain", "-z", timeout=GIT_TIMEOUT, text=False, user_config=True
        )
    except (gitconfig.GitConfigRefused, safegit.GitUnavailable, OSError):
        return None
    if done.returncode != 0:
        return None
    raw = done.stdout if isinstance(done.stdout, bytes) else os.fsencode(done.stdout)
    out: dict[Path, _WorktreeInfo] = {}
    current_path: Path | None = None
    head = ""
    detached = False
    locked = False
    for token in raw.split(b"\0"):
        if not token:
            if current_path is not None:
                out[current_path] = _WorktreeInfo(head=head, detached=detached, locked=locked)
                current_path = None
                head = ""
                detached = False
                locked = False
            continue
        text = os.fsdecode(token)
        if text.startswith("worktree "):
            with contextlib.suppress(OSError, RuntimeError, ValueError):
                current_path = Path(text[len("worktree ") :]).resolve(strict=False)
        elif text.startswith("HEAD "):
            head = text[len("HEAD ") :].strip()
        elif text == "detached":
            detached = True
        elif text == "locked" or text.startswith("locked "):
            locked = True
    if current_path is not None:
        out[current_path] = _WorktreeInfo(head=head, detached=detached, locked=locked)
    return out


def _active_pids_using(target: Path) -> list[int]:
    """Return current-user PIDs (excluding self) whose cwd or cmdline references `target`."""
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return []
    try:
        target_str = str(target.resolve(strict=False))
    except (OSError, RuntimeError, ValueError):
        return []
    target_prefix = target_str + os.sep
    my_uid = os.geteuid()
    my_pid = os.getpid()
    active: list[int] = []
    try:
        entries = list(os.scandir(proc_root))
    except OSError:
        return []
    for entry in entries:
        if not (entry.name.isascii() and entry.name.isdigit()):
            continue
        pid = int(entry.name)
        if pid == my_pid:
            continue
        try:
            st = entry.stat(follow_symlinks=False)
            if st.st_uid != my_uid:
                continue
        except OSError:
            continue
        matched = False
        try:
            cwd = os.readlink(f"/proc/{pid}/cwd")
            if cwd == target_str or cwd.startswith(target_prefix):
                matched = True
        except OSError:
            pass
        if not matched:
            try:
                with open(f"/proc/{pid}/cmdline", "rb") as fh:
                    raw_cmd = fh.read(65_536)
                for part in raw_cmd.split(b"\0"):
                    if not part:
                        continue
                    arg = os.fsdecode(part)
                    if arg == target_str or arg.startswith(target_prefix):
                        matched = True
                        break
            except OSError:
                pass
        if matched:
            active.append(pid)
    return sorted(active)


def _dir_size_bytes(
    path: Path,
    *,
    max_entries: int | None = None,
    max_bytes: int | None = None,
    max_seconds: float | None = None,
) -> int | None:
    """Measure regular-file bytes under `path` without following symlinks or double-counting hardlinks.

    Enumerates incrementally via `os.scandir` and returns None when the bounded entry, byte, or wall-time
    budget is exceeded so one oversized directory cannot stall or exhaust memory during `safo-suite prune`.
    """
    entry_limit = MAX_SIZE_SCAN_ENTRIES if max_entries is None else max_entries
    byte_limit = MAX_SIZE_SCAN_BYTES if max_bytes is None else max_bytes
    time_limit = MAX_SIZE_SCAN_SECONDS if max_seconds is None else max_seconds
    total = 0
    entries = 0
    deadline = time.monotonic() + time_limit
    seen: set[tuple[int, int]] = set()
    stack: list[Path | str] = [path]
    while stack:
        if time.monotonic() > deadline:
            return None
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    entries += 1
                    if entries > entry_limit or time.monotonic() > deadline:
                        return None
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if stat.S_ISDIR(st.st_mode):
                        stack.append(entry.path)
                    elif stat.S_ISREG(st.st_mode):
                        key = (st.st_dev, st.st_ino)
                        if key not in seen:
                            seen.add(key)
                            total += st.st_size
                            if total > byte_limit:
                                return None
        except OSError:
            continue
    return total


def _format_bytes(size: int) -> str:
    value = float(size)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if value < 1024.0 or unit == "GiB":
            return f"{int(value)} B" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{size} B"  # pragma: no cover


def _format_optional_bytes(size: int | None) -> str:
    return _format_bytes(size) if size is not None else "size unavailable (scan limit reached)"


def _remove_managed_checkout(worktree: Path, checkout: Path, root_real: Path) -> bool:
    """Safely remove one clean, detached, verified managed `suite-<16hex>` worktree, then prune metadata."""
    if not _SUITE_CHECKOUT_NAME.fullmatch(checkout.name):
        return False
    if checkout.is_symlink() or not checkout.is_dir():
        return False
    try:
        resolved_checkout = checkout.resolve(strict=True)
        if resolved_checkout.parent != root_real:
            return False
    except (OSError, RuntimeError, ValueError):
        return False
    gitdir = _read_worktree_gitdir(checkout)
    if gitdir is None or _is_git_worktree_locked(gitdir):
        return False
    wt_map = _porcelain_worktree_info(worktree)
    if wt_map is None or resolved_checkout not in wt_map:
        return False
    info = wt_map[resolved_checkout]
    if info.locked:
        return False
    if not info.detached:
        warn(f"cleanup: skipping auto-cleanup for non-detached suite checkout {checkout}")
        return False
    if not _is_managed_suite_worktree(checkout, gitdir, info.head):
        return False
    if _active_pids_using(checkout):
        return False
    if not _is_clean_suite_checkout(checkout):
        warn(f"cleanup: skipping auto-cleanup for dirty suite checkout {checkout}")
        return False
    try:
        removed = safegit.run(
            worktree,
            "worktree",
            "remove",
            "--",
            str(checkout),
            timeout=GIT_TIMEOUT,
            text=True,
            user_config=True,
        )
        if removed.returncode != 0:
            warn(f"cleanup: git worktree remove failed for {checkout} (exit {removed.returncode})")
            return False
        safegit.run(worktree, "worktree", "prune", timeout=GIT_TIMEOUT, text=True, user_config=True)
    except (gitconfig.GitConfigRefused, safegit.GitUnavailable, OSError) as err:
        warn(f"cleanup: could not remove temporary checkout {checkout} ({err})")
        return False
    return not checkout.exists()


def uncommitted_notice(worktree: Path) -> bool:
    return bool(git(worktree, "status", "--porcelain"))


# -- logs, locks and streaming -------------------------------------------------------------------------------------


def log_dir() -> Path:
    return Path.home() / ".local" / "share" / "safo-dev" / "runner-logs"


def private_dir(path: Path, *, read_only: bool = False) -> Path:
    if path.is_symlink():
        refuse("the log folder is a link")
    if not path.exists():
        if read_only:
            return path
        path.mkdir(parents=True, mode=0o700)
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        refuse("the log folder is not a directory owned by this user and closed to others")
    if not read_only and stat.S_IMODE(info.st_mode) != 0o700:
        path.chmod(0o700)  # ours, and readable by others: close it (names and times of logs are not for them)
    return path


def open_log(directory: Path, sha: str) -> tuple[IO[bytes], Path]:
    stamp = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%SZ")
    path = directory / f"suite-{stamp}-{sha[:12]}-{secrets.token_hex(4)}.log"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    return os.fdopen(fd, "wb"), path


@contextlib.contextmanager
def local_slot(directory: Path, *, probe: bool = False) -> Iterator[bool]:
    """Try the slot without waiting. A probe reports a missing lock as free without creating it."""
    flags = os.O_RDONLY if probe else os.O_RDWR | os.O_CREAT
    try:
        fd = os.open(directory / LOCK_NAME, flags | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o600)
    except FileNotFoundError:
        if not probe:
            raise
        yield True
        return
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            refuse("the local job lock is not a regular file")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
            return
        try:
            yield True
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def stream(
    argv: Sequence[str],
    env: dict[str, str],
    cwd: Path | None,
    log: IO[bytes],
    wall: float,
    observe: Callable[[str], None] | None = None,
) -> int:
    """Run `argv` (never through a shell), copy every line to the log and the screen, return the exit code."""
    try:
        proc = subprocess.Popen(  # noqa: S603 - an argument list built by this module, no shell
            list(argv),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            env=env,
            cwd=cwd,
            start_new_session=True,
        )
    except OSError as err:
        refuse(f"the command could not start ({err.strerror or type(err).__name__})")
    timed_out = threading.Event()

    def kill_group() -> None:
        with contextlib.suppress(OSError):
            os.killpg(proc.pid, signal.SIGKILL)

    def expire() -> None:
        timed_out.set()
        kill_group()

    timer = threading.Timer(wall, expire)
    timer.daemon = True
    timer.start()
    written = 0
    try:
        pipe = proc.stdout
        if pipe is None:
            refuse("the command's output could not be read")
        for chunk in iter(lambda: pipe.readline(65_536), b""):
            text = chunk.decode("utf-8", "replace").rstrip("\r\n")
            safe = output.line(text)
            if written < MAX_LOG_BYTES:
                record = f"child: {safe}\n".encode()
                log.write(record)
                log.flush()
                written += len(record)
            if observe is not None:
                observe(text)
            output.write(sys.stdout, text)
        code = proc.wait()
    except BaseException:
        kill_group()
        proc.wait()
        raise
    finally:
        timer.cancel()
    if timed_out.is_set():
        return EXIT_TIMEOUT
    return code if code >= 0 else 128 + -code


# -- the command ---------------------------------------------------------------------------------------------------


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise Refused(f"usage: {message}")


def build_parser() -> argparse.ArgumentParser:
    p = _Parser(
        prog="safo-suite",
        allow_abbrev=False,
        usage=(
            "safo-suite [options] [WORKTREE] -- COMMAND [ARG...] | safo-suite prune [--dry-run] [--older-than-hours N]"
        ),
        description=(
            "Run one heavy command for a worktree on the configured heavy-work target, "
            "or prune stale suite-* worktrees."
        ),
    )
    p.add_argument("worktree", nargs="?", default=".", help="the worktree root (default: the current directory)")
    p.add_argument("--config", help="the heavy-work config (default: SAFO_HEAVY_CONFIG or ~/.config/safo/heavy.yaml)")
    p.add_argument("--commit", help="the commit to run (default: the worktree's HEAD)")
    p.add_argument(
        "--with-uncommitted",
        action="store_true",
        help="send the worktree's dirty files too (it must be under the dev folder)",
    )
    p.add_argument("--local", action="store_true", help="the one local fallback: run here, niced, one job at a time")
    p.add_argument("--plan-only", action="store_true", help="print the plan and stop")
    p.add_argument("--timeout", type=int, help="seconds for the command (5..7200)")
    p.add_argument("--cpus", type=int, help="CPU limit (1..16)")
    p.add_argument("--memory", help="memory limit, 1g..64g")
    p.add_argument("--py", help=f"Python for the dependency venv ({', '.join(PYTHONS)})")
    p.add_argument("--profile", help=f"named runner container profile ({', '.join(PROFILES)})")
    p.add_argument("--backend", help="force one named backend from the configured backend list")
    p.add_argument("--wait", type=int, help=f"wait up to SECS (0..{MAX_WAIT_SECONDS}) while runners are busy")
    p.add_argument("--no-deps", action="store_true", help="skip the dependency install")
    p.add_argument(
        "--no-editable",
        action="store_true",
        help="skip editable package install on the runner (run against source paths directly)",
    )
    p.add_argument(
        "--require-tool",
        action="append",
        default=[],
        help="require an extra tool during remote preflight; repeatable",
    )
    p.add_argument(
        "--probe",
        action="store_true",
        help="only probe configured runner backends (read-only); no worktree staging and no COMMAND",
    )
    p.add_argument(
        "--check", action="store_true", help="only check the target for the tools the tests need; no COMMAND"
    )
    p.add_argument("--no-preflight", action="store_true", help="skip the tool check before a remote run")
    p.add_argument("--no-compact", action="store_true", help="do not add compact pytest arguments")
    p.add_argument(
        "--fetch", action="append", default=[], help="a result file (relative path) to bring back; repeatable"
    )
    return p


def build_prune_parser() -> argparse.ArgumentParser:
    p = _Parser(
        prog="safo-suite prune",
        allow_abbrev=False,
        usage="safo-suite prune [--config FILE] [--dry-run] [--older-than-hours N]",
        description="Safely prune stale detached suite-* worktrees under the configured checkout root.",
    )
    p.add_argument("--config", help="the heavy-work config (default: SAFO_HEAVY_CONFIG or ~/.config/safo/heavy.yaml)")
    p.add_argument("--dry-run", action="store_true", help="report qualifying suite-* worktrees without removing them")
    p.add_argument(
        "--older-than-hours",
        type=float,
        default=DEFAULT_PRUNE_HOURS,
        help=f"only prune suite-* worktrees untouched for at least N hours (default: {DEFAULT_PRUNE_HOURS:g})",
    )
    return p


def _split_prune_argv(args: Sequence[str]) -> list[str] | None:
    """Return prune subcommand args when invoked as `safo-suite [--config F] prune ...`, else None."""
    if not args or "--" in args:
        return None
    if args[0] == "prune":
        return list(args[1:])
    idx = 0
    prefix: list[str] = []
    while idx < len(args):
        tok = args[idx]
        if tok == "--config" and idx + 1 < len(args):
            prefix.extend([tok, args[idx + 1]])
            idx += 2
            continue
        if tok.startswith("--config="):
            prefix.append(tok)
            idx += 1
            continue
        if tok == "prune":
            return [*prefix, *args[idx + 1 :]]
        return None
    return None


def run_prune(args: argparse.Namespace) -> int:
    """Safely prune stale, unlocked, inactive detached `suite-<16hex>` worktrees under checkout_root."""
    hours = args.older_than_hours
    if not isinstance(hours, (int, float)) or isinstance(hours, bool) or not math.isfinite(hours):
        refuse("--older-than-hours must be a finite number")
    if hours < 0.0 or hours > MAX_PRUNE_HOURS:
        refuse(f"--older-than-hours must be between 0 and {int(MAX_PRUNE_HOURS)}")
    cfg = load_config(args.config)
    root = checkout_root(cfg)
    if not _verify_private_root(root, create=False):
        mode = "prune (dry-run)" if args.dry_run else "prune"
        say(f"{mode}: checkout folder {root} does not exist; 0 suite worktree(s) found")
        return EXIT_OK
    root_real = root.resolve()
    logs = private_dir(log_dir(), read_only=args.dry_run)
    now = time.time()
    min_age_seconds = float(hours) * 3600.0
    uid = os.geteuid()
    porcelain_cache: dict[Path, dict[Path, _WorktreeInfo] | None] = {}
    affected_repos: set[Path] = set()
    removed = 0
    skipped = 0
    reclaimed = 0
    reclaimed_partial = False
    unmanaged = 0
    unmanaged_bytes = 0
    unmanaged_partial = False

    with os.scandir(root_real) as it:
        entries = sorted(it, key=lambda e: e.name)

    for entry in entries:
        if not _SUITE_CHECKOUT_NAME.fullmatch(entry.name):
            continue  # strict prefix+shape confinement: never touch non-suite-* worktrees or files
        entry_path = root_real / entry.name
        if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
            skipped += 1
            say(f"prune: skip {entry_path} (symlink or not a directory)")
            continue
        try:
            dir_st = os.lstat(entry_path)
            resolved_entry = entry_path.resolve(strict=True)
        except (OSError, RuntimeError, ValueError):
            skipped += 1
            say(f"prune: skip {entry_path} (cannot stat or resolve)")
            continue
        if not stat.S_ISDIR(dir_st.st_mode) or dir_st.st_uid != uid or resolved_entry.parent != root_real:
            skipped += 1
            say(f"prune: skip {entry_path} (ownership or confinement check failed)")
            continue
        newest_mtime = dir_st.st_mtime
        with contextlib.suppress(OSError):
            newest_mtime = max(newest_mtime, os.lstat(entry_path / ".git").st_mtime)
        age_seconds = max(0.0, now - newest_mtime)
        age_hours = age_seconds / 3600.0
        if age_seconds < min_age_seconds:
            skipped += 1
            say(f"prune: skip {entry_path} (age {age_hours:.2f}h < {hours:g}h)")
            continue
        lock_fd: int | None = None
        try:
            if logs.exists() or not args.dry_run:
                lock_fd = _open_checkout_lock(logs, entry.name, create=not args.dry_run)
            if lock_fd is not None:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    skipped += 1
                    say(f"prune: skip {entry_path} (active suite lock)")
                    continue
            gitdir = _read_worktree_gitdir(entry_path)
            if gitdir is None:
                skipped += 1
                say(f"prune: skip {entry_path} (not a linked git worktree)")
                continue
            if _is_git_worktree_locked(gitdir):
                skipped += 1
                say(f"prune: skip {entry_path} (git worktree locked)")
                continue
            repo_cwd = _common_repo_for_gitdir(gitdir)
            if repo_cwd is None:
                skipped += 1
                say(f"prune: skip {entry_path} (owning repository unavailable)")
                continue
            if repo_cwd not in porcelain_cache:
                porcelain_cache[repo_cwd] = _porcelain_worktree_info(repo_cwd)
            wt_map = porcelain_cache[repo_cwd]
            if wt_map is None or resolved_entry not in wt_map:
                skipped += 1
                say(f"prune: skip {entry_path} (not registered in git worktree list)")
                continue
            info = wt_map[resolved_entry]
            if info.locked:
                skipped += 1
                say(f"prune: skip {entry_path} (git worktree locked)")
                continue
            if not info.detached:
                skipped += 1
                say(f"prune: skip {entry_path} (not a detached worktree)")
                continue
            if not _is_managed_suite_worktree(entry_path, gitdir, info.head):
                size = _dir_size_bytes(entry_path)
                skipped += 1
                unmanaged += 1
                if size is None:
                    unmanaged_partial = True
                else:
                    unmanaged_bytes += size
                say(
                    f"prune: skip {entry_path} (not a verified managed suite checkout) "
                    f"[{_format_optional_bytes(size)}, age {age_hours:.2f}h]"
                )
                continue
            pids = _active_pids_using(entry_path)
            if pids:
                skipped += 1
                shown = ",".join(str(p) for p in pids[:5])
                say(f"prune: skip {entry_path} (active process pid={shown})")
                continue
            if not _is_clean_suite_checkout(entry_path):
                skipped += 1
                say(f"prune: skip {entry_path} (worktree is not clean)")
                continue
            size = _dir_size_bytes(entry_path)
            if args.dry_run:
                removed += 1
                if size is None:
                    reclaimed_partial = True
                else:
                    reclaimed += size
                say(
                    f"prune (dry-run): would remove {entry_path} ({_format_optional_bytes(size)}, age {age_hours:.2f}h)"
                )
            else:
                try:
                    done = safegit.run(
                        repo_cwd,
                        "worktree",
                        "remove",
                        "--",
                        str(entry_path),
                        timeout=GIT_TIMEOUT,
                        text=True,
                        user_config=True,
                    )
                except (gitconfig.GitConfigRefused, safegit.GitUnavailable, OSError) as err:
                    skipped += 1
                    warn(f"prune: could not remove {entry_path} ({err})")
                    continue
                if done.returncode != 0 or entry_path.exists():
                    skipped += 1
                    warn(f"prune: git worktree remove failed for {entry_path} (exit {done.returncode})")
                    continue
                affected_repos.add(repo_cwd)
                removed += 1
                if size is None:
                    reclaimed_partial = True
                else:
                    reclaimed += size
                say(f"prune: removed {entry_path} ({_format_optional_bytes(size)})")
        finally:
            if lock_fd is not None:
                with contextlib.suppress(OSError):
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                with contextlib.suppress(OSError):
                    os.close(lock_fd)

    if not args.dry_run:
        for repo_cwd in sorted(affected_repos):
            with contextlib.suppress(gitconfig.GitConfigRefused, safegit.GitUnavailable, OSError):
                safegit.run(repo_cwd, "worktree", "prune", timeout=GIT_TIMEOUT, text=True, user_config=True)

    reclaimed_label = (
        f"at least {_format_bytes(reclaimed)} (scan limit reached)" if reclaimed_partial else _format_bytes(reclaimed)
    )
    if args.dry_run:
        say(f"prune (dry-run): would remove {removed} suite worktree(s), reclaim {reclaimed_label}; skipped {skipped}")
    else:
        say(f"prune: removed {removed} suite worktree(s), reclaimed {reclaimed_label}; skipped {skipped}")
    if unmanaged > 0:
        unmanaged_label = (
            f"at least {_format_bytes(unmanaged_bytes)} (scan limit reached)"
            if unmanaged_partial
            else _format_bytes(unmanaged_bytes)
        )
        say(
            f"prune: {unmanaged} unmarked suite-* worktree(s) ({unmanaged_label}) left untouched "
            "(pre-marker or manual; never deleted on a guess; inspect and remove explicitly with git worktree remove)"
        )
    return EXIT_OK


def split_command(argv: Sequence[str]) -> tuple[list[str], list[str]]:
    if "--" not in argv:
        refuse("usage: the command comes after --")
    i = list(argv).index("--")
    return list(argv[:i]), list(argv[i + 1 :])


def check_command(command: Sequence[str], *, probing: bool = False) -> tuple[str, ...]:
    if probing and not command:
        return ("true",)
    if not command:
        refuse("usage: no command after --")
    if command[0].startswith("-") or not command[0]:
        refuse("the command may not start with a dash or be empty")
    return tuple(command)


def check_fetch(paths: Sequence[str]) -> tuple[str, ...]:
    for rel in paths:
        if not rel or rel.startswith(("/", "-")) or ".." in rel.split("/") or _CONTROL.search(rel) or len(rel) > 400:
            refuse("--fetch takes a relative result path without .. or a leading dash")
    return tuple(paths)


def effective_limits(cfg: HeavyConfig, args: argparse.Namespace) -> Limits:
    base = cfg.limits
    if args.profile is not None and args.py is not None:
        refuse("--profile cannot be combined with --py (the profile already implies the Python version)")
    profile = base.profile if args.profile is None else args.profile
    if args.py is not None and args.profile is None:
        profile = ""
    no_deps = base.no_deps or args.no_deps
    limits = replace(
        base,
        timeout=base.timeout if args.timeout is None else args.timeout,
        cpus=base.cpus if args.cpus is None else args.cpus,
        memory=base.memory if args.memory is None else args.memory,
        python=base.python if args.py is None else args.py,
        no_deps=no_deps,
        no_editable=False if no_deps else (base.no_editable or args.no_editable),
        profile=profile,
        wait_seconds=base.wait_seconds if args.wait is None else args.wait,
    )
    problem = limit_problem(limits)
    if problem:
        refuse(f"limit {problem[0]}: {problem[1]}")
    return limits


def effective_backend(cfg: HeavyConfig, args: argparse.Namespace) -> str:
    chosen = cfg.ra_remote.backend if args.backend is None else args.backend
    if chosen and not _BACKEND.fullmatch(chosen):
        refuse("limit backend: expected lowercase letters, digits or dash (max 32)")
    return chosen


def say(message: str) -> None:
    output.write(sys.stdout, f"safo-suite: {message}")


def warn(message: str) -> None:
    output.write(sys.stderr, f"safo-suite: {message}")


def _child_env(extra: dict[str, str]) -> dict[str, str]:
    env = dict(os.environ)
    env.update(extra)
    return env


def _write_log_line(log: IO[bytes] | None, text: str) -> None:
    if log is not None and not log.closed:
        log.write(f"safo-suite: {output.line(text)}\n".encode())
        log.flush()


def _report(
    adapter: Adapter,
    outcome: str,
    code: int,
    log_path: Path,
    *,
    transport: str | None = None,
    preflight: str | None = None,
    log: IO[bytes] | None = None,
) -> None:
    parts = [f"target={adapter.name}"]
    if transport is not None:
        parts.append(f"transport={transport}")
    if preflight is not None:
        parts.append(f"preflight={preflight}")
    parts.extend([f"outcome={outcome}", f"exit={code}", f"log={log_path}"])
    line = " ".join(parts)
    say(line)
    _write_log_line(log, line)


def _stop_unavailable(
    adapter: Adapter,
    why: str,
    rc: int,
    log_path: Path,
    *,
    log: IO[bytes] | None = None,
    preflight: str | None = None,
    exclude_roots: Sequence[Path] = (),
) -> int:
    detail = {"unreachable": "unreachable", "busy": "busy (runner busy or disk low)", "refused": "refused the request"}[
        why
    ]
    warn(
        f"the heavy-work target '{adapter.name}' is unavailable: {detail} (exit {rc}). Nothing ran. "
        "The runner or target is unavailable: tell the owner now."
    )
    if why == "unreachable" and not adapter.local:
        tunnel = check_tunnel_status(exclude_roots=exclude_roots)
        diag = f"tunnel={tunnel.state}: {tunnel.guidance}"
        warn(diag)
        _write_log_line(log, diag)
    warn(
        f"one local fallback exists: run the same command again with --local (niced {NICE_LEVEL}, one heavy local "
        "job at a time). Nothing runs locally unless you pass it."
    )
    transport: str | None = None
    if not adapter.local:
        if why == "unreachable":
            transport = "unreachable"
        elif why == "busy":
            transport = "reachable"
    _report(adapter, why, EXIT_UNAVAILABLE, log_path, transport=transport, preflight=preflight, log=log)
    return EXIT_UNAVAILABLE


def _fast_fail_probe(
    adapter: RaRemoteAdapter,
    job: Job,
    env: dict[str, str],
    log: IO[bytes],
    log_path: Path,
    *,
    check: bool,
) -> int | None:
    """Run a bounded read-only `ra-remote --probe` before packing/sending an archive.

    Returns an exit code when the run should stop immediately, or None to continue (including clean
    fallback when an older installed `ra-remote` binary does not support `--probe`).
    """
    excludes = RaRemoteAdapter._exclude_roots(job)
    argv = adapter.probe_argv(job.backend, exclude_roots=excludes)
    try:
        ran = idea_gate_io.run_bounded(
            argv,
            env=env,
            out_cap=PROBE_MAX_BYTES,
            err_cap=PROBE_MAX_BYTES,
            timeout=min(PROBE_WALL_SECONDS, float(job.limits.timeout)),
        )
    except SafoError as err:
        refuse(f"reachability probe could not start ({err})")
    preflight_state = "not-run" if check else None
    _write_log_line(log, f"fast-probe rc={ran.rc} timed_out={ran.timed_out}")
    if ran.timed_out:
        warn("probe: timed out waiting for runner backend reachability; skipping archive transfer")
        return _stop_unavailable(
            adapter, "unreachable", EXIT_TIMEOUT, log_path, log=log, preflight=preflight_state, exclude_roots=excludes
        )
    if ran.out_capped or ran.err_capped:
        warn("probe: runner backend status output exceeded size limit; stopping before archive transfer")
        return _stop_unavailable(
            adapter, "refused", EXIT_REFUSED, log_path, log=log, preflight=preflight_state, exclude_roots=excludes
        )
    if ran.rc == 0:
        return None
    if ran.rc == 75:
        if job.limits.wait_seconds > 0:
            return None
        return _stop_unavailable(
            adapter, "busy", 75, log_path, log=log, preflight=preflight_state, exclude_roots=excludes
        )
    if ran.rc == 2:
        err_text = ran.err.decode("utf-8", "replace")
        out_text = ran.out.decode("utf-8", "replace")
        if _is_unsupported_probe_output(out_text, err_text):
            note = "probe: installed ra-remote does not support --probe; continuing without fast-fail probe"
            say(note)
            _write_log_line(log, note)
            return None
        warn(
            "probe: ra-remote refused the reachability probe (exit 2); "
            "run 'ra-remote --probe' directly to inspect local configuration"
        )
        return _stop_unavailable(
            adapter, "refused", 2, log_path, log=log, preflight=preflight_state, exclude_roots=excludes
        )
    code = ran.rc if ran.rc is not None else 255
    return _stop_unavailable(
        adapter, "unreachable", code, log_path, log=log, preflight=preflight_state, exclude_roots=excludes
    )


def run_preflight(
    adapter: Adapter,
    job: Job,
    env: dict[str, str],
    log: IO[bytes],
    log_path: Path,
    *,
    check: bool,
    required_tools: tuple[str, ...] = REQUIRED_TOOLS,
) -> int | None:
    """Ask the target, through the same path as the job, which tools the tests call are missing. Returns an exit code
    to stop with, or None to go on (always an exit code in `check` mode)."""
    excludes = RaRemoteAdapter._exclude_roots(job)
    required_set = set(required_tools)
    optional_tools = tuple(t for t in OPTIONAL_TOOLS if t not in required_set)
    asked_tools = (*required_tools, *optional_tools)
    probe = replace(
        job,
        command=probe_command(asked_tools),
        limits=Limits(
            timeout=120,
            cpus=1,
            memory="1g",
            python=job.limits.python,
            no_deps=True,
            no_editable=False,
            profile=job.limits.profile,
            wait_seconds=job.limits.wait_seconds,
        ),
        fetch=(),
    )
    seen: list[str] = []
    seen_cap = max(200, len(asked_tools) * 4 + 100)

    def keep(line: str) -> None:
        if len(seen) < seen_cap:
            seen.append(line)

    rc = stream(
        adapter.run_argv(probe), env, job.checkout if adapter.local else None, log, adapter.wall_seconds(probe), keep
    )
    why = adapter.unavailable(rc, planning=False)
    if why:
        return _stop_unavailable(
            adapter,
            why,
            rc,
            log_path,
            log=log,
            preflight="not-run" if check else None,
            exclude_roots=excludes,
        )
    transport = None if adapter.local else "reachable"
    present, missing = parse_probe(seen)
    asked = set(asked_tools)
    if rc != 0 or not (present | missing) >= asked or present & missing:
        if transport is not None:
            say(f"transport={transport} preflight=unverified")
        warn(
            f"preflight: the target did not answer the tool check (exit {rc}); the tools could not be verified. "
            "Nothing ran (pass --no-preflight to bypass)."
        )
        _report(adapter, "unverified", EXIT_PREREQ, log_path, transport=transport, preflight="unverified", log=log)
        return EXIT_PREREQ
    absent_required = [t for t in required_tools if t in missing]
    absent_optional = [t for t in optional_tools if t in missing]
    if absent_optional:
        say(
            f"preflight: optional tools missing on the target (some tests may skip or fail): "
            f"{', '.join(absent_optional)}"
        )
    if absent_required:
        if transport is not None:
            say(f"transport={transport} preflight=missing-tools")
        ssh_hint = " (the OpenSSH client package provides ssh-keygen)" if "ssh-keygen" in absent_required else ""
        warn(
            f"preflight: required tools missing on the target: {', '.join(absent_required)}. "
            f"Transport is reachable, but the runner image needs them{ssh_hint}; "
            "that is an owner-side runner change. Nothing ran."
        )
        _report(
            adapter,
            "missing-tools",
            EXIT_PREREQ,
            log_path,
            transport=transport,
            preflight="missing-tools",
            log=log,
        )
        return EXIT_PREREQ
    say("preflight: every required tool is present on the target")
    if check:
        if transport is not None:
            say(f"transport={transport} preflight=ok")
        _report(adapter, "ok", EXIT_OK, log_path, transport=transport, preflight="ok", log=log)
        return EXIT_OK
    return None


def run_backend_probe(adapter: Adapter, backend: str, *, exclude_roots: Sequence[Path] = ()) -> int:
    """Run a read-only availability probe against configured backends without creating a checkout or staging files."""
    if adapter.local:
        with local_slot(private_dir(log_dir(), read_only=True), probe=True) as available:
            say(f"probe: target=local state={'ready' if available else 'busy'}")
            return EXIT_OK if available else EXIT_UNAVAILABLE
    if not isinstance(adapter, RaRemoteAdapter):
        refuse(f"target '{adapter.name}' does not support --probe")
    env = _child_env(adapter.environment(Job(checkout=Path("."), command=("true",), limits=Limits())))
    argv = adapter.probe_argv(backend, exclude_roots=exclude_roots)
    try:
        ran = idea_gate_io.run_bounded(
            argv,
            env=env,
            out_cap=PROBE_MAX_BYTES,
            err_cap=PROBE_MAX_BYTES,
            timeout=PROBE_WALL_SECONDS,
        )
    except SafoError as err:
        refuse(f"probe could not start ({err})")
    if ran.timed_out:
        tunnel = check_tunnel_status(exclude_roots=exclude_roots)
        warn("probe: timed out waiting for runner backend status")
        warn(f"transport=unreachable tunnel={tunnel.state}: {tunnel.guidance}")
        return EXIT_TIMEOUT
    if ran.out_capped or ran.err_capped:
        warn("probe: runner backend status output exceeded size limit")
        return EXIT_REFUSED
    out_text = ran.out.decode("utf-8", errors="replace")
    err_text = ran.err.decode("utf-8", errors="replace")
    for ln in out_text.splitlines():
        stripped = ln.strip()
        if _PROBE_STATUS_LINE.fullmatch(stripped):
            output.write(sys.stdout, stripped)
    rc = ran.rc if ran.rc is not None else EXIT_UNAVAILABLE
    if rc == 2:
        if _is_unsupported_probe_output(out_text, err_text):
            warn("probe: installed ra-remote does not support --probe")
        else:
            warn("probe: ra-remote refused the probe (exit 2)")
    elif rc == 75:
        warn("probe: runner backends reported busy (exit 75)")
    elif rc == 255:
        tunnel = check_tunnel_status(exclude_roots=exclude_roots)
        warn(f"transport=unreachable tunnel={tunnel.state}: {tunnel.guidance}")
    elif rc != 0:
        warn(f"probe: runner backend probe failed (exit {rc})")
    return rc


def _passwd_home() -> Path:
    """Get the invoking account's home independently of the shell environment."""
    return Path(pwd.getpwuid(os.getuid()).pw_dir)


def _check_environment_route(cfg: HeavyConfig, *, explicit_local: bool) -> None:
    # A stateful shell can export either variable between PreToolUse checks.
    named = os.environ.get("SAFO_HEAVY_CONFIG")
    if explicit_local and not named:
        return
    implicit_local = not explicit_local and routes_local(cfg)
    message = (
        "exported HOME or SAFO_HEAVY_CONFIG cannot move safo-suite off the runner: "
        "set heavy_work.enabled: false in the trusted heavy.yaml, or pass --local"
    )
    try:
        home = _passwd_home()
        if not home.is_absolute():
            refuse(message)
        if not named and Path.home().resolve() == home.resolve():
            return
    except (KeyError, OSError, RuntimeError, ValueError):
        refuse(message)
    # A named config must still pass the default file's validation, even with --local.
    try:
        default_cfg = load_config_for_env({"HOME": str(home)}, ignore_named=True)
    except (OSError, ConfigError):
        if not implicit_local:
            raise
        refuse(message)
    if implicit_local and not routes_local(default_cfg):
        refuse(message)


def execute(args: argparse.Namespace, command: tuple[str, ...]) -> int:
    if args.local and args.backend is not None:
        refuse("--local cannot be combined with --backend")
    cfg = load_config(args.config)
    if args.config is None:
        _check_environment_route(cfg, explicit_local=args.local)
    override = mode_override(os.environ)  # a bad SAFO_HEAVY_MODE is a refusal, never a silent default
    if override == MODE_LOCAL and cfg.enabled and cfg.target != TARGET_LOCAL and not args.local:
        # The process environment is invisible to the PreToolUse guard (a stateful shell can export it in one call and
        # run safo-suite in the next), so it may never move a remote-routed machine to local work. Reduce-only
        # consumers (probe, doctor, runner-check) may honor it; the executor needs the trusted file or --local.
        refuse(
            f"{MODE_ENV}=local cannot move safo-suite off the runner: set heavy_work.enabled: false in the trusted "
            "heavy.yaml, or pass --local for this run"
        )
    if override == MODE_REMOTE and (not cfg.enabled or cfg.target == TARGET_LOCAL):
        cfg = replace(cfg, enabled=True, target=TARGET_RA_REMOTE)
    limits = effective_limits(cfg, args)
    cli_required_tools = _validate_tool_list(args.require_tool, "--require-tool")
    backend = effective_backend(cfg, args)
    fetch = check_fetch(args.fetch)
    if args.local or not cfg.enabled:
        adapter: Adapter = LocalAdapter()
    else:
        adapter = make_adapter(cfg)
    if adapter.local and args.backend is not None:
        refuse("--backend cannot be used when the selected target is local")
    if args.probe:
        probe_excludes: tuple[Path, ...] = ()
        if args.worktree:
            try:
                probe_excludes = (Path(args.worktree).resolve(strict=False),)
            except (OSError, RuntimeError, ValueError):
                refuse("the worktree path could not be resolved")
        return run_backend_probe(adapter, backend, exclude_roots=probe_excludes)
    if not args.check and not adapter.local and cfg.pytest.compact and not args.no_compact:
        command = compact_command(command, cfg.pytest.maxfail)
    worktree = resolve_worktree(args.worktree)
    root = checkout_root(cfg)
    logs = private_dir(log_dir())
    managed_checkout: Path | None = None
    checkout_lock_fd: int | None = None
    try:
        if args.with_uncommitted:
            if args.commit:
                refuse("--with-uncommitted runs the worktree as it is: it cannot be combined with --commit")
            if not adapter.local and not strictly_under(worktree, root.resolve()):
                refuse("--with-uncommitted needs the worktree itself under the allowed folder; make or move it there")
            sha = resolve_commit(worktree, "HEAD")
            checkout = worktree
        else:
            sha = resolve_commit(worktree, "HEAD" if args.commit is None else args.commit)
            checkout_name = f"suite-{sha[:16]}"
            checkout_lock_fd = _open_checkout_lock(logs, checkout_name, create=True)
            if checkout_lock_fd is None:
                refuse("could not open suite checkout lock")
            fcntl.flock(checkout_lock_fd, fcntl.LOCK_EX)
            checkout = ensure_checkout(worktree, sha, root)
            managed_checkout = checkout
            fcntl.flock(checkout_lock_fd, fcntl.LOCK_SH)
            if uncommitted_notice(worktree):
                say(
                    "the worktree has uncommitted changes; they are not sent (the exact commit runs). "
                    "Use --with-uncommitted to send them."
                )
        need_editable_check = (
            (not adapter.local) and (not args.check) and (not limits.no_deps) and (not limits.no_editable)
        )
        need_preflight_tools = (not adapter.local) and (args.check or (cfg.preflight and not args.no_preflight))
        pyproject_info = (
            _inspect_checkout_pyproject(checkout)
            if (need_editable_check or need_preflight_tools)
            else CheckoutPyproject(present=False, has_build_system=False, has_setup_file=False)
        )
        editable_note: str | None = None
        if not adapter.local and not args.check and not limits.no_deps:
            if limits.no_editable:
                editable_note = "skipping editable install (--no-editable)"
            elif need_editable_check and not pyproject_info.has_build_system and not pyproject_info.has_setup_file:
                limits = replace(limits, no_editable=True)
                if pyproject_info.present:
                    editable_note = (
                        "skipping editable install: pyproject.toml omits [build-system] "
                        "and neither setup.py nor setup.cfg is present"
                    )
                else:
                    editable_note = "skipping editable install: no pyproject.toml, setup.py, or setup.cfg is present"
        required_tools = effective_required_tools(
            cfg.preflight_required_tools, pyproject_info.required_tools, cli_required_tools
        )
        if args.check:
            limits = replace(limits, no_editable=False)
            optional_tools = tuple(t for t in OPTIONAL_TOOLS if t not in set(required_tools))
            command = probe_command((*required_tools, *optional_tools))
        job = Job(
            checkout=checkout,
            command=command,
            limits=limits,
            fetch=fetch,
            with_uncommitted=args.with_uncommitted,
            backend=backend,
            worktree=worktree,
        )
        excludes = RaRemoteAdapter._exclude_roots(job)
        stream_out, log_path = open_log(logs, sha)
        with stream_out:
            if editable_note is not None:
                say(editable_note)
                _write_log_line(stream_out, editable_note)
            say(f"plan: target={adapter.name} commit={sha[:12]} checkout={checkout}")
            env = _child_env(adapter.environment(job))
            plan = adapter.plan_argv(job)
            if plan is None:
                say(f"plan: nice {NICE_LEVEL}, one local heavy job at a time, run in {checkout}: {shlex.join(command)}")
            else:
                plan_lines: list[str] = []

                def keep_plan(line: str) -> None:
                    if len(plan_lines) < 200:
                        plan_lines.append(line)

                rc = stream(plan, env, None, stream_out, PLAN_WALL_SECONDS, keep_plan)
                why = adapter.unavailable(rc, planning=True)
                if why:
                    if (
                        rc == 2
                        and job.limits.no_editable
                        and _is_unsupported_option_output(plan_lines, "--no-editable")
                    ):
                        msg = (
                            "installed ra-remote does not support --no-editable; upgrade ra-remote and the runner "
                            "to skip editable installs on non-package Python repos, or rerun with --no-deps or --local."
                        )
                        warn(msg)
                        _write_log_line(stream_out, msg)
                    return _stop_unavailable(
                        adapter,
                        why,
                        rc,
                        log_path,
                        log=stream_out,
                        preflight="not-run" if args.check else None,
                        exclude_roots=excludes,
                    )
                if rc != 0:
                    _report(adapter, "plan-failed", rc, log_path, log=stream_out)
                    return rc
            if args.plan_only:
                _report(adapter, "plan-only", 0, log_path, log=stream_out)
                return EXIT_OK
            if isinstance(adapter, RaRemoteAdapter):
                stopped = _fast_fail_probe(adapter, job, env, stream_out, log_path, check=args.check)
                if stopped is not None:
                    return stopped
            if args.check:
                if args.with_uncommitted and not adapter.local and (need_editable_check or need_preflight_tools):
                    _verify_checkout_pyproject_unchanged(checkout, pyproject_info)
                checked = run_preflight(
                    adapter, job, env, stream_out, log_path, check=True, required_tools=required_tools
                )
                return EXIT_PREREQ if checked is None else checked
            if not adapter.local and cfg.preflight and not args.no_preflight:
                if args.with_uncommitted and (need_editable_check or need_preflight_tools):
                    _verify_checkout_pyproject_unchanged(checkout, pyproject_info)
                stopped = run_preflight(
                    adapter, job, env, stream_out, log_path, check=False, required_tools=required_tools
                )
                if stopped is not None:
                    return stopped
            if args.with_uncommitted and not adapter.local and (need_editable_check or need_preflight_tools):
                _verify_checkout_pyproject_unchanged(checkout, pyproject_info)
            summary = Summary()
            if adapter.local:
                with local_slot(logs) as held:
                    if not held:
                        warn(
                            "another heavy local job is running (one at a time); nothing ran. "
                            "Wait for it and run again."
                        )
                        _report(adapter, "busy", EXIT_UNAVAILABLE, log_path, log=stream_out)
                        return EXIT_UNAVAILABLE
                    code = stream(
                        adapter.run_argv(job), env, checkout, stream_out, adapter.wall_seconds(job), summary.feed
                    )
            else:
                code = stream(adapter.run_argv(job), env, None, stream_out, adapter.wall_seconds(job), summary.feed)
            why = adapter.unavailable(code, planning=False)
            if why:
                return _stop_unavailable(adapter, why, code, log_path, log=stream_out, exclude_roots=excludes)
            for line in summary.report():
                say(line)
            transport = None if adapter.local else "reachable"
            _report(
                adapter,
                "ok" if code == 0 else "command-failed",
                code,
                log_path,
                transport=transport,
                log=stream_out,
            )
            return code
    finally:
        if checkout_lock_fd is not None:
            try:
                if managed_checkout is not None:
                    try:
                        fcntl.flock(checkout_lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        say(f"checkout {managed_checkout} is still in use by another run; skipping auto-cleanup")
                    else:
                        _remove_managed_checkout(worktree, managed_checkout, root.resolve())
            finally:
                with contextlib.suppress(OSError):
                    fcntl.flock(checkout_lock_fd, fcntl.LOCK_UN)
                with contextlib.suppress(OSError):
                    os.close(checkout_lock_fd)


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        prune_argv = _split_prune_argv(args)
        if prune_argv is not None:
            parsed_prune = build_prune_parser().parse_args(prune_argv)
            return run_prune(parsed_prune)
        if "--" not in args and ("-h" in args or "--help" in args):
            build_parser().parse_args(args)  # prints the help and exits
        if "--" not in args and ("--check" in args or "--probe" in args):
            args = [*args, "--"]
        head, command = split_command(args)
        parsed = build_parser().parse_args(head)
        if parsed.probe and command:
            refuse("--probe does not accept a command after --")
        return execute(parsed, check_command(command, probing=parsed.check or parsed.probe))
    except SafoError as err:
        warn(f"refused: {err}")
        return EXIT_REFUSED
    except OSError as err:
        warn(f"refused: {err.strerror or type(err).__name__}")
        return EXIT_REFUSED
    except KeyboardInterrupt:
        warn("interrupted")
        return EXIT_INTERRUPTED


def run() -> None:  # console-script entry
    sys.exit(main())


if __name__ == "__main__":
    run()
