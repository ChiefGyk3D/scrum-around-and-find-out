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
import math
import os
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
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import IO, NoReturn

from safo import gitconfig, idea_gate_io, output, safegit
from safo.errors import ConfigError, SafoError
from safo.heavy_report import (
    DEFAULT_MAXFAIL,
    OPTIONAL_TOOLS,
    REQUIRED_TOOLS,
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
MAX_LOG_BYTES = 256 * 1024 * 1024
GIT_TIMEOUT = 120.0
PLAN_WALL_SECONDS = 300.0
PROBE_WALL_SECONDS = 60.0
PROBE_MAX_BYTES = 65_536
TUNNEL_CHECK_SECONDS = 5.0
TUNNEL_CHECK_MAX_BYTES = 4096
MAX_SYMLINK_HOPS = 8
WALL_SLACK_SECONDS = 600.0  # ra-remote enforces the timeout itself; this only bounds a hung client
DEFAULT_PREFLIGHT_RETRIES = 1
MAX_PREFLIGHT_RETRIES = 3
DEFAULT_PREFLIGHT_RETRY_DELAY = 2.0
MAX_PREFLIGHT_RETRY_DELAY = 10.0
TARGET_RA_REMOTE = "runner-ra-remote"
TARGET_LOCAL = "local"
PYTHONS = ("3.11", "3.12", "3.13")
PROFILES = ("py311", "py312", "py313", "node", "visual")
MAX_WAIT_SECONDS = 3600
LOCK_NAME = "heavy-local.lock"

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_BACKEND = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
_COMMAND = re.compile(r"/?[A-Za-z0-9._][A-Za-z0-9._/-]{0,200}")
_MEMORY = re.compile(r"([1-9][0-9]?)g")
_HEX_SHA = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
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
    pytest: PytestSettings = field(default_factory=PytestSettings)
    target: str = TARGET_RA_REMOTE
    checkout_root: str = "~/.local/share/safo-dev/agents"
    limits: Limits = field(default_factory=Limits)
    ra_remote: RaRemoteSettings = field(default_factory=RaRemoteSettings)
    preflight_retries: int = DEFAULT_PREFLIGHT_RETRIES
    preflight_retry_delay_seconds: float = DEFAULT_PREFLIGHT_RETRY_DELAY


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
            "preflight_retries",
            "preflight_retry_delay_seconds",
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
    preflight_retries = (
        reader.integer(section["preflight_retries"], "heavy_work.preflight_retries", minimum=0)
        if "preflight_retries" in section
        else cfg.preflight_retries
    )
    if preflight_retries > MAX_PREFLIGHT_RETRIES:
        raise reader.fail("heavy_work.preflight_retries", f"expected 0 to {MAX_PREFLIGHT_RETRIES}")
    preflight_retry_delay = cfg.preflight_retry_delay_seconds
    if "preflight_retry_delay_seconds" in section:
        raw_delay = section["preflight_retry_delay_seconds"]
        if (
            isinstance(raw_delay, bool)
            or not isinstance(raw_delay, int | float)
            or not math.isfinite(raw_delay)
            or not 0.0 <= float(raw_delay) <= MAX_PREFLIGHT_RETRY_DELAY
        ):
            raise reader.fail(
                "heavy_work.preflight_retry_delay_seconds",
                f"expected a finite number from 0 to {MAX_PREFLIGHT_RETRY_DELAY}",
            )
        preflight_retry_delay = float(raw_delay)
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
            {"timeout_seconds", "cpus", "memory", "python", "no_deps", "profile", "wait_seconds"},
        )
        limits = Limits(
            timeout=reader.integer(raw["timeout_seconds"], "heavy_work.limits.timeout_seconds")
            if "timeout_seconds" in raw
            else limits.timeout,
            cpus=reader.integer(raw["cpus"], "heavy_work.limits.cpus") if "cpus" in raw else limits.cpus,
            memory=reader.string(raw["memory"], "heavy_work.limits.memory") if "memory" in raw else limits.memory,
            python=reader.string(raw["python"], "heavy_work.limits.python") if "python" in raw else limits.python,
            no_deps=_flag(reader, raw["no_deps"], "heavy_work.limits.no_deps") if "no_deps" in raw else limits.no_deps,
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
        pytest=pytest_cfg,
        target=target,
        checkout_root=root,
        limits=limits,
        ra_remote=ra,
        preflight_retries=preflight_retries,
        preflight_retry_delay_seconds=preflight_retry_delay,
    )


def config_path(explicit: str | Path | None) -> tuple[Path, bool]:
    """The file to read and whether it must exist (it must when the caller named it)."""
    if explicit is not None:
        return Path(explicit), True
    named = os.environ.get("SAFO_HEAVY_CONFIG")
    if named:
        return Path(named), True
    return Path.home() / ".config" / "safo" / "heavy.yaml", False


def load_config(path: str | Path | None) -> HeavyConfig:
    """The config at `path`, SAFO_HEAVY_CONFIG or the default file; the defaults when the default file is absent."""
    target, required = config_path(path)
    if not required and not target.exists() and not target.is_symlink():
        return HeavyConfig()
    raw = read_trusted_regular_file(target, MAX_CONFIG_BYTES)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ConfigError("heavy-work config: not valid UTF-8") from None
    return parse_config(_safe_load(text, "heavy-work config"), "heavy-work config")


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


def private_root(root: Path) -> None:
    """The allowed folder must be a real directory (no link in its path below the home folder) owned by this user and
    closed to others' writes, before a checkout is made or reused in it."""
    home = Path.home()
    here = root
    while here != here.parent and here != home:
        if here.is_symlink():
            refuse("the allowed folder, or a folder above it, is a link")
        here = here.parent
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = root.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        refuse("the allowed folder is not a directory owned by this user and closed to others' writes")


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
    return checkout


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
        usage="safo-suite [options] [WORKTREE] -- COMMAND [ARG...]",
        description="Run one heavy command for a worktree on the configured heavy-work target.",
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
    limits = replace(
        base,
        timeout=base.timeout if args.timeout is None else args.timeout,
        cpus=base.cpus if args.cpus is None else args.cpus,
        memory=base.memory if args.memory is None else args.memory,
        python=base.python if args.py is None else args.py,
        no_deps=base.no_deps or args.no_deps,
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
    retries: int = DEFAULT_PREFLIGHT_RETRIES,
    retry_delay: float = DEFAULT_PREFLIGHT_RETRY_DELAY,
    sleep: Callable[[float], None] = time.sleep,
) -> int | None:
    """Ask the target, through the same path as the job, which tools the tests call are missing. Returns an exit code
    to stop with, or None to go on (always an exit code in `check` mode).

    On a transient unreachable exit (e.g. SSH reset during cellular or zero-trust connector failover), performs up to
    `retries` quick bounded retries before warning and offering the local fallback. Busy and refused never retry.
    """
    excludes = RaRemoteAdapter._exclude_roots(job)
    probe = replace(
        job,
        command=probe_command(),
        limits=Limits(
            timeout=120,
            cpus=1,
            memory="1g",
            python=job.limits.python,
            no_deps=True,
            profile=job.limits.profile,
            wait_seconds=job.limits.wait_seconds,
        ),
        fetch=(),
    )
    seen: list[str] = []

    def keep(line: str) -> None:
        if len(seen) < 200:
            seen.append(line)

    max_retries = 0 if adapter.local else max(0, min(retries, MAX_PREFLIGHT_RETRIES))
    delay = (
        0.0
        if isinstance(retry_delay, bool) or not math.isfinite(retry_delay)
        else min(MAX_PREFLIGHT_RETRY_DELAY, max(0.0, float(retry_delay)))
    )
    rc = 0
    why: str | None = None
    for attempt in range(max_retries + 1):
        seen.clear()
        rc = stream(
            adapter.run_argv(probe),
            env,
            job.checkout if adapter.local else None,
            log,
            adapter.wall_seconds(probe),
            keep,
        )
        why = adapter.unavailable(rc, planning=False)
        if why != "unreachable" or attempt >= max_retries:
            break
        warn(
            f"preflight: target '{adapter.name}' unreachable (exit {rc}); "
            f"retrying ({attempt + 1}/{max_retries}) in {delay:.1f}s"
        )
        if delay > 0.0:
            sleep(delay)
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
    asked = {*REQUIRED_TOOLS, *OPTIONAL_TOOLS}
    if rc != 0 or not (present | missing) >= asked or present & missing:
        if transport is not None:
            say(f"transport={transport} preflight=unverified")
        warn(
            f"preflight: the target did not answer the tool check (exit {rc}); the tools could not be verified. "
            "Nothing ran (pass --no-preflight to bypass)."
        )
        _report(adapter, "unverified", EXIT_PREREQ, log_path, transport=transport, preflight="unverified", log=log)
        return EXIT_PREREQ
    absent_required = [t for t in REQUIRED_TOOLS if t in missing]
    absent_optional = [t for t in OPTIONAL_TOOLS if t in missing]
    if absent_optional:
        say(
            f"preflight: optional tools missing on the target (some tests may skip or fail): "
            f"{', '.join(absent_optional)}"
        )
    if absent_required:
        if transport is not None:
            say(f"transport={transport} preflight=missing-tools")
        warn(
            f"preflight: required tools missing on the target: {', '.join(absent_required)}. "
            "Transport is reachable, but the runner image needs them (the OpenSSH client package provides "
            "ssh-keygen); that is an owner-side runner change. Nothing ran."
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


def execute(args: argparse.Namespace, command: tuple[str, ...]) -> int:
    if args.local and args.backend is not None:
        refuse("--local cannot be combined with --backend")
    cfg = load_config(args.config)
    limits = effective_limits(cfg, args)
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
    if args.check:
        command = probe_command()
    elif not adapter.local and cfg.pytest.compact and not args.no_compact:
        command = compact_command(command, cfg.pytest.maxfail)
    worktree = resolve_worktree(args.worktree)
    root = checkout_root(cfg)
    if args.with_uncommitted:
        if args.commit:
            refuse("--with-uncommitted runs the worktree as it is: it cannot be combined with --commit")
        if not adapter.local and not strictly_under(worktree, root.resolve()):
            refuse("--with-uncommitted needs the worktree itself under the allowed folder; make or move it there")
        sha = resolve_commit(worktree, "HEAD")
        checkout = worktree
    else:
        sha = resolve_commit(worktree, "HEAD" if args.commit is None else args.commit)
        checkout = ensure_checkout(worktree, sha, root)
        if uncommitted_notice(worktree):
            say(
                "the worktree has uncommitted changes; they are not sent (the exact commit runs). "
                "Use --with-uncommitted to send them."
            )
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
    logs = private_dir(log_dir())
    stream_out, log_path = open_log(logs, sha)
    with stream_out:
        say(f"plan: target={adapter.name} commit={sha[:12]} checkout={checkout}")
        env = _child_env(adapter.environment(job))
        plan = adapter.plan_argv(job)
        if plan is None:
            say(f"plan: nice {NICE_LEVEL}, one local heavy job at a time, run in {checkout}: {shlex.join(command)}")
        else:
            rc = stream(plan, env, None, stream_out, PLAN_WALL_SECONDS)
            why = adapter.unavailable(rc, planning=True)
            if why:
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
            checked = run_preflight(
                adapter,
                job,
                env,
                stream_out,
                log_path,
                check=True,
                retries=cfg.preflight_retries,
                retry_delay=cfg.preflight_retry_delay_seconds,
            )
            return EXIT_PREREQ if checked is None else checked
        if not adapter.local and cfg.preflight and not args.no_preflight:
            stopped = run_preflight(
                adapter,
                job,
                env,
                stream_out,
                log_path,
                check=False,
                retries=cfg.preflight_retries,
                retry_delay=cfg.preflight_retry_delay_seconds,
            )
            if stopped is not None:
                return stopped
        summary = Summary()
        if adapter.local:
            with local_slot(logs) as held:
                if not held:
                    warn("another heavy local job is running (one at a time); nothing ran. Wait for it and run again.")
                    _report(adapter, "busy", EXIT_UNAVAILABLE, log_path, log=stream_out)
                    return EXIT_UNAVAILABLE
                code = stream(adapter.run_argv(job), env, checkout, stream_out, adapter.wall_seconds(job), summary.feed)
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


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    try:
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
