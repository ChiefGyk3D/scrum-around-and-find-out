# SPDX-License-Identifier: Apache-2.0
"""Standalone Tier 2 worker execution with a verified rootless Podman engine."""

from __future__ import annotations

import argparse
import json
import math
import os
import pwd
import re
import selectors
import signal
import stat
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from contextlib import suppress
from dataclasses import asdict, dataclass, field
from pathlib import Path
from types import MappingProxyType

from safo import bounded, output, trust
from safo.errors import ConfigError

_OUTPUT_LIMIT = 1 << 20
_MAX_ENTRIES = 250_000
_SENSITIVE_HOME_DIRS = (
    ".ssh",
    ".gnupg",
    ".aws",
    ".config",
    ".kube",
    ".docker",
    ".gemini",
    ".claude",
    ".codex",
)
_COMPONENT = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
_IMAGE = re.compile(
    rf"(?P<name>(?:[a-z0-9]+(?:[.-][a-z0-9]+)*:(?P<port>[0-9]{{1,5}})/)?"
    rf"{_COMPONENT}(?:/{_COMPONENT})*)"
    r"(?:@sha256:[0-9a-f]{64}|:(?P<tag>[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}))"
)
_SECRET = re.compile(
    r"^(?:AWS_|DOPPLER_)|(?:^|_)"
    r"(?:TOKEN|SECRET|PASSWORD|PASSWD|PASS|KEY|APIKEY|CREDENTIALS?|AUTH|AUTHORIZATION|COOKIE|SESSION|PRIVATE|SIGNING)"
    r"(?:_|$)"
)


class PodmanError(Exception):
    """A public diagnostic that excludes process output and caller data."""

    def __init__(self, reason: str) -> None:
        self.reason = "".join(c if c.isprintable() else " " for c in reason).strip()[:256] or "Podman error"
        super().__init__(self.reason)


def _scan_tree(fd: int, remaining: int, depth: int = 0) -> int:
    """Stream entries, including Git metadata, without following symlinks."""
    if depth > 128:
        raise PodmanError("worktree exceeds scan depth")
    with os.scandir(fd) as entries:
        for entry in entries:
            remaining -= 1
            if remaining < 0:
                raise PodmanError("worktree exceeds scan limit")
            info = os.stat(entry.name, dir_fd=fd, follow_symlinks=False)
            if stat.S_ISREG(info.st_mode) and info.st_nlink > 1:
                raise PodmanError("worktree contains hardlinked file")
            if stat.S_ISDIR(info.st_mode):
                child = os.open(entry.name, trust._DIR_FLAGS, dir_fd=fd)
                try:
                    remaining = _scan_tree(child, remaining, depth + 1)
                finally:
                    os.close(child)
    return remaining


def _worktree(path: Path, expected: os.stat_result | None = None, *, scan: bool = False) -> os.stat_result:
    if not isinstance(path, Path) or not path.is_absolute() or ".." in path.parts:
        raise PodmanError("invalid worktree path")
    if path.anchor != "/" or path == Path("/") or not str(path).isprintable() or any(c in str(path) for c in ',"'):
        raise PodmanError("invalid worktree mount source")
    try:
        fd = os.open("/", trust._DIR_FLAGS)
        try:
            trust._check_directory(fd, allow_private_group=True)
            for part in path.parts[1:]:
                child = os.open(part, trust._DIR_FLAGS, dir_fd=fd)
                os.close(fd)
                fd = child
                trust._check_directory(fd, allow_private_group=True)
            info = os.fstat(fd)
            if info.st_uid != os.geteuid() or (
                info.st_mode & trust.GROUP_OR_OTHER_WRITE and not trust._private_group_dir(info, True)
            ):
                raise PodmanError("worktree must be user-owned and private to writes")
            for home in (Path.home(), Path(pwd.getpwuid(os.geteuid()).pw_dir)):
                if path == home or (home.exists() and os.path.samestat(info, home.stat())):
                    raise PodmanError("refusing to mount the home directory")
                for subdir in _SENSITIVE_HOME_DIRS:
                    blocked = home / subdir
                    if path == blocked or blocked in path.parents:
                        raise PodmanError("refusing to mount a sensitive home directory")
            if expected is not None and not os.path.samestat(info, expected):
                raise PodmanError("worktree identity changed")
            if scan:
                _scan_tree(fd, _MAX_ENTRIES)
            return info
        finally:
            os.close(fd)
    except PodmanError:
        raise
    except (OSError, ConfigError, KeyError, RuntimeError, ValueError):
        raise PodmanError("cannot verify trusted worktree without following symlinks") from None


@dataclass(frozen=True)
class PodmanConfig:
    image: str
    worktree: Path
    network: str = "none"
    cpus: float = 2.0
    memory_mb: int = 2048
    pids_limit: int = 256
    tmpfs_mb: int = 256
    timeout_s: int = 900
    env: Mapping[str, str] = field(default_factory=dict, repr=False)
    container_workdir: str = "/work"
    require_digest: bool = False
    allow_latest: bool = False
    allow_network: bool = False
    max_output_bytes: int = _OUTPUT_LIMIT
    _identity: os.stat_result = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if any(type(flag) is not bool for flag in (self.require_digest, self.allow_latest, self.allow_network)):
            raise PodmanError("policy switches must be boolean")
        match = _IMAGE.fullmatch(self.image) if isinstance(self.image, str) else None
        if not match or len(match["name"]) > 255 or (match["port"] and not 1 <= int(match["port"]) <= 65535):
            raise PodmanError("image requires a valid name and explicit tag or sha256 digest")
        if match["tag"] and self.require_digest:
            raise PodmanError("image digest required")
        if match["tag"] == "latest" and not self.allow_latest:
            raise PodmanError("latest image tag requires explicit opt-in")
        if self.network != "none" and not (self.allow_network and self.network in ("slirp4netns", "pasta")):
            raise PodmanError("network mode refused")
        if type(self.cpus) not in (int, float) or not 0.25 <= self.cpus <= 16:
            raise PodmanError("invalid cpus")
        for label, value, low, high in (
            ("memory_mb", self.memory_mb, 128, 65536),
            ("pids_limit", self.pids_limit, 16, 4096),
            ("tmpfs_mb", self.tmpfs_mb, 16, 4096),
            ("timeout_s", self.timeout_s, 5, 7200),
            ("max_output_bytes", self.max_output_bytes, 1, 64 << 20),
        ):
            if type(value) is not int or not low <= value <= high:
                raise PodmanError(f"invalid {label}")
        dest = self.container_workdir
        if (
            not isinstance(dest, str)
            or not re.fullmatch(r"(?:/[A-Za-z0-9_.-]+)+", dest)
            or any(part in (".", "..") for part in dest.split("/"))
        ):
            raise PodmanError("invalid container workdir")
        if not isinstance(self.env, Mapping):
            raise PodmanError("expected an environment mapping")
        env = dict(self.env)
        for key, entry in env.items():
            if not isinstance(key, str) or not re.fullmatch(r"[A-Z_][A-Z0-9_]{0,63}", key) or _SECRET.search(key):
                raise PodmanError("forbidden environment key")
            if not isinstance(entry, str) or not entry.isprintable():
                raise PodmanError("invalid environment value")
        object.__setattr__(self, "env", MappingProxyType(env))
        object.__setattr__(self, "_identity", _worktree(self.worktree))


@dataclass(frozen=True)
class PodmanStatus:
    binary: str
    version: str
    rootless: bool
    cgroup_version: str


def _binary_name(binary: str) -> None:
    if not isinstance(binary, str) or not binary.strip() or not binary.isprintable() or binary.startswith("-"):
        raise PodmanError("invalid Podman binary")
    if "/" in binary and not os.path.isabs(binary):
        raise PodmanError("expected an absolute Podman path or executable name")


def _client_env() -> dict[str, str]:
    env = {"PATH": os.pathsep.join(trust.SYSTEM_EXECUTABLE_DIRS)}
    for key in ("HOME", "XDG_RUNTIME_DIR"):
        value = os.environ.get(key)
        if value:
            env[key] = value
    return env


def _trusted_binary(binary: str) -> str:
    forbidden = trust.GROUP_OR_OTHER_WRITE | stat.S_ISUID | stat.S_ISGID
    for directory in trust.SYSTEM_EXECUTABLE_DIRS:
        candidate = Path(directory, "podman")
        if binary not in ("podman", str(candidate)):
            continue
        try:
            path = candidate.resolve(strict=True)
            if str(path.parent) not in trust.SYSTEM_EXECUTABLE_DIRS or path.name != "podman":
                continue
            for component in (*reversed(path.parents), path):
                info = component.lstat()
                kind = stat.S_ISREG if component == path else stat.S_ISDIR
                if (
                    not kind(info.st_mode)
                    or trust._owner_uid(info) != 0
                    or info.st_mode & forbidden
                    or not os.access(component, os.X_OK, effective_ids=True)
                ):
                    break
            else:
                return str(path)
        except (OSError, RuntimeError):
            continue
    raise PodmanError("trusted system Podman binary missing or not executable")


def _capture(proc: subprocess.Popen[bytes], timeout: float, limit: int) -> tuple[bytearray, bytearray]:
    deadline = time.monotonic() + timeout
    stdout, stderr = bytearray(), bytearray()
    with selectors.DefaultSelector() as selector:
        for pipe, buffer in ((proc.stdout, stdout), (proc.stderr, stderr)):
            if pipe is None:
                raise PodmanError("Podman output pipe unavailable")
            os.set_blocking(pipe.fileno(), False)
            selector.register(pipe, selectors.EVENT_READ, buffer)
        while selector.get_map():
            left = deadline - time.monotonic()
            if left <= 0:
                raise subprocess.TimeoutExpired(proc.args, timeout)
            for key, _ in selector.select(left):
                room = limit - len(key.data)
                try:
                    chunk = os.read(key.fd, min(65536, room + 1))
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(key.fd)
                elif len(chunk) > room:
                    raise PodmanError("Podman output exceeds byte limit")
                else:
                    key.data.extend(chunk)
    proc.wait(timeout=max(0, deadline - time.monotonic()))
    return stdout, stderr


def _execute(
    command: list[str], timeout: float, operation: str, config: PodmanConfig | None = None
) -> subprocess.CompletedProcess[str]:
    try:
        env = _client_env()
        limit = config.max_output_bytes if config else _OUTPUT_LIMIT
        if config is not None:
            _worktree(config.worktree, config._identity)
        proc = subprocess.Popen(  # noqa: S603 - trusted absolute executable and argv, no shell
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            env=env,
        )
        try:
            stdout, stderr = _capture(proc, timeout, limit)
        except BaseException:
            with suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=5)
            raise
        finally:
            for pipe in (proc.stdout, proc.stderr):
                if pipe is not None:
                    pipe.close()
        return subprocess.CompletedProcess(command, proc.returncode, stdout.decode(), stderr.decode())
    except subprocess.TimeoutExpired:
        raise PodmanError(f"Podman {operation} timed out") from None
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError):
        raise PodmanError(f"Podman {operation} could not execute or decode output") from None


def _label(value: object) -> str:
    return value if isinstance(value, str) and re.fullmatch(r"[\w.+-]{1,80}", value) else "unknown"


def preflight(binary: str = "podman", *, timeout_s: float = 5.0) -> PodmanStatus:
    if os.geteuid() == 0:
        raise PodmanError("refusing Podman as uid 0")
    _binary_name(binary)
    if not math.isfinite(timeout_s) or timeout_s <= 0:
        raise PodmanError("invalid preflight timeout")
    executable = _trusted_binary(binary)
    result = _execute([executable, "info", "--format", "json"], timeout_s, "info")
    if result.returncode:
        raise PodmanError(f"Podman info exited with status {result.returncode}")
    try:
        data = bounded.loads(result.stdout.encode("utf-8"), _OUTPUT_LIMIT)
    except (ValueError, TypeError, RecursionError):
        raise PodmanError("Podman info returned malformed JSON") from None
    host = data.get("host") if isinstance(data, dict) else None
    security = host.get("security") if isinstance(host, dict) else None
    if not isinstance(host, dict) or not isinstance(security, dict) or security.get("rootless") is not True:
        raise PodmanError("Podman info did not confirm rootless operation")
    version = data.get("version")
    return PodmanStatus(
        executable,
        _label(version.get("Version", version.get("version")) if isinstance(version, dict) else version),
        True,
        _label(host.get("cgroupVersion")),
    )


def build_command(config: PodmanConfig, argv: Sequence[str], *, binary: str = "podman") -> list[str]:
    """Construct argv only. Use run_isolated for the mandatory engine check."""
    _binary_name(binary)
    if not isinstance(config, PodmanConfig) or not isinstance(argv, Sequence) or isinstance(argv, (str, bytes)):
        raise PodmanError("expected PodmanConfig and command arguments")
    args = list(argv)
    if not args or any(not isinstance(arg, str) or "\0" in arg for arg in args) or not args[0].strip():
        raise PodmanError("invalid worker command")
    source = config.worktree
    _worktree(source, config._identity, scan=True)
    command = [
        binary,
        "run",
        "--rm",
        "--init",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--userns=keep-id",
        f"--network={config.network}",
        f"--pids-limit={config.pids_limit}",
        f"--cpus={config.cpus}",
        f"--memory={config.memory_mb}m",
        f"--tmpfs=/tmp:rw,noexec,nosuid,nodev,size={config.tmpfs_mb}m",
        f"--mount=type=bind,src={source},dst={config.container_workdir},rw",
        f"--workdir={config.container_workdir}",
        "--env-host=false",
    ]
    for key, value in config.env.items():
        command.extend(["-e", f"{key}={value}"])
    return [*command, "--", config.image, *args]


def run_isolated(
    config: PodmanConfig, argv: Sequence[str], *, binary: str = "podman"
) -> subprocess.CompletedProcess[str]:
    status = preflight(binary)
    command = build_command(config, argv, binary=status.binary)
    return _execute(command, config.timeout_s, "run", config)


def run_cli(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="safo-podman-check", description="Verify rootless Podman readiness.")
    parser.add_argument("--json", action="store_true", help="print machine-readable status")
    args = parser.parse_args(argv)
    try:
        status = preflight()
    except PodmanError as exc:
        if args.json:
            output.write(sys.stdout, json.dumps({"ok": False, "reason": exc.reason}))
        else:
            output.write(sys.stderr, exc.reason)
        return 2
    output.write(
        sys.stdout,
        json.dumps({"ok": True, **asdict(status)}) if args.json else f"Rootless Podman ready ({status.version})",
    )
    return 0


if __name__ == "__main__":
    sys.exit(run_cli())
