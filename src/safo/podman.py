# SPDX-License-Identifier: Apache-2.0
"""Standalone Tier 2 worker execution with a verified rootless Podman engine."""

from __future__ import annotations

import argparse
import json
import math
import os
import pwd
import re
import shutil
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from types import MappingProxyType

from safo import output, trust
from safo.errors import ConfigError

Runner = Callable[..., subprocess.CompletedProcess[str]]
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
_SECRET = re.compile(r"^(?:AWS_|DOPPLER_|SSH_AUTH_SOCK$)|(?:^|_)(?:TOKEN|API_KEY|PASSWORD|SECRET|PRIVATE_KEY)$")


class PodmanError(Exception):
    """A public diagnostic that excludes process output and caller data."""

    def __init__(self, reason: str) -> None:
        self.reason = "".join(c if c.isprintable() else " " for c in reason).strip()[:256] or "Podman error"
        super().__init__(self.reason)


def _worktree(path: Path) -> Path:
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
        finally:
            os.close(fd)
    except PodmanError:
        raise
    except (OSError, ConfigError, KeyError, RuntimeError, ValueError):
        raise PodmanError("cannot verify trusted worktree without following symlinks") from None
    return path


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
        object.__setattr__(self, "worktree", _worktree(self.worktree))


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
    env = {"PATH": os.environ.get("PATH", os.defpath)}
    for key in ("HOME", "XDG_RUNTIME_DIR"):
        value = os.environ.get(key)
        if value:
            env[key] = value
    return env


def _execute(command: list[str], runner: Runner, timeout: float, operation: str) -> subprocess.CompletedProcess[str]:
    try:
        return runner(
            command,
            shell=False,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            env=_client_env(),
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise PodmanError(f"Podman {operation} timed out") from None
    except (OSError, ValueError, subprocess.SubprocessError):
        raise PodmanError(f"Podman {operation} could not execute or decode output") from None


def _label(value: object) -> str:
    return value if isinstance(value, str) and re.fullmatch(r"[\w.+-]{1,80}", value) else "unknown"


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate Podman info field")
    return fields


def _invalid_constant(value: str) -> None:
    raise ValueError("nonstandard JSON number")


def preflight(binary: str = "podman", *, runner: Runner = subprocess.run, timeout_s: float = 5.0) -> PodmanStatus:
    if os.geteuid() == 0:
        raise PodmanError("refusing Podman as uid 0")
    _binary_name(binary)
    if not math.isfinite(timeout_s) or timeout_s <= 0:
        raise PodmanError("invalid preflight timeout")
    executable = shutil.which(binary)
    if not executable:
        raise PodmanError("Podman binary missing or not executable")
    executable = os.path.abspath(executable)
    result = _execute([executable, "info", "--format", "json"], runner, timeout_s, "info")
    if result.returncode:
        raise PodmanError(f"Podman info exited with status {result.returncode}")
    try:
        data = json.loads(result.stdout, object_pairs_hook=_unique_fields, parse_constant=_invalid_constant)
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
    source = _worktree(config.worktree)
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
    config: PodmanConfig, argv: Sequence[str], *, binary: str = "podman", runner: Runner = subprocess.run
) -> subprocess.CompletedProcess[str]:
    status = preflight(binary, runner=runner)
    command = build_command(config, argv, binary=status.binary)
    return _execute(command, runner, config.timeout_s, "run")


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
