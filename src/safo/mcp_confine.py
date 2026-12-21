# SPDX-License-Identifier: Apache-2.0
"""Launch a stdio MCP server with one writable host directory and no network."""

from __future__ import annotations

import argparse
import json
import math
import os
import pwd
import re
import resource
import shutil
import stat
import subprocess
import sys
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from safo import output, trust
from safo.errors import ConfigError

_SENSITIVE = (".ssh", ".gnupg", ".aws", ".config", ".kube", ".docker", ".claude", ".codex")
_KEY = re.compile(r"[A-Z_][A-Z0-9_]{0,63}")
_CREDENTIAL = re.compile(r"AWS_.*|DOPPLER_.*|SSH_AUTH_SOCK|(?:.*_)?(?:TOKEN|API_KEY|PASSWORD|SECRET|PRIVATE_KEY)")
_IMAGE = re.compile(
    r"(?:[a-z0-9][a-z0-9.-]*:[0-9]+/)?"
    r"[a-z0-9]+(?:(?:[._/]|__|-+)[a-z0-9]+)*"
    r"(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}|@sha256:[a-f0-9]{64})"
)


@dataclass(frozen=True)
class McpConfineConfig:
    backend: str
    data_dir: Path | str
    command: Sequence[str]
    env: Mapping[str, str]
    timeout_s: float | None
    image: str | None = None
    memory_mb: int = 512
    pids_limit: int | None = None


@contextmanager
def _data_directory(value: Path | str, binary: str) -> Iterator[tuple[str, int]]:
    path = Path(value)
    if path == Path("/") or path.anchor != "/" or ".." in path.parts or any(c in str(path) for c in ',"\x00\r\n'):
        raise ValueError("expected an absolute directory safe for a bind mount")
    refusal = "refusing the home directory, its ancestors or sensitive data"
    homes = {Path.home(), Path(pwd.getpwuid(os.geteuid()).pw_dir)}
    homes |= {Path(os.path.realpath(home)) for home in homes}
    protected = homes | {parent for home in homes for parent in home.parents}
    secrets = {home / name for home in homes for name in _SENSITIVE}
    secrets |= {Path(os.path.realpath(secret)) for secret in secrets}
    overlap = "data directory overlaps an executable directory"
    executable_dirs = {Path(directory) for directory in trust.SYSTEM_EXECUTABLE_DIRS}
    if Path(binary).is_absolute():
        executable_dirs.add(Path(binary).parent)
    executable_dirs |= {directory.resolve() for directory in executable_dirs}
    for candidate in (path, Path(os.path.realpath(path))):
        if any(candidate.is_relative_to(d) or d.is_relative_to(candidate) for d in executable_dirs):
            raise ValueError(overlap)
        if candidate in protected or any(candidate.is_relative_to(secret) for secret in secrets):
            raise ValueError(refusal)
    # Check each open descriptor, including the leaf. Sticky shared parents like /tmp
    # are acceptable, but a shared directory must never be the writable mount.
    fd = os.open("/", trust._DIR_FLAGS)
    try:
        trust._check_directory(fd)
        opened = set()
        for part in path.parts[1:]:
            child = os.open(part, trust._DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
            trust._check_directory(fd, allow_private_group=True)
            info = os.fstat(fd)
            opened.add((info.st_dev, info.st_ino))
        # Bind mounts can give the same directory unrelated canonical names.
        # Only the leaf must avoid home and its parents. No component may be a secret.
        if any(os.path.samestat(info, os.stat(directory)) for directory in protected):
            raise ValueError(refusal)
        for directory in secrets | executable_dirs:
            try:
                metadata = directory.stat()
            except FileNotFoundError:
                continue
            if (metadata.st_dev, metadata.st_ino) in opened:
                raise ValueError(overlap if directory in executable_dirs else refusal)
        if info.st_uid != os.geteuid() or (
            info.st_mode & trust.GROUP_OR_OTHER_WRITE and not trust._private_group_dir(info, True)
        ):
            raise ValueError("data directory must be owned by this user and private to this user for writes")
        yield str(path), fd
    finally:
        os.close(fd)


def _validate(config: McpConfineConfig, backend: str) -> None:
    if config.backend != backend:
        raise ValueError("unexpected confinement backend")
    if (
        isinstance(config.command, str | bytes)
        or not config.command
        or not config.command[0]
        or any(not isinstance(arg, str) or "\x00" in arg for arg in config.command)
    ):
        raise ValueError("expected a nonempty command without NUL bytes")
    if config.timeout_s is not None and (not math.isfinite(config.timeout_s) or config.timeout_s <= 0):
        raise ValueError("timeout must be positive and finite")
    if backend == "bwrap" and config.pids_limit is not None:
        raise ValueError("--pids-limit is supported only by Podman")
    if (
        type(config.memory_mb) is not int
        or config.memory_mb <= 0
        or (config.pids_limit is not None and (type(config.pids_limit) is not int or config.pids_limit <= 0))
    ):
        raise ValueError("memory and process limits must be positive integers")
    for key, value in config.env.items():
        if not _KEY.fullmatch(key) or _CREDENTIAL.fullmatch(key) or "\x00" in value:
            raise ValueError("invalid or credential-bearing environment setting")


def build_bwrap_command(config: McpConfineConfig, *, binary: str = "bwrap") -> list[str]:
    """Preview the mount by name. Live launches require the open descriptor."""
    _validate(config, "bwrap")
    with _data_directory(config.data_dir, binary) as (data, _):
        return _bwrap_command(config, binary, data, None)


def _bwrap_command(config: McpConfineConfig, binary: str, data: str, fd: int | None) -> list[str]:
    argv = [binary, "--die-with-parent", "--unshare-all", "--new-session", "--clearenv"]
    for directory in ("/usr", "/bin", "/lib", "/lib64"):
        if directory != "/lib64" or Path(directory).exists():
            argv.extend(("--ro-bind", directory, directory))
    argv.extend(("--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"))  # noqa: S108
    argv.extend(("--bind", data) if fd is None else ("--bind-fd", str(fd)))
    argv.extend((data, "--chdir", data))
    for key, value in config.env.items():
        argv.extend(("--setenv", key, value))
    return [*argv, "--", *config.command]


def build_podman_command(config: McpConfineConfig, *, binary: str = "podman") -> list[str]:
    """Preview the mount by name without retaining a descriptor."""
    _validate(config, "podman")
    with _data_directory(config.data_dir, binary) as (data, _):
        return _podman_command(config, binary, data)


def _podman_command(config: McpConfineConfig, binary: str, data: str) -> list[str]:
    if not config.image or not _IMAGE.fullmatch(config.image) or config.image.lower().endswith(":latest"):
        raise ValueError("expected an image with an explicit non-latest tag or SHA-256 digest")
    argv = [
        binary,
        # Global Podman option. containers.conf alone does not disable mounts.conf.
        "--default-mounts-file=/dev/null",
        "run",
        "-i",
        "--rm",
        "--init",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--userns=keep-id",
        "--network=none",
        f"--pids-limit={config.pids_limit if config.pids_limit is not None else 64}",
        f"--memory={config.memory_mb}m",
        "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=128m",
        f"--mount=type=bind,src={data},dst=/data,rw",
        "--workdir=/data",
        "--env-host=false",
        "--http-proxy=false",
        "--pull=never",
    ]
    argv.extend(f"--env={key}={value}" for key, value in config.env.items())
    return [*argv, "--", config.image, *config.command]


DEFAULT_TIMEOUT_S = 3600.0


def _bwrap_rlimits(memory_mb: int) -> None:
    """Apply a virtual memory bound in the child before execing bwrap."""
    mem_bytes = memory_mb * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))


def _backend_binary(name: str) -> str:
    candidate = shutil.which(name)
    if candidate is None or os.path.dirname(candidate) not in trust.SYSTEM_EXECUTABLE_DIRS:
        raise ValueError(f"{name} is unavailable")
    path = Path(candidate).resolve(strict=True)
    if path.name != name or str(path.parent) not in trust.SYSTEM_EXECUTABLE_DIRS:
        raise ValueError(f"untrusted {name} path")
    # Execute only the canonical path checked here. Unlike data paths, even
    # sticky writable directories are forbidden for launcher binaries.
    for parent in reversed(path.parents):
        info = os.lstat(parent)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & trust.GROUP_OR_OTHER_WRITE:
            raise ValueError(f"untrusted {name} directory")
    info = os.lstat(path)
    if info.st_uid != 0:
        raise ValueError(f"{name} executable must be owned by root")
    trust._judge(info, allow_root=True)
    if info.st_mode & (stat.S_ISUID | stat.S_ISGID) or not os.access(path, os.X_OK):
        raise ValueError(f"unsafe {name} executable")
    return str(path)


def run_cli(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="safo-mcp-wrap", allow_abbrev=False)
    parser.add_argument("--backend", required=True, choices=("bwrap", "podman"))
    parser.add_argument("--data-dir", required=True)
    parser.add_argument("--image")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S)
    parser.add_argument("--memory-mb", type=int, default=512)
    parser.add_argument("--pids-limit", type=int, help="Podman only (default 64)")
    parser.add_argument("--env", action="append", default=[])
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    try:
        if not args.command or args.command[0] != "--":
            raise ValueError("expected -- before the server command")
        env: dict[str, str] = {}
        for item in args.env:
            key, sep, value = item.partition("=")
            if not sep or key in env:
                raise ValueError("expected distinct KEY=VAL settings")
            env[key] = value
        config = McpConfineConfig(
            args.backend,
            args.data_dir,
            args.command[1:],
            env,
            args.timeout,
            args.image,
            args.memory_mb,
            args.pids_limit,
        )
        if args.dry_run:
            build = build_bwrap_command if args.backend == "bwrap" else build_podman_command
            command = build(config)
            # Keep output.line's workflow-command escaping from breaking JSON.
            output.write(sys.stdout, json.dumps(command).replace("::", r"\u003a\u003a"))
            return 0
        if args.backend == "podman" and os.geteuid() == 0:
            raise ValueError("Podman requires a non-root user")
        # Keep stdio inherited. Only the launcher gets host runtime settings.
        runtime = {"PATH": os.defpath}
        if args.backend == "podman":
            for key in ("HOME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"):
                if key in os.environ:
                    runtime[key] = os.environ[key]
        preexec = (lambda: _bwrap_rlimits(config.memory_mb)) if args.backend == "bwrap" else None
        binary = _backend_binary(args.backend)
        _validate(config, args.backend)
        with _data_directory(config.data_dir, binary) as (data, fd):
            if args.backend == "bwrap":
                command = _bwrap_command(config, binary, data, fd)
                pass_fds: tuple[int, ...] = (fd,)
            else:
                # Podman accepts a path. Its runtime may close inherited fds,
                # so keep the source anchored in this process until run returns.
                source = f"/proc/{os.getpid()}/fd/{fd}"
                if not os.path.samestat(os.fstat(fd), os.stat(source)):
                    raise ValueError("mount source identity changed")
                command = _podman_command(config, binary, source)
                pass_fds = ()
            return subprocess.run(  # noqa: S603
                command,
                env=runtime,
                timeout=config.timeout_s,
                preexec_fn=preexec,
                pass_fds=pass_fds,
                check=False,
            ).returncode
    except subprocess.TimeoutExpired:
        output.write(sys.stderr, "safo-mcp-wrap: launch timed out")
        return 2
    except (OSError, subprocess.SubprocessError):
        output.write(sys.stderr, "safo-mcp-wrap: launch failed")
        return 2
    except (ConfigError, ValueError, KeyError) as exc:
        output.write(sys.stderr, f"safo-mcp-wrap: {exc}")
        return 2


if __name__ == "__main__":
    sys.exit(run_cli())
