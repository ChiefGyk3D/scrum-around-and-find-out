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
import subprocess
import sys
from collections.abc import Mapping, Sequence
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
    pids_limit: int = 64


def _data_directory(value: Path | str) -> str:
    path = Path(value)
    if path == Path("/") or path.anchor != "/" or ".." in path.parts or any(c in str(path) for c in ',"\x00\r\n'):
        raise ValueError("expected an absolute directory safe for a bind mount")
    for home in {Path.home(), Path(pwd.getpwuid(os.geteuid()).pw_dir)}:
        if home.is_relative_to(path) or any(path.is_relative_to(home / name) for name in _SENSITIVE):
            raise ValueError("refusing the home directory, its ancestors or sensitive data")
    # Check each open descriptor, including the leaf. Sticky shared parents like /tmp
    # are acceptable, but a shared directory must never be the writable mount.
    fd = os.open("/", trust._DIR_FLAGS)
    try:
        trust._check_directory(fd)
        for part in path.parts[1:]:
            child = os.open(part, trust._DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
            trust._check_directory(fd, allow_private_group=True)
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or (
            info.st_mode & trust.GROUP_OR_OTHER_WRITE and not trust._private_group_dir(info, True)
        ):
            raise ValueError("data directory must be owned by this user and private to this user for writes")
    finally:
        os.close(fd)
    return str(path)


def _validate(config: McpConfineConfig, backend: str) -> str:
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
    if any(type(limit) is not int or limit <= 0 for limit in (config.memory_mb, config.pids_limit)):
        raise ValueError("memory and process limits must be positive integers")
    for key, value in config.env.items():
        if not _KEY.fullmatch(key) or _CREDENTIAL.fullmatch(key) or "\x00" in value:
            raise ValueError("invalid or credential-bearing environment setting")
    return _data_directory(config.data_dir)


def build_bwrap_command(config: McpConfineConfig, *, binary: str = "bwrap") -> list[str]:
    data = _validate(config, "bwrap")
    argv = [binary, "--die-with-parent", "--unshare-all", "--new-session", "--clearenv"]
    for directory in ("/usr", "/bin", "/lib", "/lib64"):
        if directory != "/lib64" or Path(directory).exists():
            argv.extend(("--ro-bind", directory, directory))
    argv.extend(("--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--bind", data, data, "--chdir", data))  # noqa: S108
    for key, value in config.env.items():
        argv.extend(("--setenv", key, value))
    return [*argv, "--", *config.command]


def build_podman_command(config: McpConfineConfig, *, binary: str = "podman") -> list[str]:
    data = _validate(config, "podman")
    if not config.image or not _IMAGE.fullmatch(config.image) or config.image.lower().endswith(":latest"):
        raise ValueError("expected an image with an explicit non-latest tag or SHA-256 digest")
    argv = [
        binary,
        "run",
        "-i",
        "--rm",
        "--init",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--userns=keep-id",
        "--network=none",
        f"--pids-limit={config.pids_limit}",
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
    """Apply virtual memory and file-size bounds in the child before execing bwrap."""
    mem_bytes = memory_mb * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))


def run_cli(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="safo-mcp-wrap", allow_abbrev=False)
    parser.add_argument("--backend", required=True, choices=("bwrap", "podman"))
    parser.add_argument("--data-dir", required=True)
    parser.add_argument("--image")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S)
    parser.add_argument("--memory-mb", type=int, default=512)
    parser.add_argument("--pids-limit", type=int, default=64)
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
        build = build_bwrap_command if args.backend == "bwrap" else build_podman_command
        command = build(config)
        if args.dry_run:
            # Keep output.line's workflow-command escaping from breaking JSON.
            output.write(sys.stdout, json.dumps(command).replace("::", r"\u003a\u003a"))
            return 0
        binary = shutil.which(args.backend)
        if binary is None or os.path.dirname(binary) not in trust.SYSTEM_EXECUTABLE_DIRS:
            raise ValueError(f"{args.backend} is unavailable")
        command[0] = binary
        if args.backend == "podman" and os.geteuid() == 0:
            raise ValueError("Podman requires a non-root user")
        # Keep stdio inherited. Only the launcher gets host runtime settings.
        runtime = {"PATH": os.defpath}
        if args.backend == "podman":
            for key in ("HOME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"):
                if key in os.environ:
                    runtime[key] = os.environ[key]
        preexec = (lambda: _bwrap_rlimits(config.memory_mb)) if args.backend == "bwrap" else None
        return subprocess.run(  # noqa: S603
            command,
            env=runtime,
            timeout=config.timeout_s,
            preexec_fn=preexec,
            check=False,
        ).returncode
    except (ConfigError, ValueError, OSError, KeyError, subprocess.TimeoutExpired) as exc:
        output.write(sys.stderr, f"safo-mcp-wrap: {exc}")
        return 2


if __name__ == "__main__":
    sys.exit(run_cli())
