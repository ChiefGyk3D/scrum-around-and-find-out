# SPDX-License-Identifier: Apache-2.0
"""Check launcher policy and stdio command construction without launching a server."""

import os
import shutil
import subprocess
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest

from safo import bounded, trust
from safo.errors import ConfigError
from safo.mcp_confine import McpConfineConfig, build_bwrap_command, build_podman_command, run_cli


@pytest.fixture
def data(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Model a private filesystem root so tests can set ownership policy independently of the runner's ancestors."""
    real_open = os.open

    def open_tree(path: str, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
        return real_open(tmp_path if path == "/" else path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", open_tree)
    (tmp_path / "notes").mkdir(mode=0o700)
    return Path("/notes")


def _config(data: Path) -> McpConfineConfig:
    return McpConfineConfig("bwrap", data, ("server", "--stdio"), {"MODE": "local"}, 30)


def test_bwrap(data: Path) -> None:
    cmd = build_bwrap_command(_config(data))
    assert cmd[:5] == ["bwrap", "--die-with-parent", "--unshare-all", "--new-session", "--clearenv"]
    for directory in ("/usr", "/bin", "/lib", "/lib64"):
        if Path(directory).exists():
            i = cmd.index(directory)
            assert cmd[i - 1 : i + 2] == ["--ro-bind", directory, directory]
    assert cmd[cmd.index("--proc") :] == [
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--bind",
        "/notes",
        "/notes",
        "--chdir",
        "/notes",
        "--setenv",
        "MODE",
        "local",
        "--",
        "server",
        "--stdio",
    ]


@pytest.mark.parametrize("image", ["server:1", "registry:5000/team/server:v2", "server@sha256:" + "a" * 64])
def test_podman(data: Path, image: str) -> None:
    cmd = build_podman_command(replace(_config(data), backend="podman", image=image))
    assert cmd[:5] == ["podman", "run", "-i", "--rm", "--init"]
    assert {
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--userns=keep-id",
        "--network=none",
        "--pids-limit=64",
        "--memory=512m",
        "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=128m",
        "--mount=type=bind,src=/notes,dst=/data,rw",
        "--workdir=/data",
        "--env-host=false",
        "--env=MODE=local",
        "--http-proxy=false",
        "--pull=never",
    } <= set(cmd)
    assert cmd[-4:] == ["--", image, "server", "--stdio"]


@pytest.mark.parametrize("image", [None, "-bad:v1", "app", "registry:5000/app", "app:latest", "app@sha256:abcd"])
def test_bad_image(data: Path, image: str | None) -> None:
    with pytest.raises(ValueError, match="image"):
        build_podman_command(replace(_config(data), backend="podman", image=image))


@pytest.mark.parametrize(
    "key",
    [
        "a",
        "2BAD",
        "A" * 65,
        "AWS_REGION",
        "DOPPLER_X",
        "SSH_AUTH_SOCK",
        "X_TOKEN",
        "X_API_KEY",
        "X_PASSWORD",
        "X_SECRET",
        "X_PRIVATE_KEY",
    ],
)
def test_env(data: Path, key: str) -> None:
    with pytest.raises(ValueError, match="environment"):
        build_bwrap_command(replace(_config(data), env={key: "value"}))


def test_untrusted_paths(data: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, no_fd_leak: None) -> None:
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: Path("/user")))
    (tmp_path / "user").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "notes")
    (tmp_path / "notes" / "inner").mkdir()
    for name in (".ssh", ".gnupg", ".aws", ".config", ".kube", ".docker", ".claude", ".codex"):
        (tmp_path / "user" / name / "inner").mkdir(parents=True)
        with pytest.raises(ValueError):
            build_bwrap_command(_config(Path("/user") / name / "inner"))
    for path in ("/", "/user", "relative", "/notes/../notes", "/notes,rw", "//user"):
        with pytest.raises(ValueError):
            build_bwrap_command(_config(Path(path)))
    for path in ("/link", "/link/inner", "/missing"):
        with pytest.raises(OSError):
            build_bwrap_command(_config(Path(path)))
    (tmp_path / "notes").chmod(0o777)
    with pytest.raises(ConfigError):
        build_bwrap_command(_config(data / "inner"))


def test_private_group(data: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "notes").chmod(0o770)
    monkeypatch.setattr(trust, "private_group", lambda gid: True)
    assert build_bwrap_command(_config(data))
    monkeypatch.setattr(trust, "private_group", lambda gid: False)
    with pytest.raises(ConfigError):
        build_bwrap_command(_config(data))


def test_invalid_config(data: Path) -> None:
    cfg = _config(data)
    for bad in (
        replace(cfg, backend="other"),
        replace(cfg, command=[]),
        replace(cfg, command=["a\0b"]),
        replace(cfg, env={"MODE": "x\0y"}),
        replace(cfg, timeout_s=0),
    ):
        with pytest.raises(ValueError):
            build_bwrap_command(bad)


def test_cli(data: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    launch = Mock()
    monkeypatch.setattr(subprocess, "run", launch)
    monkeypatch.setattr(shutil, "which", lambda name: None)
    args = ["--backend", "bwrap", "--data-dir", str(data)]
    assert run_cli([*args, "--dry-run", "--env", "MODE=a::b", "--", "server"]) == 0
    assert bounded.loads(capsys.readouterr().out)[-5:] == ["--setenv", "MODE", "a::b", "--", "server"]
    assert run_cli([*args, "--", "server"]) == 2
    assert "bwrap is unavailable" in capsys.readouterr().err
    assert run_cli([*args, "--env", "BAD_TOKEN=private", "--", "server"]) == 2
    assert "private" not in capsys.readouterr().err
    launch.assert_not_called()


def test_launch_inherits_stdio_only(data: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    launch = Mock(return_value=subprocess.CompletedProcess(["bwrap"], 17))
    monkeypatch.setattr(subprocess, "run", launch)
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/bwrap")
    monkeypatch.setenv("EXAMPLE_TOKEN", "ambient")
    assert run_cli(["--backend", "bwrap", "--data-dir", str(data), "--", "server"]) == 17
    cmd = launch.call_args.args[0]
    assert cmd[0] == "/usr/bin/bwrap"
    assert cmd[-2:] == ["--", "server"]
    assert launch.call_args.kwargs["env"] == {"PATH": os.defpath}
    assert launch.call_args.kwargs["timeout"] == 3600.0
    assert launch.call_args.kwargs["check"] is False
    assert callable(launch.call_args.kwargs["preexec_fn"])
