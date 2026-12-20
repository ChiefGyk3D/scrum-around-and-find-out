# SPDX-License-Identifier: Apache-2.0
"""Check launcher policy, stdio command construction, and real Bubblewrap isolation."""

import os
import pwd
import shutil
import subprocess
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest

from safo import bounded, mcp_confine, trust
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
    assert cmd[:6] == ["podman", "--default-mounts-file=/dev/null", "run", "-i", "--rm", "--init"]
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


@pytest.mark.parametrize("source", ["HOME", "passwd"])
def test_symlinked_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], source: str
) -> None:
    # Runner-owned ancestors can otherwise mask the home policy under test.
    monkeypatch.setattr(trust, "_check_directory", Mock())
    home = tmp_path / "users" / "real_home"
    secret = tmp_path / "keys"
    home.mkdir(parents=True)
    secret.mkdir()
    (home / ".ssh").symlink_to(secret)
    link = tmp_path / "home_link"
    link.symlink_to(home)
    if source == "HOME":
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: link))
    else:
        monkeypatch.setattr(pwd, "getpwuid", lambda uid: Mock(pw_dir=str(link)))

    for path in (home, home.parent, secret):
        assert run_cli(["--backend", "bwrap", "--data-dir", str(path), "--dry-run", "--", "server"]) == 2
        result = capsys.readouterr()
        assert "refusing the home directory" in result.err
        assert not result.out


def test_home_descriptor_identity(data: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The fixture opens /notes as tmp_path/notes, modeling two names for one inode.
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "notes"))
    with pytest.raises(ValueError, match="refusing the home directory"):
        build_bwrap_command(_config(data))


@pytest.mark.parametrize("path", ["/usr", "/usr/bin", "/usr/bin/data", "/bin/data", "/opt/tools/data"])
def test_executable_overlap(data: Path, path: str) -> None:
    with pytest.raises(ValueError, match="overlaps"):
        build_bwrap_command(_config(Path(path)), binary="/opt/tools/bwrap")


def test_executable_alias(data: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(trust, "SYSTEM_EXECUTABLE_DIRS", (str(tmp_path / "notes"),))
    with pytest.raises(ValueError, match="overlaps"):
        build_podman_command(replace(_config(data), backend="podman", image="server:1"))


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
    monkeypatch.setattr(mcp_confine, "_backend_binary", lambda name: "/usr/bin/bwrap")
    monkeypatch.setenv("EXAMPLE_TOKEN", "ambient")
    assert run_cli(["--backend", "bwrap", "--data-dir", str(data), "--", "server"]) == 17
    cmd = launch.call_args.args[0]
    assert cmd[0] == "/usr/bin/bwrap"
    assert cmd[-2:] == ["--", "server"]
    assert launch.call_args.kwargs["env"] == {"PATH": os.defpath}
    assert launch.call_args.kwargs["timeout"] == 3600.0
    assert launch.call_args.kwargs["check"] is False
    assert callable(launch.call_args.kwargs["preexec_fn"])


@pytest.mark.parametrize("failure", [subprocess.TimeoutExpired, subprocess.CalledProcessError, OSError])
def test_launch_errors_are_private(
    data: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    no_fd_leak: None,
    failure: type[Exception],
) -> None:
    def fail(command: list[str], **kwargs: object) -> None:
        assert "env-sentinel-1151" in command and "arg-sentinel-1151" in command
        if failure is subprocess.TimeoutExpired:
            raise subprocess.TimeoutExpired(command, 1)
        raise failure(1, command)

    monkeypatch.setattr(mcp_confine, "_backend_binary", lambda name: "/usr/bin/bwrap")
    monkeypatch.setattr(subprocess, "run", fail)
    args = ["--backend", "bwrap", "--data-dir", str(data), "--env", "MODE=env-sentinel-1151"]
    assert run_cli([*args, "--", "server", "arg-sentinel-1151"]) == 2
    result = capsys.readouterr()
    assert "sentinel-1151" not in result.out + result.err
    assert not result.out
    assert result.err.strip() == (
        "safo-mcp-wrap: launch timed out" if failure is subprocess.TimeoutExpired else "safo-mcp-wrap: launch failed"
    )


@pytest.mark.parametrize("name", ["bwrap", "podman"])
def test_mount_survives_symlink_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, no_fd_leak: None, name: str
) -> None:
    if name == "podman" and os.geteuid() == 0:
        pytest.skip("Podman requires a non-root user")
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    original = data.stat()
    other = tmp_path / "other"
    other.mkdir()
    monkeypatch.setattr(trust, "_check_directory", Mock())
    monkeypatch.setattr(mcp_confine, "_backend_binary", lambda backend: f"/usr/bin/{backend}")
    real_run = subprocess.run

    def launch(
        command: list[str], *, pass_fds: tuple[int, ...], **kwargs: object
    ) -> subprocess.CompletedProcess[bytes]:
        data.rename(tmp_path / "moved")
        data.symlink_to(other)
        if name == "bwrap":
            fd = command[command.index("--bind-fd") + 1]
            assert pass_fds == (int(fd),)
            source = f"/proc/self/fd/{fd}"
        else:
            assert not pass_fds
            mount = next(arg for arg in command if arg.startswith("--mount="))
            source = mount.split("src=")[1].split(",")[0]
            assert source.startswith(f"/proc/{os.getpid()}/fd/")
        # Resolve in a separate process after exec, as the launcher would.
        result = real_run(
            ["/usr/bin/stat", "-Lc", "%d:%i", source], pass_fds=pass_fds, capture_output=True, check=True, timeout=5
        )
        assert result.stdout.strip() == f"{original.st_dev}:{original.st_ino}".encode()
        return result

    monkeypatch.setattr(subprocess, "run", launch)
    assert run_cli(["--backend", name, "--data-dir", str(data), "--image", "server:1", "--", "server"]) == 0


def test_process_limit(data: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cfg = replace(_config(data), pids_limit=12)
    with pytest.raises(ValueError, match="only by Podman"):
        build_bwrap_command(cfg)
    args = ["--backend", "bwrap", "--data-dir", str(data), "--pids-limit", "64"]
    assert run_cli([*args, "--dry-run", "--", "server"]) == 2
    assert "--pids-limit is supported only by Podman" in capsys.readouterr().err
    podman = replace(cfg, backend="podman", image="server:1")
    assert "--pids-limit=12" in build_podman_command(podman)
    with pytest.raises(ValueError, match="positive integers"):
        build_podman_command(replace(podman, pids_limit=0))


@pytest.fixture
def backend(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = tmp_path / "bin"
    directory.mkdir(mode=0o755)
    binary = directory / "bwrap"
    binary.touch(mode=0o755)
    tmp_path.chmod(0o700)
    monkeypatch.setattr(trust, "SYSTEM_EXECUTABLE_DIRS", (str(directory),))
    monkeypatch.setattr(shutil, "which", lambda name: str(binary))
    # Model trusted system ancestors above our private test tree, including /tmp.
    real_lstat = os.lstat
    parents = set(tmp_path.parents)

    def lstat(path: Path | str, *, dir_fd: int | None = None) -> os.stat_result:
        info = real_lstat(path, dir_fd=dir_fd)
        if Path(path) in parents:
            return os.stat_result((0o40755, info.st_ino, info.st_dev, 1, 0, 0, 0, 0, 0, 0))
        if Path(path) in (tmp_path, directory, binary):
            return os.stat_result((*info[:4], 0, *info[5:]))
        return info

    monkeypatch.setattr(os, "lstat", lstat)
    return binary


@pytest.mark.parametrize("mode", [0o775, 0o757, 0o4755, 0o2755, 0o644])
def test_backend_permissions(backend: Path, mode: int) -> None:
    assert mcp_confine._backend_binary("bwrap") == str(backend)
    backend.chmod(mode)
    with pytest.raises((ConfigError, ValueError)):
        mcp_confine._backend_binary("bwrap")


@pytest.mark.parametrize("level", [0, 1])
def test_backend_writable_ancestor(backend: Path, level: int) -> None:
    backend.parents[level].chmod(0o1777)
    with pytest.raises(ValueError, match="directory"):
        mcp_confine._backend_binary("bwrap")


@pytest.mark.parametrize("directory", [True, False])
@pytest.mark.parametrize("owner", [1000, 1001], ids=["current-user", "other-user"])
def test_backend_untrusted_owner(backend: Path, monkeypatch: pytest.MonkeyPatch, directory: bool, owner: int) -> None:
    original = os.lstat
    monkeypatch.setattr(trust, "effective_uid", lambda: 1000)
    target = backend.parent if directory else backend

    def lstat(path: Path | str, *, dir_fd: int | None = None) -> os.stat_result:
        info = original(path, dir_fd=dir_fd)
        if Path(path) == target:
            return os.stat_result((*info[:4], owner, *info[5:]))
        return info

    monkeypatch.setattr(os, "lstat", lstat)
    with pytest.raises((ConfigError, ValueError), match=r"directory|owned"):
        mcp_confine._backend_binary("bwrap")


def test_backend_symlink_outside_system_dirs(backend: Path) -> None:
    target = backend.rename(backend.parent.parent / "bwrap")
    backend.symlink_to(target)
    with pytest.raises(ValueError, match="path"):
        mcp_confine._backend_binary("bwrap")


@pytest.mark.skipif(shutil.which("bwrap") is None, reason="Bubblewrap is absent")
@pytest.mark.skipif(os.stat("/").st_uid != 0, reason="sandbox remaps root ownership")
def test_real_bwrap_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    (tmp_path / "outside").touch()
    home = tmp_path / "home"
    ssh = home / ".ssh"
    ssh.mkdir(parents=True)
    (ssh / "marker").touch()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("AMBIENT_PROBE", "host")
    probe = """
import os
import socket
import sys
from pathlib import Path
assert not Path(sys.argv[1], '.ssh').exists()
assert os.readlink('/proc/self/ns/net') != sys.argv[2]
assert {name for _, name in socket.if_nameindex()} <= {'lo'}
assert 'AMBIENT_PROBE' not in os.environ
assert not Path('../outside').exists()
Path('result').write_text('confined')
"""
    args = [
        "--backend",
        "bwrap",
        "--data-dir",
        str(data),
        "--timeout",
        "10",
        "--",
        "/usr/bin/python3",
        "-I",
        "-c",
        probe,
        str(home),
        os.readlink("/proc/self/ns/net"),
    ]
    result = run_cli(args)
    err = capfd.readouterr().err
    if (
        result
        and "bwrap:" in err
        and any(
            msg in err
            for msg in (
                "Operation not permitted",
                "No permissions to create new namespace",
                "Creating new namespace failed: Permission denied",
            )
        )
    ):
        pytest.skip(err.strip())
    assert result == 0, err
    assert (data / "result").read_text() == "confined"
