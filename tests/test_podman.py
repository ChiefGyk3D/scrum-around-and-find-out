# SPDX-License-Identifier: Apache-2.0
"""Podman configuration and argument vector contract (#1132)."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest

from safo import podman, trust

IMAGE = "example.org/team/runner:1.0"
DIGEST = "example.org/team/runner@sha256:" + "a" * 64


def test_default_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("UNRELATED_VAR", "ambient")
    worktree = tmp_path / "two words"
    worktree.mkdir()
    config = podman.PodmanConfig(image=IMAGE, worktree=worktree, env={"MODE": "test run"})
    assert list(podman.build_command(config, ["tool", "two words", "--verbose"])) == [
        "podman",
        "run",
        "--rm",
        "--default-mounts-file=/dev/null",
        "--init",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--userns=keep-id",
        "--network=none",
        "--pids-limit=256",
        "--cpus=2.0",
        "--memory=2048m",
        "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=256m",
        f"--mount=type=bind,src={worktree},dst=/work,rw",
        "--workdir=/work",
        "--env-host=false",
        "-e",
        "MODE=test run",
        "--",
        IMAGE,
        "tool",
        "two words",
        "--verbose",
    ]


@pytest.mark.parametrize(
    "image",
    [
        "",
        "runner",
        "-runner:1",
        "runner:1\x00",
        "runner:1\n",
        "../runner:1",
        "example.org:5000/team/runner",
        "runner:latest",
        "runner:",
        "runner:bad tag",
        DIGEST[:-1],
        DIGEST + "0",
    ],
)
def test_invalid_image(tmp_path: Path, image: str) -> None:
    with pytest.raises(podman.PodmanError):
        podman.PodmanConfig(image=image, worktree=tmp_path)


def test_image_policy(tmp_path: Path) -> None:
    podman.PodmanConfig(image="runner:latest", worktree=tmp_path, allow_latest=True)
    with pytest.raises(podman.PodmanError):
        podman.PodmanConfig(image=IMAGE, worktree=tmp_path, require_digest=True)
    pinned = podman.PodmanConfig(image=DIGEST, worktree=tmp_path, require_digest=True)
    command = list(podman.build_command(pinned, ["tool"]))
    assert command[-3:] == ["--", DIGEST, "tool"]
    assert "-e" not in command


def test_invalid_worktree(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    file = tmp_path / "file"
    file.touch()
    directory = tmp_path / "directory"
    directory.mkdir()
    link = tmp_path / "link"
    link.symlink_to(directory)
    for path in (Path("/"), Path.home(), Path("directory"), file, link, tmp_path / "missing"):
        with pytest.raises(podman.PodmanError):
            podman.PodmanConfig(image=IMAGE, worktree=path)


@pytest.mark.parametrize("name", ["a,b", "a\nb"])
def test_invalid_mount_path(tmp_path: Path, name: str) -> None:
    directory = tmp_path / name
    directory.mkdir()
    with pytest.raises(podman.PodmanError):
        podman.PodmanConfig(image=IMAGE, worktree=directory)


@pytest.mark.parametrize("network", ["pasta", "slirp4netns"])
def test_network_requires_opt_in(tmp_path: Path, network: str) -> None:
    with pytest.raises(podman.PodmanError):
        podman.PodmanConfig(image=IMAGE, worktree=tmp_path, network=network)
    config = podman.PodmanConfig(image=IMAGE, worktree=tmp_path, network=network, allow_network=True)
    assert f"--network={network}" in podman.build_command(config, ["tool"])


@pytest.mark.parametrize("network", ["host", "bridge", "unknown"])
def test_unsupported_network(tmp_path: Path, network: str) -> None:
    with pytest.raises(podman.PodmanError):
        podman.PodmanConfig(image=IMAGE, worktree=tmp_path, network=network, allow_network=True)


@pytest.mark.parametrize(
    "key",
    [
        "",
        "lower",
        "1VAR",
        "INVALID-KEY",
        "KEY",
        "AUTH",
        "COOKIE",
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD_FILE",
        "DB_PASS",
        "SERVICE_APIKEY_ID",
        "CREDENTIAL_PATH",
        "APP_CREDENTIALS_FILE",
        "HTTP_AUTHORIZATION",
        "SESSION_ID",
        "PRIVATE_DATA",
        "APP_SIGNING_ID",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "AWS_REGION",
        "DOPPLER_PROJECT",
        "SSH_AUTH_SOCK",
    ],
)
def test_disallowed_env_key(tmp_path: Path, key: str) -> None:
    with pytest.raises(podman.PodmanError):
        podman.PodmanConfig(image=IMAGE, worktree=tmp_path, env={key: "test"})


@pytest.mark.parametrize(
    ("field", "low", "high"),
    [
        ("cpus", 0.25, 16),
        ("memory_mb", 128, 65536),
        ("pids_limit", 16, 4096),
        ("tmpfs_mb", 16, 4096),
        ("timeout_s", 5, 7200),
        ("max_output_bytes", 1, 64 << 20),
    ],
)
def test_resource_bounds(tmp_path: Path, field: str, low: float, high: int) -> None:
    def config(value: float) -> podman.PodmanConfig:
        options: dict[str, Any] = {field: value}
        return podman.PodmanConfig(image=IMAGE, worktree=tmp_path, **options)

    config(low)
    config(high)
    for value in (low - 1, high + 1):
        with pytest.raises(podman.PodmanError):
            config(value)


def test_custom_limits(tmp_path: Path) -> None:
    config = podman.PodmanConfig(image=IMAGE, worktree=tmp_path, cpus=0.25, memory_mb=512, pids_limit=32, tmpfs_mb=64)
    command = podman.build_command(config, ["tool"])
    assert "--cpus=0.25" in command
    assert "--memory=512m" in command
    assert "--pids-limit=32" in command
    assert "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=64m" in command


@pytest.mark.parametrize("dest", ["", "/", "relative", "/../tmp", "/a//b", "/a/.", "/x,ro", "/x\n", "/x\x00"])
def test_invalid_destination(tmp_path: Path, dest: str) -> None:
    with pytest.raises(podman.PodmanError):
        podman.PodmanConfig(IMAGE, tmp_path, container_workdir=dest)


@pytest.mark.parametrize("argv", [[], [""], ["  "], ["cmd", "x\x00"], "command"])
def test_invalid_command(tmp_path: Path, argv: list[str] | str) -> None:
    with pytest.raises(podman.PodmanError):
        podman.build_command(podman.PodmanConfig(IMAGE, tmp_path), argv)


def test_recheck_worktree(tmp_path: Path) -> None:
    work = tmp_path / "work"
    work.mkdir()
    config = podman.PodmanConfig(IMAGE, work)
    work.rename(tmp_path / "old")
    work.symlink_to(tmp_path / "old")
    with pytest.raises(podman.PodmanError):
        podman.build_command(config, ["cmd"])


def test_env_snapshot(tmp_path: Path) -> None:
    env = {"MODE": "test"}
    config = podman.PodmanConfig(IMAGE, tmp_path, env=env)
    env["GH_TOKEN"] = "ambient"
    assert dict(config.env) == {"MODE": "test"}
    for value in ("a\nb", "a\0b", "x\t"):
        with pytest.raises(podman.PodmanError):
            podman.PodmanConfig(IMAGE, tmp_path, env={"MODE": value})


INFO = json.dumps({"host": {"security": {"rootless": True}, "cgroupVersion": "v2"}, "version": {"Version": "5.0"}})


@pytest.fixture
def engine(monkeypatch: pytest.MonkeyPatch) -> Mock:
    monkeypatch.setattr(os, "geteuid", lambda: 1001)
    monkeypatch.setattr(podman, "_trusted_binary", lambda name: "/bin/podman")
    execute = Mock(return_value=subprocess.CompletedProcess([], 0, INFO, ""))
    monkeypatch.setattr(podman, "_execute", execute)
    return execute


def test_preflight(engine: Mock) -> None:
    assert podman.preflight() == podman.PodmanStatus("/bin/podman", "5.0", True, "v2")
    engine.assert_called_once_with(["/bin/podman", "info", "--format", "json"], 5.0, "info")


@pytest.mark.parametrize("security", [{}, {"rootless": False}, {"rootless": 1}, {"rootless": "true"}, None])
def test_unverified_engine(engine: Mock, security: object) -> None:
    engine.return_value.stdout = json.dumps({"host": {"security": security, "remoteSocket": {"exists": True}}})
    with pytest.raises(podman.PodmanError, match="rootless"):
        podman.preflight()


def test_uid_zero(engine: Mock, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    with pytest.raises(podman.PodmanError, match="uid 0"):
        podman.preflight()
    engine.assert_not_called()


def test_untrusted_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = tmp_path / "podman"
    fake.touch(mode=0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setattr(os, "geteuid", lambda: 1001)
    monkeypatch.setattr(trust, "SYSTEM_EXECUTABLE_DIRS", (str(tmp_path / "empty"),))
    launch = Mock()
    monkeypatch.setattr(subprocess, "Popen", launch)
    for binary in ("podman", str(fake)):
        with pytest.raises(podman.PodmanError, match="missing"):
            podman.preflight(binary)
    assert str(tmp_path) != podman._client_env()["PATH"]
    launch.assert_not_called()


def test_system_binary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    binary = tmp_path / "podman"
    binary.touch(mode=0o755)
    monkeypatch.setattr(trust, "SYSTEM_EXECUTABLE_DIRS", (str(tmp_path),))
    original = Path.lstat

    def metadata(path: Path) -> os.stat_result:
        info = original(path)
        fields = list(info)
        if path in tmp_path.parents:
            fields[0] = info.st_mode & ~trust.GROUP_OR_OTHER_WRITE
        return os.stat_result(fields)

    monkeypatch.setattr(Path, "lstat", metadata)
    monkeypatch.setattr(trust, "_owner_uid", lambda info: 0)
    assert podman._trusted_binary("podman") == str(binary)
    for mode in (0o644, 0o775, 0o757, 0o4755, 0o2755):
        binary.chmod(mode)
        with pytest.raises(podman.PodmanError):
            podman._trusted_binary("podman")
    binary.chmod(0o755)
    monkeypatch.setattr(trust, "_owner_uid", lambda info: 1001)
    with pytest.raises(podman.PodmanError):
        podman._trusted_binary("podman")


@pytest.mark.parametrize(
    "result",
    [
        subprocess.CompletedProcess([], 1, INFO, "private"),
        subprocess.CompletedProcess([], 0, "private", ""),
        subprocess.CompletedProcess([], 0, "[]", ""),
        subprocess.CompletedProcess([], 0, '{"host":{"security":{"rootless":false,"rootless":true}}}', ""),
        subprocess.CompletedProcess([], 0, '{"host":{"security":{"rootless":true}},"value":NaN}', ""),
    ],
)
def test_preflight_failure(engine: Mock, result: object) -> None:
    engine.side_effect = [result]
    with pytest.raises(podman.PodmanError) as error:
        podman.preflight()
    assert "private" not in error.value.reason


@pytest.fixture
def ready(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(podman, "preflight", Mock(return_value=podman.PodmanStatus("/bin/podman", "5", True, "v2")))


def test_hardlink(tmp_path: Path, ready: None, monkeypatch: pytest.MonkeyPatch) -> None:
    work = tmp_path / "work"
    objects = work / ".git" / "objects"
    objects.mkdir(parents=True)
    config = podman.PodmanConfig(IMAGE, work)
    outside = tmp_path / "outside"
    outside.touch()
    (objects / "alias").hardlink_to(outside)
    launch = Mock()
    monkeypatch.setattr(subprocess, "Popen", launch)
    with pytest.raises(podman.PodmanError, match="worktree contains hardlinked file"):
        podman.run_isolated(config, ["cmd"])
    launch.assert_not_called()


def test_scan_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(podman, "_MAX_ENTRIES", 1)
    (tmp_path / "dir").mkdir()
    (tmp_path / "dir" / "file").touch()
    with pytest.raises(podman.PodmanError, match="scan limit"):
        podman.build_command(podman.PodmanConfig(IMAGE, tmp_path), ["cmd"])


def test_swap_before_launch(tmp_path: Path, ready: None, monkeypatch: pytest.MonkeyPatch) -> None:
    work = tmp_path / "work"
    work.mkdir()
    config = podman.PodmanConfig(IMAGE, work)
    launch = Mock()
    monkeypatch.setattr(subprocess, "Popen", launch)

    def swap() -> dict[str, str]:
        work.rename(tmp_path / "old")
        work.mkdir()
        return {}

    monkeypatch.setattr(podman, "_client_env", swap)
    with pytest.raises(podman.PodmanError, match="identity changed"):
        podman.run_isolated(config, ["cmd"])
    launch.assert_not_called()


@pytest.fixture
def worker(ready: None, monkeypatch: pytest.MonkeyPatch) -> list[subprocess.Popen[bytes]]:
    children = []
    popen = subprocess.Popen

    def launch(command: list[str], **kwargs: Any) -> subprocess.Popen[bytes]:
        assert command[:2] == ["/bin/podman", "run"]
        assert "GH_TOKEN" not in kwargs["env"]
        assert kwargs["start_new_session"]
        child = popen([sys.executable, "-c", command[-1]], **kwargs)
        children.append(child)
        return child

    monkeypatch.setenv("GH_TOKEN", "ambient")
    monkeypatch.setattr(subprocess, "Popen", launch)
    return children


def test_run_stops_on_failed_preflight(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(podman, "preflight", Mock(side_effect=podman.PodmanError("refused")))
    launch = Mock()
    monkeypatch.setattr(subprocess, "Popen", launch)
    with pytest.raises(podman.PodmanError, match="refused"):
        podman.run_isolated(podman.PodmanConfig(IMAGE, tmp_path), ["cmd"])
    launch.assert_not_called()


@pytest.mark.parametrize("fd", [1, 2])
def test_output_overflow(tmp_path: Path, worker: list[subprocess.Popen[bytes]], fd: int) -> None:
    config = podman.PodmanConfig(IMAGE, tmp_path, max_output_bytes=128, timeout_s=5)
    code = f"import os,time; os.write({fd}, b'x'*65536); time.sleep(10)"
    with pytest.raises(podman.PodmanError, match="output exceeds"):
        podman._execute(["/bin/podman", "run", code], 5, "run", config)
    assert worker[0].returncode == -signal.SIGKILL


def test_timeout(worker: list[subprocess.Popen[bytes]], monkeypatch: pytest.MonkeyPatch) -> None:
    kill_group = Mock(wraps=os.killpg)
    monkeypatch.setattr(os, "killpg", kill_group)
    with pytest.raises(podman.PodmanError, match="timed out"):
        podman._execute(["/bin/podman", "run", "import time; time.sleep(10)"], 0.1, "run")
    kill_group.assert_called_once_with(worker[0].pid, signal.SIGKILL)
    assert worker[0].returncode == -signal.SIGKILL


@pytest.mark.parametrize("error", [OSError("private"), subprocess.TimeoutExpired("private", 5)])
def test_launch_failure(monkeypatch: pytest.MonkeyPatch, error: Exception) -> None:
    monkeypatch.setattr(subprocess, "Popen", Mock(side_effect=error))
    with pytest.raises(podman.PodmanError) as exc:
        podman._execute(["/bin/podman"], 5, "info")
    assert "private" not in exc.value.reason


@pytest.mark.parametrize("flag", ["-h", "--help"])
def test_help(flag: str, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as outcome:
        podman.run_cli([flag])
    assert outcome.value.code == 0
    assert "--json" in capsys.readouterr().out


def test_cli(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    probe = Mock(return_value=podman.PodmanStatus("/bin/podman", "5.0", True, "v2"))
    monkeypatch.setattr(podman, "preflight", probe)
    assert podman.run_cli(["--json"]) == 0
    assert json.loads(capsys.readouterr().out)["rootless"] is True
    probe.side_effect = podman.PodmanError("no\nengine\x00")
    assert podman.run_cli(["--json"]) == 2
    assert json.loads(capsys.readouterr().out) == {"ok": False, "reason": "no engine"}
    assert podman.run_cli([]) == 2
    assert capsys.readouterr().err == "no engine\n"


@pytest.fixture(autouse=True)
def system_ancestors(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Model root ownership of unmapped system ancestors in a single-UID user namespace."""
    if Path("/").stat().st_uid != 65534:
        return
    unmapped = {(s.st_dev, s.st_ino) for s in (p.stat() for p in tmp_path.parents) if s.st_uid == 65534}
    original = os.fstat

    def mapped(fd: int) -> os.stat_result:
        info = original(fd)
        if (info.st_dev, info.st_ino) in unmapped:
            fields = list(info)
            fields[4] = 0
            return os.stat_result(fields)
        return info

    monkeypatch.setattr(os, "fstat", mapped)


def test_untrusted_parent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    parent = tmp_path / "shared"
    child = parent / "work"
    child.mkdir(parents=True)
    parent.chmod(0o770)
    monkeypatch.setattr(trust, "private_group", lambda gid: False)
    with pytest.raises(podman.PodmanError):
        podman.PodmanConfig(IMAGE, child)
    parent.chmod(0o777)
    monkeypatch.setattr(trust, "private_group", lambda gid: True)
    with pytest.raises(podman.PodmanError):
        podman.PodmanConfig(IMAGE, child)


def test_private_group_worktree_allowed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    work = tmp_path / "upg-work"
    work.mkdir(mode=0o775)
    work.chmod(0o775)
    monkeypatch.setattr(trust, "private_group", lambda gid: True)
    config = podman.PodmanConfig(IMAGE, work)
    assert config.worktree == work


def test_sensitive_home_subdirs_refused() -> None:
    fake_home = Path.home()
    ssh_dir = fake_home / ".ssh"
    cfg_sub = fake_home / ".config" / "safo"
    ssh_dir.mkdir(parents=True)
    cfg_sub.mkdir(parents=True)
    with pytest.raises(podman.PodmanError, match="sensitive home directory"):
        podman.PodmanConfig(IMAGE, ssh_dir)
    with pytest.raises(podman.PodmanError, match="sensitive home directory"):
        podman.PodmanConfig(IMAGE, cfg_sub)


def test_default_mounts_file_disabled(tmp_path: Path) -> None:
    config = podman.PodmanConfig(IMAGE, tmp_path)
    assert "--default-mounts-file=/dev/null" in podman.build_command(config, ["tool"])
    create = podman._build_create_command(config, ["tool"], "safo-iso-x")
    assert create[create.index("--name") + 1] == "safo-iso-x"
    assert "--default-mounts-file=/dev/null" in create
    assert "--rm" not in create
    assert create[1] == "create"


def _inspect(config: podman.PodmanConfig, extra: list[dict[str, str]] | None = None) -> str:
    mounts = [
        {"Type": "bind", "Source": str(config.worktree), "Destination": config.container_workdir},
        {"Type": "tmpfs", "Source": "", "Destination": "/tmp"},
        *(extra or []),
    ]
    return json.dumps([{"Mounts": mounts}])


class FakeEngine:
    """Record podman calls and answer create, inspect, start, kill and rm."""

    def __init__(
        self,
        inspect_out: str,
        *,
        start: object = None,
        rm_rc: int = 0,
        exists_rc: int = 1,
        create_rc: int = 0,
    ) -> None:
        self.calls: list[list[str]] = []
        self.inspect_out = inspect_out
        self.start = start
        self.rm_rc = rm_rc
        self.exists_rc = exists_rc
        self.create_rc = create_rc

    def __call__(
        self,
        command: list[str],
        timeout: float,
        operation: str,
        config: object = None,
        *,
        on_launch: Any = None,
    ) -> Any:
        if on_launch is not None:
            on_launch()
        self.calls.append(command)
        verb = command[1]
        if verb == "create":
            return subprocess.CompletedProcess(command, self.create_rc, "", "")
        if verb == "rm":
            return subprocess.CompletedProcess(command, self.rm_rc, "", "")
        if verb == "container" and len(command) >= 3 and command[2] == "exists":
            return subprocess.CompletedProcess(command, self.exists_rc, "", "")
        if verb == "inspect":
            return subprocess.CompletedProcess(command, 0, self.inspect_out, "")
        if verb == "start":
            if isinstance(self.start, BaseException):
                raise self.start
            return subprocess.CompletedProcess(command, 7, "out", "err")
        return subprocess.CompletedProcess(command, 0, "", "")

    def verbs(self) -> list[str]:
        return [call[1] for call in self.calls]


def _install(monkeypatch: pytest.MonkeyPatch, engine: FakeEngine) -> None:
    monkeypatch.setattr(podman, "_execute", engine)


def test_run_isolated_sequence(tmp_path: Path, ready: None, monkeypatch: pytest.MonkeyPatch) -> None:
    config = podman.PodmanConfig(IMAGE, tmp_path)
    engine = FakeEngine(_inspect(config))
    _install(monkeypatch, engine)
    result = podman.run_isolated(config, ["tool"])
    assert (result.returncode, result.stdout, result.stderr) == (7, "out", "err")
    assert engine.verbs() == ["create", "inspect", "start", "rm", "container"]
    create = engine.calls[0]
    name = create[create.index("--name") + 1]
    assert name.startswith("safo-iso-")
    assert "--default-mounts-file=/dev/null" in create
    assert "--rm" not in create
    assert engine.calls[1] == ["/bin/podman", "inspect", "--format", "json", name]
    assert engine.calls[2] == ["/bin/podman", "start", "--attach", name]
    assert engine.calls[3] == ["/bin/podman", "rm", "-f", name]
    assert engine.calls[4] == ["/bin/podman", "container", "exists", name]


def test_run_isolated_refuses_injected_mount(tmp_path: Path, ready: None, monkeypatch: pytest.MonkeyPatch) -> None:
    config = podman.PodmanConfig(IMAGE, tmp_path)
    extra = [{"Type": "bind", "Source": str(Path.home() / ".ssh"), "Destination": "/root/.ssh"}]
    engine = FakeEngine(_inspect(config, extra))
    _install(monkeypatch, engine)
    with pytest.raises(podman.PodmanError, match="unexpected container mount"):
        podman.run_isolated(config, ["tool"])
    assert "start" not in engine.verbs()
    assert "rm" in engine.verbs()
    assert engine.calls[-2][1:3] == ["rm", "-f"]
    assert engine.calls[-1][1:3] == ["container", "exists"]


@pytest.mark.parametrize(
    "payload",
    [
        "[]",
        "{}",
        '[{"Mounts": null}]',
        "[{}]",
        '[{"Mounts": {}}]',
        '[{"Mounts": []}, {"Mounts": []}]',
        "not json",
    ],
)
def test_run_isolated_refuses_bad_inspect(
    tmp_path: Path, ready: None, monkeypatch: pytest.MonkeyPatch, payload: str
) -> None:
    config = podman.PodmanConfig(IMAGE, tmp_path)
    engine = FakeEngine(payload)
    _install(monkeypatch, engine)
    with pytest.raises(podman.PodmanError):
        podman.run_isolated(config, ["tool"])
    assert "start" not in engine.verbs()
    assert engine.calls[-2][1:3] == ["rm", "-f"]
    assert engine.calls[-1][1:3] == ["container", "exists"]


def test_run_isolated_refuses_duplicate_or_wrong_source(
    tmp_path: Path, ready: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = podman.PodmanConfig(IMAGE, tmp_path)
    dup = {"Type": "bind", "Source": str(tmp_path), "Destination": "/work"}
    other = {"Type": "bind", "Source": str(tmp_path / "sub"), "Destination": "/work"}
    for extra in (dup, other):
        engine = FakeEngine(_inspect(config, [extra]))
        _install(monkeypatch, engine)
        with pytest.raises(podman.PodmanError, match="unexpected container mount"):
            podman.run_isolated(config, ["tool"])
        assert "start" not in engine.verbs()


@pytest.mark.parametrize(
    "error",
    [podman.PodmanError("Podman run timed out"), podman.PodmanError("Podman output exceeds byte limit")],
)
def test_run_isolated_kills_on_abnormal_exit(
    tmp_path: Path, ready: None, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    config = podman.PodmanConfig(IMAGE, tmp_path)
    engine = FakeEngine(_inspect(config), start=error)
    _install(monkeypatch, engine)
    with pytest.raises(podman.PodmanError, match=str(error)):
        podman.run_isolated(config, ["tool"])
    assert engine.verbs() == ["create", "inspect", "start", "kill", "rm", "container"]
    name = engine.calls[0][engine.calls[0].index("--name") + 1]
    assert engine.calls[3] == ["/bin/podman", "kill", name]
    assert engine.calls[4] == ["/bin/podman", "rm", "-f", name]
    assert engine.calls[5] == ["/bin/podman", "container", "exists", name]


def test_run_isolated_unverified_cleanup(tmp_path: Path, ready: None, monkeypatch: pytest.MonkeyPatch) -> None:
    config = podman.PodmanConfig(IMAGE, tmp_path)
    engine = FakeEngine(
        _inspect(config),
        start=podman.PodmanError("Podman run timed out"),
        rm_rc=1,
        exists_rc=0,
    )
    _install(monkeypatch, engine)
    with pytest.raises(podman.PodmanError, match="could not verify container cleanup"):
        podman.run_isolated(config, ["tool"])
    assert engine.verbs()[-3:] == ["kill", "rm", "container"]


def test_run_isolated_rm_failure_but_gone(tmp_path: Path, ready: None, monkeypatch: pytest.MonkeyPatch) -> None:
    config = podman.PodmanConfig(IMAGE, tmp_path)
    engine = FakeEngine(_inspect(config), rm_rc=1, exists_rc=1)
    _install(monkeypatch, engine)
    result = podman.run_isolated(config, ["tool"])
    assert result.returncode == 7
    assert engine.verbs() == ["create", "inspect", "start", "rm", "container"]
    assert engine.calls[-2][1:3] == ["rm", "-f"]
    assert engine.calls[-1][1:3] == ["container", "exists"]


def test_run_isolated_refuses_missing_required_mounts(
    tmp_path: Path, ready: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = podman.PodmanConfig(IMAGE, tmp_path)
    bind = {"Type": "bind", "Source": str(tmp_path), "Destination": config.container_workdir}
    tmpfs = {"Type": "tmpfs", "Source": "", "Destination": "/tmp"}
    for mounts in ([], [bind], [tmpfs]):
        engine = FakeEngine(json.dumps([{"Mounts": mounts}]))
        _install(monkeypatch, engine)
        with pytest.raises(podman.PodmanError, match="unexpected container mount"):
            podman.run_isolated(config, ["tool"])
        assert "start" not in engine.verbs()


def test_run_isolated_cleans_up_after_nonzero_create(
    tmp_path: Path, ready: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = podman.PodmanConfig(IMAGE, tmp_path)
    engine = FakeEngine(_inspect(config), create_rc=1)
    _install(monkeypatch, engine)
    with pytest.raises(podman.PodmanError, match="create exited"):
        podman.run_isolated(config, ["tool"])
    assert engine.verbs() == ["create", "kill", "rm", "container"]


def test_run_isolated_storage_error_on_exists_fails_closed(
    tmp_path: Path, ready: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = podman.PodmanConfig(IMAGE, tmp_path)
    engine = FakeEngine(_inspect(config), rm_rc=0, exists_rc=125)
    _install(monkeypatch, engine)
    with pytest.raises(podman.PodmanError, match="could not verify container cleanup"):
        podman.run_isolated(config, ["tool"])


def test_run_isolated_shares_single_overall_deadline_and_keeps_cleanup_separate(
    tmp_path: Path, ready: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = podman.PodmanConfig(IMAGE, tmp_path, timeout_s=10)
    # 100.0 (deadline=110.0), 100.0 (create rem=10.0), 106.0 (inspect rem=4.0), 109.0 (start rem=1.0)
    ticks = iter([100.0, 100.0, 106.0, 109.0])
    monkeypatch.setattr(time, "monotonic", lambda: next(ticks))
    recorded: list[tuple[str, float]] = []
    base = FakeEngine(_inspect(config))

    def tracking_execute(
        command: list[str],
        timeout: float,
        operation: str,
        cfg: object = None,
        *,
        on_launch: Any = None,
    ) -> Any:
        recorded.append((operation, timeout))
        return base(command, timeout, operation, cfg, on_launch=on_launch)

    monkeypatch.setattr(podman, "_execute", tracking_execute)
    result = podman.run_isolated(config, ["tool"])
    assert result.returncode == 7
    assert recorded == [
        ("create", 10.0),
        ("inspect", 4.0),
        ("run", 1.0),
        ("rm", podman._CLEANUP_TIMEOUT_S),
        ("exists", podman._CLEANUP_TIMEOUT_S),
    ]


def test_run_isolated_overall_deadline_exhaustion_raises_timeout_and_cleans_up(
    tmp_path: Path, ready: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = podman.PodmanConfig(IMAGE, tmp_path, timeout_s=10)
    # 100.0 (deadline=110.0), 100.0 (create rem=10.0), 110.0 (inspect rem=0.0 -> timeout)
    ticks = iter([100.0, 100.0, 110.0])
    monkeypatch.setattr(time, "monotonic", lambda: next(ticks))
    recorded: list[tuple[str, float]] = []
    base = FakeEngine(_inspect(config))

    def tracking_execute(
        command: list[str],
        timeout: float,
        operation: str,
        cfg: object = None,
        *,
        on_launch: Any = None,
    ) -> Any:
        recorded.append((operation, timeout))
        return base(command, timeout, operation, cfg, on_launch=on_launch)

    monkeypatch.setattr(podman, "_execute", tracking_execute)
    with pytest.raises(podman.PodmanTimeoutError, match="Podman inspect timed out"):
        podman.run_isolated(config, ["tool"])
    assert recorded == [
        ("create", 10.0),
        ("kill", podman._CLEANUP_TIMEOUT_S),
        ("rm", podman._CLEANUP_TIMEOUT_S),
        ("exists", podman._CLEANUP_TIMEOUT_S),
    ]
