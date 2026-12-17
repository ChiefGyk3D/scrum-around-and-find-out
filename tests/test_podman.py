# SPDX-License-Identifier: Apache-2.0
"""Podman configuration and argument vector contract (#1132)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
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
    monkeypatch.setattr(shutil, "which", lambda name: "/bin/podman")
    return Mock(return_value=subprocess.CompletedProcess([], 0, INFO, ""))


def test_preflight(engine: Mock) -> None:
    assert podman.preflight(runner=engine) == podman.PodmanStatus("/bin/podman", "5.0", True, "v2")
    engine.assert_called_once_with(
        ["/bin/podman", "info", "--format", "json"],
        shell=False,
        timeout=5.0,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        env=podman._client_env(),
        check=False,
    )


@pytest.mark.parametrize("security", [{}, {"rootless": False}, {"rootless": 1}, {"rootless": "true"}, None])
def test_unverified_engine(engine: Mock, security: object) -> None:
    engine.return_value.stdout = json.dumps({"host": {"security": security, "remoteSocket": {"exists": True}}})
    with pytest.raises(podman.PodmanError, match="rootless"):
        podman.preflight(runner=engine)


def test_uid_zero(engine: Mock, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    with pytest.raises(podman.PodmanError, match="uid 0"):
        podman.preflight(runner=engine)
    engine.assert_not_called()


def test_missing(engine: Mock, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shutil, "which", lambda name: None)
    with pytest.raises(podman.PodmanError, match="missing"):
        podman.preflight(runner=engine)
    engine.assert_not_called()


@pytest.mark.parametrize(
    "result",
    [
        subprocess.TimeoutExpired("private", 5),
        subprocess.CompletedProcess([], 1, INFO, "private"),
        subprocess.CompletedProcess([], 0, "private", ""),
        subprocess.CompletedProcess([], 0, "[]", ""),
        subprocess.CompletedProcess([], 0, '{"host":{"security":{"rootless":false,"rootless":true}}}', ""),
        subprocess.CompletedProcess([], 0, '{"host":{"security":{"rootless":true}},"value":NaN}', ""),
        OSError("private"),
    ],
)
def test_preflight_failure(engine: Mock, result: object) -> None:
    engine.side_effect = [result]
    with pytest.raises(podman.PodmanError) as error:
        podman.preflight(runner=engine)
    assert "private" not in error.value.reason


def test_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = podman.PodmanConfig(IMAGE, tmp_path, timeout_s=20)
    monkeypatch.setenv("GH_TOKEN", "ambient")
    monkeypatch.setattr(shutil, "which", lambda name: "/bin/podman")
    if os.geteuid() == 0:
        pytest.skip("root cannot run workers")
    worker = subprocess.CompletedProcess([], 7, "out", "err")
    runner = Mock(side_effect=[subprocess.CompletedProcess([], 0, INFO, ""), worker])
    assert podman.run_isolated(config, ["cmd"], runner=runner) is worker
    assert runner.call_count == 2
    runner.assert_called_with(
        podman.build_command(config, ["cmd"], binary="/bin/podman"),
        shell=False,
        timeout=20,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        env=podman._client_env(),
        check=False,
    )
    assert "GH_TOKEN" not in podman._client_env()
    runner.reset_mock()
    runner.side_effect = [subprocess.CompletedProcess([], 0, "{}", "")]
    with pytest.raises(podman.PodmanError):
        podman.run_isolated(config, ["cmd"], runner=runner)
    assert runner.call_count == 1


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
