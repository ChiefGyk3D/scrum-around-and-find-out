# SPDX-License-Identifier: Apache-2.0
"""Private agent checkout creation, including real Git under permissive umasks."""

from __future__ import annotations

import io
import os
import stat
import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest

from safo import cli, safegit, trust, worktree
from safo.errors import ConfigError
from safo.modes.hooks import TOP_LEVEL_COMMANDS


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(worktree, "account_home", lambda: tmp_path)
    source = tmp_path / "repo"
    source.mkdir(mode=0o700)
    return source


@pytest.mark.parametrize("mask", [0o000, 0o002])
def test_private_checkout(repo: Path, mask: int) -> None:
    _checkout(repo, mask)


@pytest.mark.parametrize("mask", [0, 2])
def test_checkout_with_modeled_system_ownership(modeled_repo: Path, mask: int, monkeypatch: pytest.MonkeyPatch) -> None:
    """Exercise real Git in an isolated fixture where a user namespace can map root to a different UID."""
    monkeypatch.setattr(safegit, "git_path", lambda: "/usr/bin/git")
    _checkout(modeled_repo, mask)


def _checkout(repo: Path, mask: int) -> None:
    assert "worktree" in TOP_LEVEL_COMMANDS
    assert safegit.run(repo, "init", timeout=10).returncode == 0
    identity = {
        f"GIT_{role}_{key}": value
        for role in ("AUTHOR", "COMMITTER")
        for key, value in (("NAME", "Test"), ("EMAIL", "test@example.org"))
    }
    (repo / "sample").write_text("checked out")
    assert safegit.run(repo, "add", "sample", timeout=10).returncode == 0
    assert safegit.run(repo, "commit", "-m", "initial", extra_env=identity, timeout=10).returncode == 0
    target = repo.parent / ".local/share/example-dev/agents/task-1"
    out, err = io.StringIO(), io.StringIO()
    args = ["worktree", "add", "--repo", str(repo), "--project", "example", "--branch", "topic/test", "task-1"]
    old = os.umask(mask)
    try:
        assert cli.main(args, out=out, err=err) == 0, err.getvalue()
    finally:
        os.umask(old)
    assert out.getvalue().strip() == str(target)
    assert (target / "sample").read_text() == "checked out"
    assert stat.S_IMODE(target.stat().st_mode) == 0o700
    assert stat.S_IMODE(target.parent.stat().st_mode) == 0o700
    gitdir = Path((target / ".git").read_text().removeprefix("gitdir: ").strip())
    assert stat.S_IMODE(gitdir.stat().st_mode) == 0o700
    assert safegit.run(target, "branch", "--show-current", timeout=10).stdout == b"topic/test\n"


@pytest.fixture
def modeled_repo(repo: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Model trusted system ancestors outside the isolated test directory."""
    ancestors = set(repo.parent.parents)
    lstat = Path.lstat

    def metadata(path: Path) -> os.stat_result:
        info = lstat(path)
        if path in ancestors:
            fields = list(info)
            fields[stat.ST_UID] = 0
            return os.stat_result(fields)
        return info

    monkeypatch.setattr(Path, "lstat", metadata)
    return repo


@pytest.fixture
def unit_repo(modeled_repo: Path) -> Path:
    (modeled_repo / ".git").mkdir(mode=0o700)
    (modeled_repo / ".git/HEAD").write_text("ref: refs/heads/main")
    (modeled_repo / ".git/HEAD").chmod(0o644)
    return modeled_repo


@pytest.mark.parametrize(("location", "xbits"), [(".git", 0o111), (".git/HEAD", 0)])
@pytest.mark.parametrize(
    ("mode", "private", "allowed"),
    [(0o644, False, True), (0o664, True, True), (0o664, False, False), (0o666, True, False)],
)
def test_git_source_permissions(
    unit_repo: Path, monkeypatch: pytest.MonkeyPatch, location: str, xbits: int, mode: int, private: bool, allowed: bool
) -> None:
    (unit_repo / location).chmod(mode | xbits)
    group = Mock(return_value=private)
    monkeypatch.setattr(trust, "private_group", group)
    run = Mock(return_value=subprocess.CompletedProcess([], 0, os.fsencode(unit_repo) + b"\n"))
    monkeypatch.setattr(safegit, "run", run)
    if allowed:
        target = worktree.add(str(unit_repo), "example", "job", "topic")
        assert stat.S_IMODE(target.lstat().st_mode) == 0o700
        assert run.call_count == 3
    else:
        with pytest.raises(ConfigError):
            worktree.add(str(unit_repo), "example", "job", "topic")
        run.assert_not_called()
    if mode == 0o664:
        group.assert_called_with(os.getegid())


@pytest.mark.parametrize("location", [".git", ".git/HEAD"])
def test_nonowner_before_git(unit_repo: Path, monkeypatch: pytest.MonkeyPatch, location: str) -> None:
    lstat = Path.lstat

    def metadata(path: Path) -> os.stat_result:
        info = lstat(path)
        if path == unit_repo / location:
            fields = list(info)
            fields[stat.ST_UID] = 0 if os.geteuid() else 1
            return os.stat_result(fields)
        return info

    monkeypatch.setattr(Path, "lstat", metadata)
    run = Mock()
    monkeypatch.setattr(safegit, "run", run)
    with pytest.raises(ConfigError):
        worktree.add(str(unit_repo), "example", "job", "topic")
    run.assert_not_called()


@pytest.mark.parametrize("mask", [0, 2])
def test_reserved_before_git(unit_repo: Path, monkeypatch: pytest.MonkeyPatch, mask: int) -> None:
    target = unit_repo.parent / ".local/share/example-dev/agents/job"

    def git(source: Path, *args: str, timeout: int, private: bool = False) -> subprocess.CompletedProcess[bytes]:
        assert source == unit_repo and 0 < timeout <= 120
        if args[0] == "worktree":
            assert private
            assert stat.S_IMODE(target.lstat().st_mode) == 0o700
            assert args == ("worktree", "add", "-b", "topic", str(target), "HEAD")
        return subprocess.CompletedProcess(args, 0, os.fsencode(source) + b"\n")

    run = Mock(side_effect=git)
    monkeypatch.setattr(safegit, "run", run)
    old = os.umask(mask)
    try:
        assert worktree.add(str(unit_repo), "example", "job", "topic") == target
    finally:
        os.umask(old)
    assert run.call_count == 3


@pytest.mark.parametrize("field", ["project", "name", "branch", "repo"])
@pytest.mark.parametrize("bad", ["", "-f", "../escape", "a/../b"])
def test_invalid_argument_before_git(repo: Path, monkeypatch: pytest.MonkeyPatch, field: str, bad: str) -> None:
    run = Mock()
    monkeypatch.setattr(safegit, "run", run)
    args = dict(repo=str(repo), project="example", name="job", branch="topic")
    args[field] = bad
    with pytest.raises(ConfigError):
        worktree.add(**args)
    run.assert_not_called()


@pytest.mark.parametrize(
    "case", ["existing", "unsafe", "link", "ancestor", "writable", "source", "gitdir", "head", "head_dir", "missing"]
)
def test_invalid_path_before_git(unit_repo: Path, monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    repo = unit_repo
    run = Mock()
    monkeypatch.setattr(safegit, "run", run)
    agents = repo.parent / ".local/share/example-dev/agents"
    agents.mkdir(parents=True)
    target = agents / "job"
    if case in ("existing", "unsafe"):
        target.mkdir(mode=0o700)
        if case == "unsafe":
            target.chmod(0o775)
    elif case == "link":
        target.symlink_to(repo)
    elif case == "ancestor":
        agents.rmdir()
        agents.symlink_to(repo)
    elif case == "writable":
        agents.chmod(0o777)
    elif case == "source":
        link = repo.parent / "alias"
        link.symlink_to(repo)
        repo = link
    elif case == "gitdir":
        (repo / ".git").rename(repo / "real")
        (repo / ".git").symlink_to(repo / "real")
    elif case in ("head", "head_dir"):
        head = repo / ".git/HEAD"
        head.rename(repo / "real")
        if case == "head":
            head.symlink_to(repo / "real")
        else:
            head.mkdir(mode=0o700)
    else:
        repo = repo.parent
    with pytest.raises(ConfigError):
        worktree.add(str(repo), "example", "job", "topic")
    run.assert_not_called()
    if case == "unsafe":
        assert stat.S_IMODE(target.lstat().st_mode) == 0o775


@pytest.mark.parametrize("private", [False, True])
@pytest.mark.parametrize("location", ["agents", "metadata"])
def test_group_writable_parent(unit_repo: Path, monkeypatch: pytest.MonkeyPatch, location: str, private: bool) -> None:
    agents = unit_repo.parent / ".local/share/example-dev/agents"
    directory = agents if location == "agents" else unit_repo / ".git/worktrees"
    directory.mkdir(parents=True)
    for parent in directory.parents:
        if parent == unit_repo.parent:
            break
        parent.chmod(0o700)
    directory.chmod(0o775)
    group = Mock(return_value=private)
    monkeypatch.setattr(trust, "private_group", group)
    run = Mock(return_value=subprocess.CompletedProcess([], 0, os.fsencode(unit_repo) + b"\n"))
    monkeypatch.setattr(safegit, "run", run)
    if private:
        target = worktree.add(str(unit_repo), "example", "job", "topic")
        assert stat.S_IMODE(target.lstat().st_mode) == 0o700
        assert run.call_count == 3
    else:
        with pytest.raises(ConfigError, match="trusted"):
            worktree.add(str(unit_repo), "example", "job", "topic")
        run.assert_not_called()
    group.assert_called_with(os.getegid())


@pytest.mark.parametrize("case", ["link", "writable", "file"])
def test_invalid_metadata_before_git(unit_repo: Path, monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    metadata = unit_repo / ".git/worktrees"
    if case == "link":
        metadata.symlink_to(unit_repo)
    elif case == "writable":
        metadata.mkdir()
        metadata.chmod(0o777)
    else:
        metadata.touch()
    run = Mock()
    monkeypatch.setattr(safegit, "run", run)
    with pytest.raises(ConfigError, match="Git worktrees directory"):
        worktree.add(str(unit_repo), "example", "job", "topic")
    run.assert_not_called()


@pytest.mark.parametrize("failure", ["root", "checkout", "mode", "identity"])
def test_refuse_bad_git_result(unit_repo: Path, monkeypatch: pytest.MonkeyPatch, failure: str) -> None:
    target = unit_repo.parent / ".local/share/example-dev/agents/job"

    def git(source: Path, *args: str, timeout: int, private: bool = False) -> subprocess.CompletedProcess[bytes]:
        if args[0] == "rev-parse":
            root = source.parent if failure == "root" else source
            return subprocess.CompletedProcess(args, 0, os.fsencode(root) + b"\n")
        if failure == "mode":
            target.chmod(0o755)
        if failure == "identity":
            target.rename(target.with_name("old"))
            target.mkdir(mode=0o700)
        return subprocess.CompletedProcess(args, int(failure == "checkout"))

    monkeypatch.setattr(safegit, "run", git)
    with pytest.raises(ConfigError):
        worktree.add(str(unit_repo), "example", "job", "topic")
    if failure == "root":
        assert not target.exists()
    if failure == "checkout":
        # Never perform path-based target.rmdir() on git worktree add failure (TOCTOU safe).
        assert target.exists()


def test_1372_empty_repo_unborn_head_fails_before_mkdir(repo: Path) -> None:
    assert safegit.run(repo, "init", "-b", "main", timeout=10).returncode == 0
    target = repo.parent / ".local/share/example-dev/agents/job-empty"
    with pytest.raises(ConfigError, match="unborn HEAD") as exc_info:
        worktree.add(str(repo), "example", "job-empty", "feat/bootstrap")
    msg = str(exc_info.value)
    assert "at least one commit" in msg
    assert "initial commit on main" in msg
    assert "0700 worktree" in msg
    assert not target.exists()


def test_1372_corrupt_head_gives_integrity_diagnostic_not_unborn_head(repo: Path) -> None:
    assert safegit.run(repo, "init", "-b", "main", timeout=10).returncode == 0
    # Write a detached SHA that does not exist in the object database (corrupt/broken HEAD, not unborn).
    (repo / ".git/HEAD").write_text("deadbeef" * 5 + "\n")
    target = repo.parent / ".local/share/example-dev/agents/job-corrupt"
    with pytest.raises(ConfigError, match="git HEAD could not be verified") as exc_info:
        worktree.add(str(repo), "example", "job-corrupt", "feat/bootstrap")
    msg = str(exc_info.value)
    assert "unborn HEAD" not in msg
    assert "repository integrity" in msg
    assert not target.exists()
