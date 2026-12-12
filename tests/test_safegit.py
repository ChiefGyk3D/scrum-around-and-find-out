# SPDX-License-Identifier: Apache-2.0
"""safo.safegit (#1024): git run on a directory that may be an untrusted checkout.

The scratch repository's own .git/config sets core.fsmonitor to a script that writes a marker file; a plain
`git status` runs it, the hardened helper must not."""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest

from safo import action_trust, heavy, remerge, safegit

IDENT = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.com",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.com",
}


def plain(cwd: Path, *args: str) -> None:
    env = {**os.environ, **IDENT, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    subprocess.run(  # noqa: S603 - test setup, fixed argv
        ["git", "-C", str(cwd), *args],  # noqa: S607 - test setup
        env=env,
        check=True,
        capture_output=True,
        stdin=subprocess.DEVNULL,
    )


def booby_repo(root: Path) -> tuple[Path, Path]:
    """A repository with one commit whose config runs a marker-writing script as its fsmonitor."""
    repo, marker = root / "repo", root / "marker"
    repo.mkdir()
    plain(repo, "init", "-q")
    (repo / "a.txt").write_text("a\n")
    plain(repo, "add", "a.txt")
    plain(repo, "commit", "-q", "-m", "one")
    script = root / "hook.sh"
    script.write_text(f"#!/bin/sh\necho ran >> {marker}\nprintf '\\0'\n")
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    plain(repo, "config", "core.fsmonitor", str(script))
    return repo, marker


def add_pre_commit(repo: Path, marker: Path) -> None:
    hook = repo / ".git" / "hooks" / "pre-commit"
    hook.write_text(f"#!/bin/sh\necho ran >> {marker}\n")
    hook.chmod(0o755)
    (repo / "b.txt").write_text("b\n")


def test_the_attack_fires_without_the_helper(tmp_path: Path) -> None:
    repo, marker = booby_repo(tmp_path)
    plain(repo, "status")
    assert marker.exists(), "the scratch repository must really run its fsmonitor, or the guard test proves nothing"


def test_fsmonitor_does_not_fire_through_the_helper(tmp_path: Path) -> None:
    repo, marker = booby_repo(tmp_path)
    done = safegit.run(repo, "status", "--porcelain")
    assert done.returncode == 0
    assert not marker.exists()


def test_a_hook_does_not_fire_through_the_helper(tmp_path: Path) -> None:
    repo, _ = booby_repo(tmp_path)
    marker = tmp_path / "hookmarker"
    add_pre_commit(repo, marker)
    safegit.run(repo, "add", "b.txt", env=IDENT)
    done = safegit.run(repo, "commit", "-q", "-m", "two", env=IDENT)
    assert done.returncode == 0
    assert not marker.exists()


def test_the_hook_negative_case_fires_plain(tmp_path: Path) -> None:
    repo, _ = booby_repo(tmp_path)
    marker = tmp_path / "hookmarker"
    add_pre_commit(repo, marker)
    plain(repo, "add", "b.txt")
    plain(repo, "commit", "-q", "-m", "two")
    assert marker.exists()


def test_the_command_line_carries_every_override() -> None:
    argv = safegit.argv("status")
    joined = " ".join(argv)
    for needle in ("core.fsmonitor=", "core.hooksPath=/dev/null", "core.pager=cat", "protocol.ext.allow=never"):
        assert f"-c {needle}" in joined
    assert os.path.isabs(argv[0])
    assert argv[-1] == "status"


def test_the_environment_is_pinned_and_foreign_git_variables_are_dropped() -> None:
    base = {
        "PATH": "/tmp/evil:/usr/bin",
        "HOME": "/home/x",
        "GIT_DIR": "/elsewhere",
        "GIT_SSH_COMMAND": "evil",
        "GIT_CONFIG_COUNT": "1",
        "GIT_EXEC_PATH": "/evil",
        "GIT_AUTHOR_NAME": "keep",
        "OTHER": "x",
    }
    env = safegit.hardened_env(base)
    assert env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert env["GIT_CONFIG_GLOBAL"] == os.devnull
    assert "/tmp/evil" not in env["PATH"]
    assert env["GIT_AUTHOR_NAME"] == "keep"
    assert env["GIT_SSH_COMMAND"] == "ssh"  # pinned, the caller's value is gone
    for gone in ("GIT_DIR", "GIT_CONFIG_COUNT", "GIT_EXEC_PATH", "OTHER"):
        assert gone not in env
    assert "GIT_CONFIG_GLOBAL" not in safegit.hardened_env(base, user_config=True)


def test_git_is_resolved_from_trusted_directories_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = tmp_path / "git"
    fake.write_text("#!/bin/sh\nexit 0\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin")
    monkeypatch.chdir(tmp_path)
    safegit.git_path.cache_clear()
    try:
        assert safegit.git_path() != str(fake)
        assert os.path.dirname(safegit.git_path()) in safegit.TRUSTED_DIRS
    finally:
        safegit.git_path.cache_clear()


def test_a_missing_git_is_a_clear_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(safegit, "TRUSTED_DIRS", ("/nonexistent-dir-1024",))
    safegit.git_path.cache_clear()
    try:
        with pytest.raises(safegit.GitUnavailable):
            safegit.git_path()
    finally:
        monkeypatch.undo()
        safegit.git_path.cache_clear()


def test_a_timeout_is_bounded_and_reported(tmp_path: Path) -> None:
    repo, _ = booby_repo(tmp_path)
    with pytest.raises(safegit.GitUnavailable):
        safegit.run(repo, "status", timeout=0.0001)


# -- the call sites the measurement found open (#1024) ---------------------------------------------------------------


def test_heavy_git_does_not_run_the_checkouts_fsmonitor(tmp_path: Path) -> None:
    repo, marker = booby_repo(tmp_path)
    assert heavy.git(repo, "status", "--porcelain") == ""
    assert not marker.exists()


def test_remerge_git_does_not_run_the_checkouts_fsmonitor(tmp_path: Path) -> None:
    repo, marker = booby_repo(tmp_path)
    assert remerge.git(repo, "status", "--porcelain").returncode == 0
    assert not marker.exists()


def test_remerge_git_does_not_run_the_checkouts_hooks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for key, value in IDENT.items():
        monkeypatch.setenv(key, value)
    repo, _ = booby_repo(tmp_path)
    plain(repo, "config", "--unset", "core.fsmonitor")  # that key alone is refused before a commit (next test)
    marker = tmp_path / "hookmarker"
    add_pre_commit(repo, marker)
    assert remerge.git(repo, "add", "b.txt").returncode == 0
    assert remerge.git(repo, "commit", "-q", "-m", "two").returncode == 0
    assert not marker.exists()


def test_remerge_git_refuses_a_config_key_nobody_listed_before_a_commit(tmp_path: Path) -> None:
    repo, marker = booby_repo(tmp_path)
    with pytest.raises(OSError, match="not on the list of inert settings"):
        remerge.git(repo, "commit", "--allow-empty", "-q", "-m", "x")
    assert not marker.exists()


def test_heavy_git_refuses_a_config_key_nobody_listed_before_a_worktree_is_added(tmp_path: Path) -> None:
    repo, marker = booby_repo(tmp_path)
    with pytest.raises(heavy.Refused, match="not on the list of inert settings"):
        heavy.git(repo, "worktree", "add", "--detach", str(tmp_path / "wt"), "HEAD")
    assert not marker.exists()
    assert not (tmp_path / "wt").exists()


def test_remerge_git_reports_a_timeout_as_the_callers_expect(tmp_path: Path) -> None:
    repo, _ = booby_repo(tmp_path)
    with pytest.raises(subprocess.TimeoutExpired):
        remerge.git(repo, "status", timeout=0.0001)


def test_action_trust_git_does_not_run_the_checkouts_fsmonitor(tmp_path: Path) -> None:
    repo, marker = booby_repo(tmp_path)
    assert action_trust._git(str(repo), "status", "--porcelain").returncode == 0
    assert not marker.exists()


def test_a_relative_directory_is_made_absolute(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo, _ = booby_repo(tmp_path)
    monkeypatch.chdir(tmp_path)
    done = safegit.run(Path("repo"), "rev-parse", "--show-toplevel", text=True)
    assert Path(str(done.stdout).strip()).resolve() == repo.resolve()
