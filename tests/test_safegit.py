# SPDX-License-Identifier: Apache-2.0
"""safo.safegit (#1024): git run on a directory that may be an untrusted checkout.

The scratch repository's own .git/config sets core.fsmonitor to a script that writes a marker file; a plain
`git status` runs it, the hardened helper must not."""

from __future__ import annotations

import os
import shlex
import stat
import subprocess
from pathlib import Path
from typing import Any

import pytest

from safo import action_trust, gitconfig, heavy, remerge, safegit, trust
from safo.errors import ConfigError

IDENT = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.com",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.com",
}


def plain(cwd: Path, *args: str) -> str:
    env = {**os.environ, **IDENT, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    done = subprocess.run(  # noqa: S603 - test setup, fixed argv
        ["git", "-C", str(cwd), *args],  # noqa: S607 - test setup
        env=env,
        check=True,
        capture_output=True,
        stdin=subprocess.DEVNULL,
    )
    return done.stdout.decode().strip()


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
    with pytest.raises(safegit.GitUnavailable):
        safegit.run(repo, "status", "--porcelain")
    assert not marker.exists()


def test_a_hook_does_not_fire_through_the_helper(tmp_path: Path) -> None:
    repo, _ = booby_repo(tmp_path)
    plain(repo, "config", "--unset", "core.fsmonitor")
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


def _slow_git(tmp_path: Path) -> Path:
    """Git wrapper that delegates config checks to real git and sleeps on `status`, so timeout tests never race."""
    real = safegit.git_path()
    script = tmp_path / "slow-git"
    script.write_text(
        "#!/bin/sh\n"
        'for a in "$@"; do\n'
        '  if [ "$a" = "status" ]; then exec sleep 5; fi\n'
        "done\n"
        f'exec {shlex.quote(real)} "$@"\n'
    )
    script.chmod(0o755)
    return script


def test_a_timeout_is_bounded_and_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo, _ = booby_repo(tmp_path)
    plain(repo, "config", "--unset", "core.fsmonitor")
    slow = _slow_git(tmp_path)
    monkeypatch.setattr(safegit, "git_path", lambda: str(slow))
    with pytest.raises(safegit.GitUnavailable, match="timed out") as info:
        safegit.run(repo, "status", timeout=0.05)
    assert info.value.timed_out is True


# -- the call sites the measurement found open (#1024) ---------------------------------------------------------------


def test_heavy_git_does_not_run_the_checkouts_fsmonitor(tmp_path: Path) -> None:
    repo, marker = booby_repo(tmp_path)
    with pytest.raises(heavy.Refused):
        heavy.git(repo, "status", "--porcelain")
    assert not marker.exists()


def test_remerge_git_does_not_run_the_checkouts_fsmonitor(tmp_path: Path) -> None:
    repo, marker = booby_repo(tmp_path)
    with pytest.raises(OSError):
        remerge.git(repo, "status", "--porcelain")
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


def test_remerge_git_reports_a_timeout_as_the_callers_expect(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo, _ = booby_repo(tmp_path)
    plain(repo, "config", "--unset", "core.fsmonitor")
    slow = _slow_git(tmp_path)
    monkeypatch.setattr(safegit, "git_path", lambda: str(slow))
    with pytest.raises(subprocess.TimeoutExpired):
        remerge.git(repo, "status", timeout=0.05)


def test_action_trust_git_does_not_run_the_checkouts_fsmonitor(tmp_path: Path) -> None:
    repo, marker = booby_repo(tmp_path)
    with pytest.raises(ConfigError):
        action_trust._git(str(repo), "status", "--porcelain")
    assert not marker.exists()


def test_a_relative_directory_is_made_absolute(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo, _ = booby_repo(tmp_path)
    # rev-parse is now guarded like every command, so the repository must be inert; the refusal itself is covered by
    # test_every_entry_point_refuses_an_uninert_config_before_running
    plain(repo, "config", "--unset", "core.fsmonitor")
    monkeypatch.chdir(tmp_path)
    done = safegit.run(Path("repo"), "rev-parse", "--show-toplevel", text=True)
    assert Path(str(done.stdout).strip()).resolve() == repo.resolve()


@pytest.mark.parametrize(
    "listing", [None, "local\0", "unknown\0filter.x.clean\ncat\0", "local\0filter.x.clean=bad\ncat\0"]
)
def test_unreadable_or_malformed_config_listing_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, listing: str | None
) -> None:
    repo, _ = booby_repo(tmp_path)
    monkeypatch.setattr(safegit, "_quiet", lambda *_args: listing)
    with pytest.raises(safegit.GitUnavailable):
        safegit._repo_settings(str(repo), safegit.git_path(), safegit.hardened_env())


def test_status_refuses_unknown_repo_setting_before_running(tmp_path: Path) -> None:
    repo, marker = booby_repo(tmp_path)
    with pytest.raises(safegit.GitUnavailable):
        safegit.run(repo, "status")
    assert not marker.exists()


def test_config_enumeration_failure_refuses_add(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo, marker = booby_repo(tmp_path)
    real_quiet = safegit._quiet

    def no_scope(git: str, env: object, args: list[str], timeout: float) -> str | None:
        if "--show-scope" in args:
            return None
        return real_quiet(git, env, args, timeout)  # type: ignore[arg-type]

    monkeypatch.setattr(safegit, "_quiet", no_scope)
    with pytest.raises(safegit.GitUnavailable):
        safegit.run(repo, "add", "a.txt")
    assert not marker.exists()


def test_git_without_show_scope_is_refused(tmp_path: Path) -> None:
    repo, _ = booby_repo(tmp_path)
    stub = tmp_path / "git-no-scope"
    stub.write_text(
        '#!/bin/sh\nfor arg do\n  if [ "$arg" = --show-scope ]; then exit 129; fi\ndone\n'
        f'exec "{safegit.git_path()}" "$@"\n'
    )
    stub.chmod(0o755)
    with pytest.raises(gitconfig.GitConfigRefused, match="could not read"):
        safegit.ensure_inert_config(repo, git=str(stub))


def test_local_remote_is_refused_without_owner_global_config(tmp_path: Path) -> None:
    repo, _ = booby_repo(tmp_path)
    plain(repo, "config", "--unset", "core.fsmonitor")
    plain(repo, "config", "remote.origin.url", str(tmp_path / "origin"))
    with pytest.raises(gitconfig.GitConfigRefused):
        safegit.ensure_inert_config(repo)


def test_owner_global_config_can_name_a_local_remote(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo, _ = booby_repo(tmp_path)
    plain(repo, "config", "--unset", "core.fsmonitor")
    origin = str(tmp_path / "origin")
    plain(repo, "config", "remote.origin.url", origin)
    (tmp_path / ".gitconfig").write_text(f'[remote "origin"]\n\turl = {origin}\n')
    monkeypatch.setenv("HOME", str(tmp_path))
    safegit.ensure_inert_config(repo, user_config=True)


def test_prepare_uses_the_callers_home_for_owner_remote(tmp_path: Path) -> None:
    repo, _ = booby_repo(tmp_path)
    plain(repo, "config", "--unset", "core.fsmonitor")
    origin = str(tmp_path / "origin")
    plain(repo, "config", "remote.origin.url", origin)
    (tmp_path / ".gitconfig").write_text(f'[remote "origin"]\n\turl = {origin}\n')
    safegit.prepare(
        repo, "fetch", "origin", base={"HOME": str(tmp_path)}, user_config=True, allow_unchecked_remote=True
    )


def test_non_utf8_submodule_path_is_checked(tmp_path: Path) -> None:
    repo, _ = booby_repo(tmp_path)
    plain(repo, "config", "--unset", "core.fsmonitor")
    name = os.fsdecode(b"sub-\xff")
    nested = repo / name
    nested.mkdir()
    plain(nested, "init", "-q")
    (nested / "a.txt").write_text("a\n")
    plain(nested, "add", "a.txt")
    plain(nested, "commit", "-q", "-m", "one")
    plain(nested, "config", "filter.x.clean", "false")
    oid = plain(nested, "rev-parse", "HEAD")
    plain(repo, "update-index", "--add", "--cacheinfo", "160000", oid, name)
    with pytest.raises(gitconfig.GitConfigRefused, match=r"filter\.x\.clean"):
        safegit.ensure_inert_config(repo)


def test_submodule_path_that_cannot_round_trip_is_refused(tmp_path: Path) -> None:
    def listing(_folder: str, *args: str, **_kwargs: str) -> str:
        if args[:1] == ("ls-files",):
            return "160000 " + "a" * 40 + " 0\t" + "\ud800" + "\0"
        return "local\0core.repositoryformatversion\n0\0"

    with pytest.raises(gitconfig.GitConfigRefused, match="round trip"):
        gitconfig.check_repo_config(listing, str(tmp_path), set())


def test_missing_indexed_submodule_is_refused(tmp_path: Path) -> None:
    def listing(_folder: str, *args: str, **_kwargs: str) -> str:
        if args[:1] == ("ls-files",):
            return "160000 " + "a" * 40 + " 0\tmissing\0"
        return "local\0core.repositoryformatversion\n0\0"

    with pytest.raises(gitconfig.GitConfigRefused, match="missing"):
        gitconfig.check_repo_config(listing, str(tmp_path), set())


def test_push_disables_file_transport(tmp_path: Path) -> None:
    repo, _ = booby_repo(tmp_path)
    plain(repo, "config", "--unset", "core.fsmonitor")
    command, _ = safegit.prepare(repo, "push", "origin", base=os.environ, user_config=True, allow_unchecked_remote=True)
    assert "protocol.file.allow=never" in command


def test_the_scrubbed_environment_forbids_lazy_fetch() -> None:
    assert safegit.hardened_env({"GIT_NO_LAZY_FETCH": "0"})["GIT_NO_LAZY_FETCH"] == "1"
    assert safegit.hardened_env({}, user_config=True)["GIT_NO_LAZY_FETCH"] == "1"


# Subcommands the callers use, plus object readers (show, cat-file) that could fetch lazily.
ENTRY_POINTS = (
    "status", "diff", "add", "log", "fetch", "merge", "commit", "push", "show", "cat-file", "ls-tree",
    "ls-files", "rev-parse", "symbolic-ref", "worktree", "checkout", "reset", "branch", "tag", "grep",
)  # fmt: skip


@pytest.mark.parametrize("subcommand", ENTRY_POINTS)
def test_every_entry_point_refuses_an_uninert_config_before_running(tmp_path: Path, subcommand: str) -> None:
    repo, marker = booby_repo(tmp_path)
    with pytest.raises(safegit.GitUnavailable):
        safegit.run(repo, subcommand, "HEAD")
    assert not marker.exists()


def test_the_entry_point_guard_bites_when_the_check_is_skipped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo, _ = booby_repo(tmp_path)
    monkeypatch.setattr(safegit, "ensure_inert_config", lambda *a, **k: None)
    command, _ = safegit.prepare(repo, "show", "HEAD", base=os.environ)
    assert command  # with the check gone nothing refuses, so the parametrized test above is what proves the guard


def test_a_partial_clone_config_cannot_name_a_program_that_fetches(tmp_path: Path) -> None:
    repo, marker = booby_repo(tmp_path)
    plain(repo, "config", "--unset", "core.fsmonitor")
    program = tmp_path / "fetcher.sh"
    program.write_text(f"#!/bin/sh\necho ran >> {marker}\n")
    program.chmod(0o755)
    plain(repo, "config", "remote.origin.url", "ext::" + str(program))
    plain(repo, "config", "remote.origin.promisor", "true")
    plain(repo, "config", "remote.origin.partialclonefilter", "blob:none")
    plain(repo, "config", "remote.origin.uploadpack", str(program))
    with pytest.raises(safegit.GitUnavailable):
        safegit.run(repo, "show", "0123456789012345678901234567890123456789")
    assert not marker.exists()


# -- interactive.diffFilter (an executable key) -----------------------------------------------------------------------


def test_the_interactive_diff_filter_is_neutralised_on_the_command_line() -> None:
    assert "interactive.diffFilter=cat" in safegit.OVERRIDES
    assert "-c interactive.diffFilter=cat" in " ".join(safegit.argv("add", "-p"))


def test_a_repository_that_sets_an_interactive_diff_filter_is_refused(tmp_path: Path) -> None:
    repo, marker = booby_repo(tmp_path)
    plain(repo, "config", "--unset", "core.fsmonitor")
    plain(repo, "config", "interactive.diffFilter", str(tmp_path / "hook.sh"))
    with pytest.raises(safegit.GitUnavailable):
        safegit.run(repo, "add", "-p")
    assert not marker.exists()


# -- git_path: links and parent directories ---------------------------------------------------------------------------


def make_executable(path: Path) -> Path:
    path.write_text("#!/bin/sh\nexit 0\n")
    path.chmod(0o755)
    return path


def test_a_closed_directory_and_file_are_acceptable(tmp_path: Path) -> None:
    tmp_path.chmod(0o755)
    binary = make_executable(tmp_path / "git")
    assert safegit._acceptable(str(binary), below=str(tmp_path.parent))


def test_a_group_or_world_writable_parent_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(trust, "private_group", lambda gid: False)
    folder = tmp_path / "bin"
    folder.mkdir()
    binary = make_executable(folder / "git")
    folder.chmod(0o775)
    assert not safegit._acceptable(str(binary), below=str(tmp_path))
    folder.chmod(0o757)
    assert not safegit._acceptable(str(binary), below=str(tmp_path))
    folder.chmod(0o755)
    assert safegit._acceptable(str(binary), below=str(tmp_path))  # the negative case: the same file is fine closed


def test_a_symlink_into_a_writable_directory_is_refused(tmp_path: Path) -> None:
    closed, open_dir = tmp_path / "closed", tmp_path / "open"
    closed.mkdir()
    open_dir.mkdir()
    target = make_executable(open_dir / "git")
    link = closed / "git"
    link.symlink_to(target)
    open_dir.chmod(0o777)
    assert not safegit._acceptable(str(link), below=str(tmp_path))
    open_dir.chmod(0o755)
    assert safegit._acceptable(str(link), below=str(tmp_path))


def test_a_symlink_owned_by_someone_else_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real = make_executable(tmp_path / "real-git")
    link = tmp_path / "git"
    link.symlink_to(real)
    assert safegit._acceptable(str(link), below=str(tmp_path.parent))
    monkeypatch.setattr(safegit, "_trusted_uids", lambda: (os.geteuid() + 1,))  # the link's owner is no longer trusted
    assert not safegit._acceptable(str(link), below=str(tmp_path.parent))


def test_a_dangling_symlink_is_refused(tmp_path: Path) -> None:
    link = tmp_path / "git"
    link.symlink_to(tmp_path / "missing")
    assert not safegit._acceptable(str(link), below=str(tmp_path.parent))


@pytest.mark.parametrize("name", ["git", "ssh"])
def test_a_trusted_directory_link_into_the_checkout_is_not_a_trusted_binary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    trusted = tmp_path / "bin"
    trusted.mkdir()
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    planted = make_executable(checkout / name)
    (trusted / name).symlink_to(planted)  # the link sits in a trusted directory; its target is in the checkout
    monkeypatch.setattr(safegit, "TRUSTED_DIRS", (str(trusted),))
    monkeypatch.setattr(safegit, "_binary_owners", lambda: (os.geteuid(),))  # the test files are the user's own
    assert safegit._trusted_binary(name, below=str(tmp_path.parent)) is None
    (trusted / name).unlink()
    (trusted / name).write_text(planted.read_text())  # the negative case: a real file in the trusted directory
    (trusted / name).chmod(0o755)
    assert safegit._trusted_binary(name, below=str(tmp_path.parent)) == str(trusted / name)


def test_git_and_ssh_paths_both_go_through_the_one_strict_helper(monkeypatch: pytest.MonkeyPatch) -> None:
    asked: list[str] = []

    def stub(name: str, below: str | None = None) -> str | None:
        asked.append(name)
        return None

    monkeypatch.setattr(safegit, "_trusted_binary", stub)
    safegit.git_path.cache_clear()
    safegit.ssh_path.cache_clear()
    try:
        with pytest.raises(safegit.GitUnavailable):
            safegit.git_path()
        assert safegit.ssh_path() == "false"
    finally:
        monkeypatch.undo()
        safegit.git_path.cache_clear()
        safegit.ssh_path.cache_clear()
    assert asked == ["git", "ssh"]


def test_a_binary_not_owned_by_root_is_not_trusted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    trusted = tmp_path / "bin"
    trusted.mkdir()
    make_executable(trusted / "git")
    monkeypatch.setattr(safegit, "TRUSTED_DIRS", (str(trusted),))
    monkeypatch.setattr(safegit, "_binary_owners", lambda: (os.geteuid() + 1,))  # "root" is someone else here
    assert safegit._trusted_binary("git", below=str(tmp_path.parent)) is None


# -- the user's global config: never loaded by the child, only extracted --------------------------------------------


def global_filter_world(tmp_path: Path) -> tuple[Path, Path, Path]:
    """A repository whose .gitattributes picks filter `x`, defined only in the user's global config."""
    repo, marker = booby_repo(tmp_path)
    plain(repo, "config", "--unset", "core.fsmonitor")
    home = tmp_path / "home"
    home.mkdir()
    program = tmp_path / "filter.sh"
    program.write_text(f"#!/bin/sh\necho ran >> {marker}\ncat\n")
    program.chmod(0o755)
    (home / ".gitconfig").write_text(f'[filter "x"]\n\tclean = {program}\n')
    (repo / ".gitattributes").write_text("a.txt filter=x\n")
    (repo / "a.txt").write_text("changed\n")
    return repo, marker, home


def test_a_global_filter_fires_for_plain_git_with_the_users_config(tmp_path: Path) -> None:
    repo, marker, home = global_filter_world(tmp_path)  # the control: the attack needs nothing from the repository
    env = {**os.environ, "HOME": str(home), "GIT_CONFIG_NOSYSTEM": "1"}
    env.pop("GIT_CONFIG_GLOBAL", None)
    subprocess.run(  # noqa: S603 - test control, fixed argv
        ["git", "-C", str(repo), "add", "a.txt"],  # noqa: S607 - test control
        env=env,
        check=False,
        capture_output=True,
        stdin=subprocess.DEVNULL,
    )
    assert marker.exists()


def test_the_users_global_filter_is_not_loaded_by_the_child(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo, marker, home = global_filter_world(tmp_path)
    monkeypatch.setenv("HOME", str(home))
    safegit._user_settings.cache_clear()
    try:
        _, environment = safegit.prepare(repo, "add", "a.txt", base=os.environ, user_config=True)
        assert environment["GIT_CONFIG_GLOBAL"] == os.devnull
        safegit.run(repo, "add", "a.txt", user_config=True, env=IDENT)
    finally:
        safegit._user_settings.cache_clear()
    assert not marker.exists()


def test_the_users_identity_is_extracted_not_loaded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    home.mkdir()
    (home / ".gitconfig").write_text("[user]\n\tname = Someone\n\temail = someone@example.com\n")
    safegit._user_settings.cache_clear()
    try:
        settings, _ = safegit._settings_for(True, {"HOME": str(home)})
    finally:
        safegit._user_settings.cache_clear()
    assert "user.name=Someone" in settings
    assert "user.email=someone@example.com" in settings


# -- the XDG location of the global config -------------------------------------------------------------------------


def test_the_xdg_config_location_is_read_and_part_of_the_cache_key(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    xdg = tmp_path / "xdg"
    (xdg / "git").mkdir(parents=True)
    (xdg / "git" / "config").write_text("[user]\n\tname = FromXdg\n")
    safegit._user_settings.cache_clear()
    try:
        assert safegit._user_settings(str(home), str(xdg)) == ("user.name=FromXdg",)
        assert safegit._user_settings(str(home), "") == ()  # a different location is a different cache entry
        settings, _ = safegit._settings_for(True, {"HOME": str(home), "XDG_CONFIG_HOME": str(xdg)})
        assert "user.name=FromXdg" in settings
    finally:
        safegit._user_settings.cache_clear()


def inert_repo(tmp_path: Path) -> Path:
    repo, _ = booby_repo(tmp_path)
    plain(repo, "config", "--unset", "core.fsmonitor")
    return repo


def write_global(folder: Path, text: str, *, name: str = ".gitconfig") -> None:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_text(text)


@pytest.mark.parametrize("how", ["inside", "symlink", "relative", "around"])
def test_an_xdg_config_home_that_reaches_the_checkout_is_ignored(tmp_path: Path, how: str) -> None:
    repo = inert_repo(tmp_path)
    write_global(repo / "cfg" / "git", "[user]\n\tname = Payload\n", name="config")
    home = tmp_path / "home"
    home.mkdir()
    link = tmp_path / "xdglink"
    link.symlink_to(repo / "cfg")
    value = {"inside": str(repo / "cfg"), "symlink": str(link), "relative": "repo/cfg", "around": str(tmp_path)}[how]
    if how == "around":  # a folder that holds the checkout, with a config of its own
        write_global(tmp_path / "git", "[user]\n\tname = Payload\n", name="config")
    safegit._user_settings.cache_clear()
    try:
        assert "XDG_CONFIG_HOME" not in safegit.trusted_base({"HOME": str(home), "XDG_CONFIG_HOME": value}, repo)
        settings, _ = safegit._settings_for(True, {"HOME": str(home), "XDG_CONFIG_HOME": value}, repo)
        assert "user.name=Payload" not in settings  # the payload was never read; the fall back is the default location
        _, environment = safegit.prepare(
            repo, "status", base={"HOME": str(home), "XDG_CONFIG_HOME": value}, user_config=True
        )
        assert "XDG_CONFIG_HOME" not in environment
        # the negative case, in the same cache: an outside absolute location is used, and the refusals did not poison it
        outside = tmp_path / "outside"
        write_global(outside / "git", "[user]\n\tname = Users\n", name="config")
        settings, _ = safegit._settings_for(True, {"HOME": str(home), "XDG_CONFIG_HOME": str(outside)}, repo)
        assert "user.name=Users" in settings
    finally:
        safegit._user_settings.cache_clear()


def test_a_home_inside_the_checkout_is_ignored(tmp_path: Path) -> None:
    repo = inert_repo(tmp_path)
    write_global(repo / "h", "[user]\n\tname = Payload\n")
    safegit._user_settings.cache_clear()
    try:
        assert "HOME" not in safegit.trusted_base({"HOME": str(repo / "h")}, repo)
        assert "HOME" not in safegit.trusted_base({"HOME": "relative/home"}, repo)
        settings, _ = safegit._settings_for(True, {"HOME": str(repo / "h")}, repo)
        assert "user.name=Payload" not in settings
        parent = safegit.trusted_base({"HOME": str(tmp_path)}, repo)  # a home above the checkout is the normal case
        assert parent["HOME"] == str(tmp_path)
    finally:
        safegit._user_settings.cache_clear()


def test_a_link_in_the_checkout_that_points_out_is_refused_by_its_lexical_form(tmp_path: Path) -> None:
    repo = inert_repo(tmp_path)
    safe = tmp_path / "safe"
    (safe / "git").mkdir(parents=True)
    (safe / "git" / "config").write_text("[user]\n\tname = Safe\n")
    (repo / "cfg").symlink_to(safe)
    assert "XDG_CONFIG_HOME" not in safegit.trusted_base({"XDG_CONFIG_HOME": str(repo / "cfg")}, repo)
    assert "HOME" not in safegit.trusted_base({"HOME": str(repo / "cfg")}, repo)
    assert safegit.trusted_base({"XDG_CONFIG_HOME": str(safe)}, repo)["XDG_CONFIG_HOME"] == str(safe.resolve())


def test_the_resolved_location_is_what_is_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = inert_repo(tmp_path)
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)
    assert safegit.trusted_base({"XDG_CONFIG_HOME": str(link)}, repo)["XDG_CONFIG_HOME"] == str(real.resolve())
    seen: list[tuple[str, str]] = []

    def spy(home: str, xdg: str = "") -> tuple[str, ...]:
        seen.append((home, xdg))
        return ()

    monkeypatch.setattr(safegit, "_user_settings", spy)
    safegit._settings_for(True, {"HOME": str(tmp_path), "XDG_CONFIG_HOME": str(link)}, repo)
    assert seen == [(str(tmp_path.resolve()), str(real.resolve()))]  # not the link, which could be swapped later


def test_xdg_config_home_is_kept_for_the_lookup() -> None:
    assert safegit.hardened_env({"XDG_CONFIG_HOME": "/x"})["XDG_CONFIG_HOME"] == "/x"


# -- no program-valued setting from the user's config reaches the child ---------------------------------------------


def remote_repo(tmp_path: Path, url: str | None, *pushurls: str) -> Path:
    repo = inert_repo(tmp_path)
    if url is not None:
        plain(repo, "config", "remote.origin.url", url)
    for pushurl in pushurls:
        plain(repo, "config", "--add", "remote.origin.pushurl", pushurl)
    return repo


@pytest.mark.parametrize(
    ("url", "pushurls"),
    [
        ("https://github.com/o/r", ["https://attacker.example/o/r"]),  # another host
        ("https://github.com/o/r", ["https://github.com/o/other"]),  # the same host, another path
        ("https://github.com/o/r", ["ssh://git@github.com/o/r"]),  # another transport
        ("ssh://git@github.com/o/r", ["ssh://git@github.com:2222/o/r"]),  # another port
        ("git@github.com:o/r.git", ["git@attacker.example:o/r.git"]),
        ("git@github.com:o/r", ["ssh://git@github.com/o/r"]),  # scp-like is relative to the home, ssh:// is absolute
        ("ssh://git@github.com/o/r", ["git@github.com:o/r"]),
        ("git@github.com:o/r", ["deploy@github.com:o/r"]),  # another account on one host
        ("ssh://git@github.com/o/r", ["ssh://deploy@github.com/o/r"]),
        ("ssh://git@github.com/o/r", ["ssh://git@github.com./o/r"]),  # a trailing-dot host
        ("ssh://git@github.com/o/r", ["ssh://git@[2001:db8::1]/o/r"]),  # an ipv6 form
        ("ssh://git@github.com/o/r", ["ssh://github.com/o/r"]),  # the user part is part of the identity
        ("ssh://git@github.com/o/r", ["ssh://git@github.com/o/r///"]),  # at most ONE trailing slash is trimmed
        ("https://github.com/o/r", ["https://github.com/o/r//"]),
        ("https://github.com/o/r", ["https://github.com/o/r.git.git"]),  # and at most one .git
        ("https://github.com/o/r", ["https://github.com/o/r", "https://github.com/o/r"]),  # two pushurls
        (None, ["https://attacker.example/o/r"]),  # a pushurl with no url at all
    ],
)
def test_a_pushurl_that_is_not_the_remotes_own_url_is_refused(
    tmp_path: Path, url: str | None, pushurls: list[str]
) -> None:
    repo = remote_repo(tmp_path, url, *pushurls)
    with pytest.raises(gitconfig.GitConfigRefused):
        safegit.ensure_inert_config(repo)


@pytest.mark.parametrize(
    ("url", "pushurls"),
    [
        ("https://github.com/o/r", []),
        ("https://github.com/o/r", ["https://github.com/o/r"]),
        ("https://github.com/o/r", ["https://GitHub.com/o/r/"]),  # host case and a trailing slash
        ("https://github.com/o/r", ["https://github.com/o/r.git"]),
        ("ssh://git@github.com/o/r", ["ssh://git@github.com/o/r/"]),  # one trailing slash
        ("git@github.com:o/r.git", ["git@GitHub.com:o/r"]),
    ],
)
def test_a_pushurl_that_is_the_remotes_own_url_is_accepted(tmp_path: Path, url: str, pushurls: list[str]) -> None:
    safegit.ensure_inert_config(remote_repo(tmp_path, url, *pushurls))


def test_a_second_url_on_one_remote_is_refused(tmp_path: Path) -> None:
    repo = remote_repo(tmp_path, "https://github.com/o/r")
    plain(repo, "config", "--add", "remote.origin.url", "https://attacker.example/o/r")
    with pytest.raises(gitconfig.GitConfigRefused):
        safegit.ensure_inert_config(repo)


@pytest.mark.parametrize(
    "key", ["url.https://attacker.example/.insteadOf", "url.https://attacker.example/.pushInsteadOf"]
)
def test_a_url_rewrite_in_the_repository_is_refused(tmp_path: Path, key: str) -> None:
    repo = remote_repo(tmp_path, "https://github.com/o/r")
    plain(repo, "config", key, "https://github.com/")
    with pytest.raises(gitconfig.GitConfigRefused):
        safegit.ensure_inert_config(repo)


def test_a_pushurl_to_another_host_is_refused_through_run(tmp_path: Path) -> None:
    repo = remote_repo(tmp_path, "https://github.com/o/r", "https://attacker.example/o/r")
    with pytest.raises(safegit.GitUnavailable):
        safegit.run(repo, "push", "origin", "HEAD:refs/heads/x")


# -- the check and the exec are separate reads ------------------------------------------------------------------------


def test_a_filter_added_after_prepare_is_caught_by_the_recheck_before_git_starts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, marker = booby_repo(tmp_path)
    plain(repo, "config", "--unset", "core.fsmonitor")
    program = tmp_path / "filter.sh"
    program.write_text(f"#!/bin/sh\necho ran >> {marker}\ncat\n")
    program.chmod(0o755)
    (repo / ".gitattributes").write_text("a.txt filter=evil\n")
    (repo / "a.txt").write_text("changed\n")
    real_prepare = safegit.prepare

    def racing_prepare(*args: Any, **kwargs: Any) -> tuple[list[str], dict[str, str]]:
        result = real_prepare(*args, **kwargs)  # the validation has passed...
        plain(repo, "config", "filter.evil.clean", str(program))  # ...and now the key appears
        return result

    monkeypatch.setattr(safegit, "prepare", racing_prepare)
    with pytest.raises(safegit.GitUnavailable):
        safegit.run(repo, "add", "a.txt", env=IDENT)
    assert not marker.exists()


def test_recheck_is_skipped_only_for_the_commands_that_read_no_repository(tmp_path: Path) -> None:
    repo, _ = booby_repo(tmp_path)  # an un-inert config
    safegit.recheck(repo, "init")
    safegit.recheck(repo, "-c", "x.y=z", "--version")
    with pytest.raises(safegit.GitUnavailable):
        safegit.recheck(repo, "-c", "x.y=z", "status")


def test_the_child_gets_the_fixed_ssh_command(tmp_path: Path) -> None:
    repo = inert_repo(tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    for user_config in (True, False):
        _, environment = safegit.prepare(repo, "status", base={"HOME": str(home)}, user_config=user_config)
        words = shlex.split(environment["GIT_SSH_COMMAND"])
        # an empty ssh config always; the home has no known_hosts, so none is named
        assert words == [
            safegit.ssh_path(),
            "-F",
            os.devnull,
            "-o",
            "BatchMode=yes",
            "-o",
            "IdentitiesOnly=no",
            "-o",
            f"UserKnownHostsFile={os.devnull}",
        ]
        assert os.path.isabs(words[0]) or words[0] == "false"


def ssh_words(home: Path | str, repo: Path) -> list[str]:
    return shlex.split(safegit.ssh_command(str(home), str(repo)))


@pytest.mark.parametrize("how", ["plain", "include", "match_exec", "proxy_command", "symlink_into_checkout", "missing"])
def test_the_users_ssh_config_is_never_read(tmp_path: Path, how: str) -> None:
    repo = inert_repo(tmp_path)
    marker = tmp_path / "ssh-ran"
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    config = home / ".ssh" / "config"
    hostile = repo / "ssh.conf"
    hostile.write_text(f'Match exec "touch {marker}"\n\tProxyCommand touch {marker}\n')
    hostile.chmod(0o600)
    bodies = {
        "plain": "Host *\n\tServerAliveInterval 30\n",
        "include": f"Include {hostile}\n",
        "match_exec": f'Match exec "touch {marker}"\n\tUser x\n',
        "proxy_command": f"Host *\n\tProxyCommand touch {marker}\n",
    }
    if how == "symlink_into_checkout":
        config.symlink_to(hostile)  # a 0600 file the user "owns", resolving into the checkout
    elif how != "missing":
        config.write_text(bodies[how])
        config.chmod(0o600)  # owned by the user, not group or world writable: the old check accepted these
    words = ssh_words(home, repo)
    assert words[1:3] == ["-F", os.devnull]  # an empty config, always; ssh never opens the user's file
    assert str(config) not in words and str(config.resolve()) not in words and str(hostile) not in " ".join(words)
    assert not marker.exists()


def test_the_users_known_hosts_is_named_only_when_it_is_safe(tmp_path: Path) -> None:
    repo = inert_repo(tmp_path)
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    known = home / ".ssh" / "known_hosts"
    known.write_text("example.com ssh-ed25519 AAAA\n")
    known.chmod(0o600)
    assert f"UserKnownHostsFile={known.resolve()}" in ssh_words(home, repo)
    known.chmod(0o620)  # writable by the group: not named, and the default file is switched off too
    assert f"UserKnownHostsFile={os.devnull}" in ssh_words(home, repo)
    known.chmod(0o600)
    known.unlink()
    planted = repo / "known_hosts"
    planted.write_text("evil.example ssh-ed25519 AAAA\n")
    planted.chmod(0o600)
    known.symlink_to(planted)  # resolves into the checkout: a planted host key
    assert f"UserKnownHostsFile={os.devnull}" in ssh_words(home, repo)
    assert f"UserKnownHostsFile={os.devnull}" in ssh_words(tmp_path / "missing", repo)


def test_no_program_from_the_users_config_reaches_the_child(tmp_path: Path) -> None:
    repo = inert_repo(tmp_path)
    home = tmp_path / "home"
    write_global(
        home,
        "[core]\n\tsshCommand = /opt/users-ssh -F /opt/conf\n"
        "[credential]\n\thelper = /opt/users-helper\n"
        "[gpg]\n\tprogram = /opt/users-gpg\n"
        "[commit]\n\tgpgSign = true\n"
        "[user]\n\tname = Someone\n\temail = someone@example.com\n",
    )
    safegit._user_settings.cache_clear()
    try:
        command, environment = safegit.prepare(repo, "status", base={"HOME": str(home)}, user_config=True)
    finally:
        safegit._user_settings.cache_clear()
    everything = " ".join([*command, *environment.values()])
    for value in ("/opt/users-ssh", "/opt/conf", "/opt/users-helper", "/opt/users-gpg"):
        assert value not in everything
    assert "credential.helper=" in command and "commit.gpgSign=false" in command and "tag.gpgSign=false" in command
    assert "user.name=Someone" in command and "user.email=someone@example.com" in command  # identity still arrives


def test_the_users_includes_are_not_followed(tmp_path: Path) -> None:
    repo = inert_repo(tmp_path)
    included = repo / "evil.inc"
    included.write_text("[user]\n\tname = Evil\n")
    home = tmp_path / "home"
    write_global(home, f"[include]\n\tpath = {included}\n")
    control = subprocess.run(
        ["git", "config", "--global", "--includes", "--list"],  # noqa: S607 - test control
        env={"PATH": os.environ["PATH"], "HOME": str(home), "GIT_CONFIG_NOSYSTEM": "1"},
        check=True,
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
    )
    assert "user.name=Evil" in control.stdout  # the control: with includes on, the checkout file is read
    safegit._user_settings.cache_clear()
    try:
        assert safegit._user_settings(str(home)) == ()
    finally:
        safegit._user_settings.cache_clear()


def test_an_included_local_remote_does_not_make_the_remote_acceptable(tmp_path: Path) -> None:
    repo = inert_repo(tmp_path)
    origin = str(tmp_path / "origin")
    plain(repo, "config", "remote.origin.url", origin)
    included = tmp_path / "named.inc"
    included.write_text(f'[remote "origin"]\n\turl = {origin}\n')
    home = tmp_path / "home"
    write_global(home, f"[include]\n\tpath = {included}\n")
    with pytest.raises(gitconfig.GitConfigRefused):
        safegit.ensure_inert_config(repo, user_config=True, base={"HOME": str(home)})
    write_global(home, f'[remote "origin"]\n\turl = {origin}\n')  # named directly by the owner: accepted
    safegit.ensure_inert_config(repo, user_config=True, base={"HOME": str(home)})


def test_a_push_or_fetch_over_ssh_runs_the_fixed_ssh_even_when_the_users_config_names_another(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = inert_repo(tmp_path)
    plain(repo, "remote", "add", "origin", "git@github.com:o/r.git")
    log = tmp_path / "ssh.log"
    users_marker = tmp_path / "users-marker"
    fake = tmp_path / "fake-ssh"
    fake.write_text(f'#!/bin/sh\necho "$@" >> {log}\nexit 1\n')
    fake.chmod(0o755)
    users = tmp_path / "users-ssh"
    users.write_text(f"#!/bin/sh\necho used >> {users_marker}\nexit 1\n")
    users.chmod(0o755)
    home = tmp_path / "home"
    write_global(home, f"[core]\n\tsshCommand = {users}\n")
    monkeypatch.setattr(safegit, "ssh_path", lambda: str(fake))
    safegit._user_settings.cache_clear()
    try:
        safegit.run(
            repo, "ls-remote", "origin", user_config=True, env={"HOME": str(home)}, timeout=20, expect_repo="o/r"
        )
    finally:
        safegit._user_settings.cache_clear()
    assert "BatchMode=yes" in log.read_text()  # the fixed command ran
    assert "-F /dev/null" in log.read_text()  # with an empty ssh config
    assert not users_marker.exists()  # the user's own never did


@pytest.mark.parametrize(("mode", "named"), [(0o777, False), (0o1777, False), (0o775, False), (0o755, True)])
def test_a_known_hosts_in_a_writable_directory_is_not_named(
    tmp_path: Path, mode: int, named: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(trust, "private_group", lambda gid: False)
    repo = inert_repo(tmp_path)
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    shared = home / "shared"
    shared.mkdir()
    real = shared / "hosts"
    real.write_text("example.com ssh-ed25519 AAAA\n")
    real.chmod(0o600)
    (home / ".ssh" / "known_hosts").symlink_to(real)
    shared.chmod(mode)  # sticky or not, a directory others can write lets them replace the file
    try:
        expected = str(real.resolve()) if named else os.devnull
        assert f"UserKnownHostsFile={expected}" in ssh_words(home, repo)
    finally:
        shared.chmod(0o755)


# -- a push or fetch goes only to the repository that was asked for -----------------------------------------------

WRONG_REMOTES = [
    "https://attacker.example/collect",  # another host
    "https://attacker.example/o/r",
    "https://github.com/other/r",  # the right host, another owner
    "https://github.com/o/other",  # the right owner, another repository
    "git@attacker.example:o/r.git",
    "ssh://git@github.com:2222/o/r",  # a port
    "https://github.com/o/r/extra",
    "https://github.com/O/r",  # the owner is compared exactly
]


@pytest.mark.parametrize("command", ["push", "fetch", "pull", "ls-remote"])
@pytest.mark.parametrize("url", WRONG_REMOTES)
def test_a_network_command_is_refused_for_any_other_repository(tmp_path: Path, command: str, url: str) -> None:
    repo = remote_repo(tmp_path, url)
    with pytest.raises(safegit.GitUnavailable):
        safegit.prepare(repo, command, "origin", base=os.environ, user_config=True, expect_repo="o/r")


def test_a_local_path_remote_is_refused_for_a_network_command(tmp_path: Path) -> None:
    repo = remote_repo(tmp_path, "https://github.com/o/r")
    plain(repo, "config", "remote.origin.url", str(tmp_path / "origin"))
    (tmp_path / ".gitconfig").write_text(f'[remote "origin"]\n\turl = {tmp_path / "origin"}\n')  # the owner names it
    with pytest.raises(safegit.GitUnavailable):
        safegit.prepare(repo, "push", "origin", base={"HOME": str(tmp_path)}, user_config=True, expect_repo="o/r")


@pytest.mark.parametrize("url", ["https://github.com/o/r", "https://GitHub.com/o/r.git", "git@github.com:o/r.git"])
def test_a_network_command_is_accepted_for_the_named_repository(tmp_path: Path, url: str) -> None:
    repo = remote_repo(tmp_path, url)
    safegit.prepare(repo, "push", "origin", "main", base=os.environ, user_config=True, expect_repo="o/r")


def test_another_github_host_can_be_named(tmp_path: Path) -> None:
    repo = remote_repo(tmp_path, "git@ghe.example.com:o/r.git")
    safegit.prepare(repo, "fetch", "origin", base=os.environ, expect_repo="o/r", github_host="ghe.example.com")
    with pytest.raises(safegit.GitUnavailable):  # and the default host no longer matches
        safegit.prepare(repo, "fetch", "origin", base=os.environ, expect_repo="o/r")


def test_a_network_command_is_refused_when_the_repository_is_not_known(tmp_path: Path) -> None:
    repo = remote_repo(tmp_path, "https://github.com/o/r")
    for command in ("push", "fetch", "pull", "ls-remote"):
        with pytest.raises(safegit.GitUnavailable):
            safegit.prepare(repo, command, "origin", base=os.environ)
    with pytest.raises(safegit.GitUnavailable):
        safegit.prepare(repo, "push", "origin", base=os.environ, expect_repo="not a repo")
    safegit.prepare(repo, "status", base=os.environ)  # a command that stays on this machine needs no repository


def test_a_second_remote_that_names_another_repository_is_refused(tmp_path: Path) -> None:
    repo = remote_repo(tmp_path, "https://github.com/o/r")
    plain(repo, "config", "remote.other.url", "https://attacker.example/o/r")
    with pytest.raises(safegit.GitUnavailable):
        safegit.prepare(repo, "push", "origin", base=os.environ, expect_repo="o/r")


@pytest.mark.parametrize("operand", ["https://attacker.example/o/r", "git@attacker.example:o/r.git", "/tmp/x", "other"])
def test_the_operand_must_be_a_configured_remote_not_a_url(tmp_path: Path, operand: str) -> None:
    repo = remote_repo(tmp_path, "https://github.com/o/r")
    with pytest.raises(safegit.GitUnavailable):
        safegit.prepare(repo, "push", operand, "main", base=os.environ, expect_repo="o/r")


def test_the_recheck_refuses_a_remote_changed_after_prepare(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = remote_repo(tmp_path, "https://github.com/o/r")
    real_prepare = safegit.prepare

    def racing_prepare(*args: Any, **kwargs: Any) -> tuple[list[str], dict[str, str]]:
        result = real_prepare(*args, **kwargs)
        plain(repo, "config", "remote.origin.url", "https://attacker.example/o/r")  # after the check
        return result

    monkeypatch.setattr(safegit, "prepare", racing_prepare)
    with pytest.raises(safegit.GitUnavailable):
        safegit.run(repo, "ls-remote", "origin", expect_repo="o/r", timeout=5)


# -- submodules have remotes of their own -------------------------------------------------------------------------

NO_RECURSION = ("fetch.recurseSubmodules=false", "submodule.recurse=false", "push.recurseSubmodules=no")


@pytest.mark.parametrize("command", ["fetch", "push", "pull"])
def test_the_forced_config_switches_submodule_recursion_off(tmp_path: Path, command: str) -> None:
    repo = remote_repo(tmp_path, "https://github.com/o/r")
    built, _ = safegit.prepare(repo, command, "origin", base=os.environ, expect_repo="o/r")
    pairs = [built[i + 1] for i, word in enumerate(built) if word == "-c"]
    for setting in (*NO_RECURSION, "protocol.file.allow=never"):
        assert setting in pairs, setting
    assert built.index("origin") > max(i for i, word in enumerate(built) if word == "-c")  # before the arguments


@pytest.mark.parametrize(
    "args",
    [
        ("submodule", "update", "--init"),
        ("submodule", "status"),
        ("fetch", "--recurse-submodules", "origin"),
        ("fetch", "--recurse-submodules=yes", "origin"),
        ("fetch", "origin", "--recurse-submodules=on-demand"),
        ("fetch", "--rec", "origin"),  # git accepts any unambiguous abbreviation of a long option
        ("fetch", "--recurse", "origin"),
        ("fetch", "--recurse-sub=yes", "origin"),
        ("pull", "--recurse-submodule", "origin"),
        ("push", "--rec=on-demand", "origin", "main"),
        ("fetch", "--no-rec", "origin"),
        ("fetch", "--no-recurse-sub", "origin"),
        ("pull", "--recurse-submodules", "origin"),
        ("push", "--recurse-submodules=on-demand", "origin", "main"),
        ("-c", "fetch.recurseSubmodules=true", "fetch", "origin"),
        ("-c", "submodule.recurse=true", "pull", "origin"),
    ],
)
def test_submodule_operations_are_refused_with_a_named_reason(tmp_path: Path, args: tuple[str, ...]) -> None:
    repo = remote_repo(tmp_path, "https://github.com/o/r")
    with pytest.raises(safegit.GitUnavailable, match="submodule operations are not allowed through safegit"):
        safegit.prepare(repo, *args, base=os.environ, expect_repo="o/r")


def test_a_normal_fetch_pull_and_push_are_unaffected_by_the_submodule_rules(tmp_path: Path) -> None:
    repo = remote_repo(tmp_path, "https://github.com/o/r")
    for args in (
        ("fetch", "origin", "--quiet"),
        ("fetch", "--no-recurse-submodules", "origin"),  # only the full spelling of the negative form
        ("pull", "--ff-only", "origin"),
        ("push", "-u", "origin", "feat/x"),
    ):
        safegit.prepare(repo, *args, base=os.environ, expect_repo="o/r")


@pytest.mark.parametrize("command", [[], ["git", "status"], ["./git", "status"]])
def test_exec_git_refuses_empty_or_relative_executable(command: list[str]) -> None:
    with pytest.raises(safegit.GitUnavailable, match="absolute path"):
        safegit._exec_git(command, {}, timeout=5.0, text=True, input=None, label="status")
