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

from safo import action_trust, gitconfig, heavy, remerge, safegit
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


def test_a_timeout_is_bounded_and_reported(tmp_path: Path) -> None:
    repo, _ = booby_repo(tmp_path)
    plain(repo, "config", "--unset", "core.fsmonitor")
    with pytest.raises(safegit.GitUnavailable):
        safegit.run(repo, "status", timeout=0.0001)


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


def test_remerge_git_reports_a_timeout_as_the_callers_expect(tmp_path: Path) -> None:
    repo, _ = booby_repo(tmp_path)
    plain(repo, "config", "--unset", "core.fsmonitor")
    with pytest.raises(subprocess.TimeoutExpired):
        remerge.git(repo, "status", timeout=0.0001)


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
    safegit.prepare(repo, "fetch", "origin", base={"HOME": str(tmp_path)}, user_config=True)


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
    command, _ = safegit.prepare(repo, "push", "origin", base=os.environ, user_config=True)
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


def test_a_group_or_world_writable_parent_is_refused(tmp_path: Path) -> None:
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
    (xdg / "git" / "config").write_text("[core]\n\tsshCommand = /opt/xdg-ssh\n")
    safegit._user_settings.cache_clear()
    try:
        assert safegit._user_settings(str(home), str(xdg))[0] == "/opt/xdg-ssh"
        assert safegit._user_settings(str(home), "")[0] is None  # a different location is a different cache entry
        _, ssh = safegit._settings_for(True, {"HOME": str(home), "XDG_CONFIG_HOME": str(xdg)})
        assert ssh == "/opt/xdg-ssh"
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
    write_global(repo / "cfg" / "git", "[core]\n\tsshCommand = /opt/payload\n", name="config")
    home = tmp_path / "home"
    home.mkdir()
    link = tmp_path / "xdglink"
    link.symlink_to(repo / "cfg")
    value = {"inside": str(repo / "cfg"), "symlink": str(link), "relative": "repo/cfg", "around": str(tmp_path)}[how]
    if how == "around":  # a folder that holds the checkout, with a config of its own
        write_global(tmp_path / "git", "[core]\n\tsshCommand = /opt/payload\n", name="config")
    safegit._user_settings.cache_clear()
    try:
        assert "XDG_CONFIG_HOME" not in safegit.trusted_base({"HOME": str(home), "XDG_CONFIG_HOME": value}, repo)
        _, ssh = safegit._settings_for(True, {"HOME": str(home), "XDG_CONFIG_HOME": value}, repo)
        assert ssh == "ssh"  # the payload was never read, and the fall back is the user's own default location
        _, environment = safegit.prepare(
            repo, "status", base={"HOME": str(home), "XDG_CONFIG_HOME": value}, user_config=True
        )
        assert "XDG_CONFIG_HOME" not in environment
        # the negative case, in the same cache: an outside absolute location is used, and the refusals did not poison it
        outside = tmp_path / "outside"
        write_global(outside / "git", "[core]\n\tsshCommand = /opt/users-ssh\n", name="config")
        _, ssh = safegit._settings_for(True, {"HOME": str(home), "XDG_CONFIG_HOME": str(outside)}, repo)
        assert ssh == "/opt/users-ssh"
    finally:
        safegit._user_settings.cache_clear()


def test_a_home_inside_the_checkout_is_ignored(tmp_path: Path) -> None:
    repo = inert_repo(tmp_path)
    write_global(repo / "h", "[core]\n\tsshCommand = /opt/payload\n")
    safegit._user_settings.cache_clear()
    try:
        assert "HOME" not in safegit.trusted_base({"HOME": str(repo / "h")}, repo)
        assert "HOME" not in safegit.trusted_base({"HOME": "relative/home"}, repo)
        _, ssh = safegit._settings_for(True, {"HOME": str(repo / "h")}, repo)
        assert ssh == "ssh"
        parent = safegit.trusted_base({"HOME": str(tmp_path)}, repo)  # a home above the checkout is the normal case
        assert parent["HOME"] == str(tmp_path)
    finally:
        safegit._user_settings.cache_clear()


@pytest.mark.parametrize(
    ("value", "accepted"),
    [
        ("./payload", False),
        ("../payload", False),
        ("sub/payload", False),
        ("!./payload", False),
        ("~/bin/ssh", False),
        ("ssh", True),
        ("ssh -o BatchMode=yes", True),
        ("INSIDE", False),
        ("OUTSIDE -i key", True),
    ],
)
def test_a_program_from_the_users_config_must_not_resolve_in_the_checkout(
    tmp_path: Path, value: str, accepted: bool
) -> None:
    repo = inert_repo(tmp_path)
    value = value.replace("INSIDE", str(repo / "payload")).replace("OUTSIDE", str(tmp_path / "bin" / "ssh"))
    if accepted:
        safegit._program_ok("core.sshCommand", value, str(repo))
    else:
        with pytest.raises(safegit.GitUnavailable):
            safegit._program_ok("core.sshCommand", value, str(repo))


@pytest.mark.parametrize("line", ["sshCommand = ./payload", "sshCommand = ../payload"])
def test_prepare_refuses_a_relative_ssh_command_in_the_users_config(tmp_path: Path, line: str) -> None:
    repo = inert_repo(tmp_path)
    home = tmp_path / "home"
    write_global(home, f"[core]\n\t{line}\n")
    safegit._user_settings.cache_clear()
    try:
        with pytest.raises(safegit.GitUnavailable):
            safegit.prepare(repo, "status", base={"HOME": str(home)}, user_config=True)
    finally:
        safegit._user_settings.cache_clear()


@pytest.mark.parametrize("section", ["credential", "gpg"])
def test_prepare_refuses_a_relative_helper_or_gpg_program_in_the_users_config(tmp_path: Path, section: str) -> None:
    repo = inert_repo(tmp_path)
    home = tmp_path / "home"
    key = "helper" if section == "credential" else "program"
    write_global(home, f"[{section}]\n\t{key} = ./payload\n")
    safegit._user_settings.cache_clear()
    try:
        with pytest.raises(safegit.GitUnavailable):
            safegit.prepare(repo, "status", base={"HOME": str(home)}, user_config=True)
        write_global(home, f"[{section}]\n\t{key} = {tmp_path / 'bin' / 'tool'}\n")  # absolute, outside: accepted
        safegit._user_settings.cache_clear()
        safegit.prepare(repo, "status", base={"HOME": str(home)}, user_config=True)
    finally:
        safegit._user_settings.cache_clear()


SHELL_SYNTAX = [
    "ssh; INSIDE",
    "ssh && INSIDE",
    "ssh | INSIDE",
    "ssh `INSIDE`",
    "ssh $(INSIDE)",
    "ssh $HOME",
    "ssh > INSIDE",
    "ssh < INSIDE",
    "ssh (INSIDE)",
    "ssh \\INSIDE",
    "ssh\nINSIDE",
    "ssh\tINSIDE",
    "ssh\0INSIDE",
    "ssh 'INSIDE'",
    'ssh "INSIDE"',
    "ssh ~",
    "ssh ~/x",
    "ssh &",
    "!ssh",
    "!INSIDE",
    "'ssh' -o x",
    "ssh  -o x",
    " ssh",
    "ssh ",
    "",
]


@pytest.mark.parametrize("value", SHELL_SYNTAX)
def test_a_value_with_shell_syntax_is_refused(tmp_path: Path, value: str) -> None:
    repo = inert_repo(tmp_path)
    with pytest.raises(safegit.GitUnavailable):
        safegit._program_ok("core.sshCommand", value.replace("INSIDE", str(repo / "payload")), str(repo))


@pytest.mark.parametrize(
    "argument", ["-i INSIDE", "-oIdentityFile=INSIDE", "-o ProxyCommand=./payload", "-i ../key", "-i sub/key"]
)
def test_a_path_argument_in_or_relative_to_the_checkout_is_refused(tmp_path: Path, argument: str) -> None:
    repo = inert_repo(tmp_path)
    value = "ssh " + argument.replace("INSIDE", str(repo / "key"))
    with pytest.raises(safegit.GitUnavailable):
        safegit._program_ok("core.sshCommand", value, str(repo))


def test_the_allowed_shape_is_accepted_with_a_path_argument_outside(tmp_path: Path) -> None:
    repo = inert_repo(tmp_path)
    key = tmp_path / "ssh" / "key"
    safegit._program_ok("core.sshCommand", f"ssh -o BatchMode=yes -i {key}", str(repo))
    safegit._program_ok("core.sshCommand", f"/usr/bin/ssh -o IdentityFile={key}", str(repo))


def test_a_link_in_the_checkout_that_points_out_is_refused_by_its_lexical_form(tmp_path: Path) -> None:
    repo = inert_repo(tmp_path)
    safe = tmp_path / "safe"
    (safe / "git").mkdir(parents=True)
    (safe / "git" / "config").write_text("[core]\n\tsshCommand = ssh\n")
    program = make_executable(tmp_path / "tool")
    (repo / "cfg").symlink_to(safe)
    (repo / "prog").symlink_to(program)
    assert "XDG_CONFIG_HOME" not in safegit.trusted_base({"XDG_CONFIG_HOME": str(repo / "cfg")}, repo)
    assert "HOME" not in safegit.trusted_base({"HOME": str(repo / "cfg")}, repo)
    with pytest.raises(safegit.GitUnavailable):
        safegit._program_ok("core.sshCommand", str(repo / "prog"), str(repo))
    with pytest.raises(safegit.GitUnavailable):
        safegit._program_ok("core.sshCommand", f"ssh -i {repo / 'prog'}", str(repo))
    safegit._program_ok("core.sshCommand", str(program), str(repo))  # the same target by its own, outside, path


def test_the_resolved_location_is_what_is_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = inert_repo(tmp_path)
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)
    assert safegit.trusted_base({"XDG_CONFIG_HOME": str(link)}, repo)["XDG_CONFIG_HOME"] == str(real.resolve())
    seen: list[tuple[str, str]] = []

    def spy(home: str, xdg: str = "") -> tuple[None, tuple[str, ...], None, tuple[str, ...]]:
        seen.append((home, xdg))
        return None, (), None, ()

    monkeypatch.setattr(safegit, "_user_settings", spy)
    safegit._settings_for(True, {"HOME": str(tmp_path), "XDG_CONFIG_HOME": str(link)}, repo)
    assert seen == [(str(tmp_path.resolve()), str(real.resolve()))]  # not the link, which could be swapped later


def test_xdg_config_home_is_kept_for_the_lookup() -> None:
    assert safegit.hardened_env({"XDG_CONFIG_HOME": "/x"})["XDG_CONFIG_HOME"] == "/x"
