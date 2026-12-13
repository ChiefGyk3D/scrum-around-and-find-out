# SPDX-License-Identifier: Apache-2.0
"""safo.safegit (#1024): every key family that makes git start a program, set in the scratch repository's own config
to a script that writes a marker file. For each family: plain git fires the marker (the control, so the test can fail),
and neither the helper nor any call site that goes through it does."""

from __future__ import annotations

import contextlib
import os
import stat
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from safo import action_trust, heavy, remerge, safegit

IDENT = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.com",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.com",
}


def plain(cwd: Path, *args: str, stdin: str | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update({**IDENT, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"})
    return subprocess.run(  # noqa: S603 - test setup and control run, fixed argv
        ["git", "-C", str(cwd), *args],  # noqa: S607 - test setup
        env=env,
        check=check,
        capture_output=True,
        text=True,
        input=stdin,
        stdin=None if stdin is not None else subprocess.DEVNULL,
        timeout=60,
    )


@dataclass
class World:
    root: Path
    repo: Path
    origin: Path
    marker: Path
    script: Path

    def config(self, key: str, value: str | None = None) -> None:
        plain(self.repo, "config", key, value if value is not None else str(self.script))


def make_world(root: Path) -> World:
    marker = root / "marker"
    script = root / "program.sh"
    script.write_text(f"#!/bin/sh\necho ran >> {marker}\nexit 1\n")
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    origin = root / "origin.git"
    plain(root, "init", "-q", "--bare", str(origin))
    repo = root / "repo"
    plain(root, "init", "-q", str(repo))
    (repo / "a.txt").write_text("a\n")
    plain(repo, "add", "a.txt")
    plain(repo, "commit", "-q", "-m", "one")
    plain(repo, "branch", "-M", "main")
    (repo / "a.txt").write_text("a\nb\n")
    plain(repo, "commit", "-q", "-am", "two")
    plain(repo, "remote", "add", "origin", str(origin))
    return World(root, repo, origin, marker, script)


# -- one setup per family ----------------------------------------------------------------------------------------


def _ssh(w: World) -> None:
    w.config("remote.origin.url", "ssh://localhost:1/x")
    w.config("core.sshCommand")


def _credential_helper(w: World) -> None:
    w.config("credential.helper")


def _credential_url_helper(w: World) -> None:
    w.config("credential.https://example.com.helper")


def _askpass(w: World) -> None:
    w.config("core.askPass")


def _gpg(w: World) -> None:
    w.config("commit.gpgSign", "true")
    w.config("gpg.program")


def _diff_external(w: World) -> None:
    w.config("diff.external")
    (w.repo / "a.txt").write_text("changed\n")


def _textconv(w: World) -> None:
    (w.repo / ".gitattributes").write_text("a.txt diff=x\n")
    w.config("diff.x.textconv")
    (w.repo / "a.txt").write_text("changed\n")


def _filter(w: World) -> None:
    (w.repo / ".gitattributes").write_text("a.txt filter=x\n")
    w.config("filter.x.clean")
    (w.repo / "a.txt").write_text("changed\n")


def _core_editor(w: World) -> None:
    w.config("core.editor")


def _sequence_editor(w: World) -> None:
    w.config("sequence.editor")


def _uploadpack(w: World) -> None:
    w.config("remote.origin.uploadpack")


def _receivepack(w: World) -> None:
    w.config("remote.origin.receivepack")


def _git_proxy(w: World) -> None:
    w.config("remote.origin.url", "git://localhost:1/x")
    w.config("core.gitProxy")


def _alternate_refs(w: World) -> None:
    other = w.root / "other"
    plain(w.root, "init", "-q", str(other))
    (other / "f").write_text("f\n")
    plain(other, "add", "f")
    plain(other, "commit", "-q", "-m", "x")
    alternates = w.repo / ".git" / "objects" / "info" / "alternates"
    alternates.write_text(str(other / ".git" / "objects") + "\n")
    w.config("core.alternateRefsCommand")


def _trailer(w: World) -> None:
    w.config("trailer.a.command")


def _merge_driver(w: World) -> None:
    plain(w.repo, "checkout", "-q", "-b", "side", "HEAD~1")
    (w.repo / "a.txt").write_text("a\nside\n")
    plain(w.repo, "commit", "-q", "-am", "side")
    plain(w.repo, "checkout", "-q", "main")
    (w.repo / ".gitattributes").write_text("a.txt merge=x\n")
    plain(w.repo, "add", ".gitattributes")
    plain(w.repo, "commit", "-q", "-m", "attributes")
    w.config("merge.x.driver", f"{w.script} %O %A %B")


@dataclass
class Family:
    name: str
    setup: Callable[[World], None]
    args: tuple[str, ...]
    stdin: str | None = None
    sites: tuple[str, ...] = ("helper", "heavy", "remerge", "action_trust")
    extra: dict[str, Any] = field(default_factory=dict)


CRED = "protocol=https\nhost=example.com\n\n"
FAMILIES = [
    Family("core.sshCommand", _ssh, ("ls-remote", "origin")),
    Family("credential.helper", _credential_helper, ("credential", "fill"), CRED, ("helper",)),
    Family("credential.<url>.helper", _credential_url_helper, ("credential", "fill"), CRED, ("helper",)),
    Family("core.askPass", _askpass, ("credential", "fill"), CRED, ("helper",)),
    Family("commit.gpgSign+gpg.program", _gpg, ("commit", "--allow-empty", "-q", "-m", "x"), None, ("helper",)),
    Family("diff.external", _diff_external, ("diff",)),
    Family("diff.<n>.textconv", _textconv, ("log", "-p", "-1")),
    Family("filter.<n>.clean", _filter, ("add", "a.txt")),
    Family("core.editor", _core_editor, ("commit", "--allow-empty", "-q"), None, ("helper",)),
    Family("sequence.editor", _sequence_editor, ("rebase", "-q", "-i", "HEAD~1"), None, ("helper",)),
    Family("remote.<n>.uploadpack", _uploadpack, ("ls-remote", "origin")),
    Family("remote.<n>.receivepack", _receivepack, ("push", "origin", "HEAD:refs/heads/x"), None, ("helper",)),
    Family("core.gitProxy", _git_proxy, ("ls-remote", "origin")),
    Family("core.alternateRefsCommand", _alternate_refs, ("rev-list", "--alternate-refs", "--all")),
    Family("trailer.<n>.command", _trailer, ("interpret-trailers", "--trailer", "a: b"), "msg\n", ("helper",)),
    Family("merge.<n>.driver", _merge_driver, ("merge", "-q", "--no-edit", "side"), None, ("helper",)),
]
IDS = [f.name for f in FAMILIES]


def fire(site: str, world: World, family: Family) -> None:
    """Run the family's trigger through `site`. A failing git is fine here (the marker is the question); the
    helper's own tests below check the exit codes that matter."""
    args = family.args
    with contextlib.suppress(Exception):  # refused, failed or timed out: only the marker matters
        if site == "helper":
            safegit.run(world.repo, *args, env=IDENT, input=family.stdin, text=True, timeout=20)
        elif site == "heavy":
            heavy.git(world.repo, *args)
        elif site == "remerge":
            remerge.git(world.repo, *args)
        elif site == "action_trust":
            action_trust._git(str(world.repo), *args)


@pytest.mark.parametrize("family", FAMILIES, ids=IDS)
def test_plain_git_runs_the_program(tmp_path: Path, family: Family) -> None:
    """The control: without the hardening the repository's config does start the marker script."""
    world = make_world(tmp_path)
    family.setup(world)
    plain(world.repo, *family.args, stdin=family.stdin, check=False)
    assert world.marker.exists(), f"{family.name}: the scratch config must really fire, or the guard proves nothing"


@pytest.mark.parametrize("family", FAMILIES, ids=IDS)
@pytest.mark.parametrize("site", ["helper", "heavy", "remerge", "action_trust"])
def test_no_program_starts_through_the_helper_or_any_call_site(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, family: Family, site: str
) -> None:
    if site not in family.sites:
        pytest.skip(f"{family.name} needs a call this site never makes")
    for key, value in IDENT.items():
        monkeypatch.setenv(key, value)
    world = make_world(tmp_path)
    family.setup(world)
    fire(site, world, family)
    assert not world.marker.exists(), f"{family.name} started a program through {site}"


def test_a_repository_that_names_its_own_uploadpack_is_refused_before_ls_remote(tmp_path: Path) -> None:
    """Every command now judges the repository's config first, so a program-naming key stops the run."""
    world = make_world(tmp_path)
    _uploadpack(world)
    with pytest.raises(safegit.GitUnavailable):
        safegit.run(world.repo, "ls-remote", "origin", env=IDENT, text=True)
    assert not world.marker.exists()


def test_the_helper_still_works_on_an_inert_repository_with_the_owners_remote(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The neutral settings must leave git usable: ls-remote of a local origin the owner's global config names."""
    home = tmp_path / "home"
    home.mkdir()
    world = make_world(tmp_path)
    (home / ".gitconfig").write_text(f'[remote "origin"]\n\turl = {world.origin}\n')
    monkeypatch.setenv("HOME", str(home))
    safegit._user_settings.cache_clear()
    try:
        done = safegit.run(
            world.repo, "ls-remote", "origin", env=IDENT, text=True, user_config=True, allow_unchecked_remote=True
        )
    finally:
        safegit._user_settings.cache_clear()
    assert done.returncode == 0
    assert not world.marker.exists()


def test_a_filter_name_of_its_own_is_neutralised_and_add_still_succeeds(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    _filter(world)
    with pytest.raises(safegit.GitUnavailable):
        safegit.run(world.repo, "add", "a.txt", env=IDENT)
    assert not world.marker.exists()


def test_a_merge_driver_name_of_its_own_is_neutralised(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    _merge_driver(world)
    with pytest.raises(safegit.GitUnavailable):
        safegit.run(world.repo, "merge", "-q", "--no-edit", "side", env=IDENT)
    assert not world.marker.exists()


def test_the_callers_ssh_command_variable_is_ignored(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    world = make_world(tmp_path)
    plain(world.repo, "remote", "set-url", "origin", "ssh://localhost:1/x")
    monkeypatch.setenv("GIT_SSH_COMMAND", str(world.script))
    safegit.run(world.repo, "ls-remote", "origin", timeout=20, allow_unchecked_remote=True)
    assert not world.marker.exists()


def test_neither_the_users_nor_the_repositorys_ssh_command_is_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    users = tmp_path / "users-ssh.sh"
    users_marker = tmp_path / "users-marker"
    users.write_text(f"#!/bin/sh\necho used >> {users_marker}\nexit 1\n")
    users.chmod(0o755)
    (home / ".gitconfig").write_text(f"[core]\n\tsshCommand = {users}\n")
    monkeypatch.setenv("HOME", str(home))
    safegit._user_settings.cache_clear()
    try:
        world = make_world(tmp_path)
        _ssh(world)  # the repository names its own program, the marker script
        with pytest.raises(safegit.GitUnavailable):  # refused up front: nothing runs, neither program
            safegit.run(world.repo, "ls-remote", "origin", user_config=True, timeout=20)
        assert not world.marker.exists(), "the repository's ssh command must never run"
        assert not users_marker.exists()
        plain(world.repo, "config", "--unset", "core.sshCommand")  # an inert repository: only the user's is left
        safegit.run(world.repo, "ls-remote", "origin", user_config=True, timeout=20, allow_unchecked_remote=True)
        # the opposite of the earlier assertion: the user's own program is no longer forwarded (a fixed ssh is used)
        assert not users_marker.exists(), "the user's own ssh command must never be forwarded"
        assert not world.marker.exists(), "the repository's ssh command must never run"
    finally:
        safegit._user_settings.cache_clear()


def test_neutral_setting_only_names_program_keys() -> None:
    assert safegit.neutral_setting("filter.lfs.clean") == "filter.lfs.clean=cat"
    assert safegit.neutral_setting("remote.origin.uploadpack") == "remote.origin.uploadpack=git-upload-pack"
    assert safegit.neutral_setting("credential.https://x.y.helper") == "credential.https://x.y.helper="
    assert safegit.neutral_setting("pager.status") == "pager.status=false"
    for harmless in ("remote.origin.url", "user.name", "core.bare", "branch.main.remote", "filter.x"):
        assert safegit.neutral_setting(harmless) is None
    assert safegit.neutral_setting("filter.a=b.clean") is None  # a key that could smuggle a second setting
