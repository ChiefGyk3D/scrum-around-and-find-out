# SPDX-License-Identifier: Apache-2.0
"""Create a private agent directory before Git populates it."""

from __future__ import annotations

import os
import pwd
import re
import stat
from contextlib import suppress
from pathlib import Path

from safo import poolguard, safegit, trust
from safo.errors import ConfigError

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}")
_BRANCH_PART = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")


def account_home() -> Path:
    return Path(pwd.getpwuid(os.geteuid()).pw_dir)


def _prepare_agents(path: Path) -> None:
    """Check ancestors in order, so a symlink is refused before looking below it."""
    if not path.is_absolute() or ".." in path.parts:
        raise ConfigError("worktree requires a path without parent traversal")
    for directory in (*reversed(path.parents), path):
        try:
            info = directory.lstat()
        except FileNotFoundError:
            directory.mkdir(mode=0o700)
            info = directory.lstat()
        if not trust.trusted_directory(info) or (directory == path and info.st_uid != os.geteuid()):
            raise ConfigError("worktree requires trusted directories and a user-owned root")


def _verify(target: Path, original: os.stat_result) -> None:
    info = target.lstat()
    if (
        not os.path.samestat(info, original)
        or not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise ConfigError("worktree directory identity or permissions changed")


def add(repo: str, project: str, name: str, branch: str) -> Path:
    """Reserve an absent directory, create a branch from HEAD and check the resulting root."""
    if not _NAME.fullmatch(project) or not _NAME.fullmatch(name):
        raise ConfigError("invalid worktree project or agent name")
    if (
        branch == "HEAD"
        or ".." in branch
        or any(not _BRANCH_PART.fullmatch(part) or part.endswith((".", ".lock")) for part in branch.split("/"))
    ):
        raise ConfigError("invalid worktree branch")
    if not repo or repo.startswith("-") or "\0" in repo or ".." in Path(repo).parts:
        raise ConfigError("invalid worktree source path")
    source = Path(repo).absolute()
    agents = account_home() / ".local" / "share" / f"{project}-dev" / "agents"
    target = agents / name
    try:
        if not trust.trusted_directory_chain(source) or source.lstat().st_uid != os.geteuid():
            raise ConfigError("worktree requires a trusted, user-owned main checkout")
        git_info = (source / ".git").lstat()
        if git_info.st_uid != os.geteuid() or not trust.trusted_directory(git_info, allow_sticky_root=False):
            raise ConfigError("worktree requires a trusted, user-owned Git directory")
        head = (source / ".git" / "HEAD").lstat()
        if (
            not stat.S_ISREG(head.st_mode)
            or head.st_uid != os.geteuid()
            or head.st_mode & stat.S_IWOTH
            or (head.st_mode & stat.S_IWGRP and not trust.private_group(head.st_gid))
        ):
            raise ConfigError("worktree requires a trusted, user-owned regular Git HEAD")
        with suppress(FileNotFoundError):
            metadata = (source / ".git" / "worktrees").lstat()
            if metadata.st_uid != os.geteuid() or not trust.trusted_directory(metadata, allow_sticky_root=False):
                raise ConfigError("worktree requires a trusted Git worktrees directory")
        _prepare_agents(agents)
        try:
            target.lstat()
        except FileNotFoundError:
            pass
        else:
            raise ConfigError("worktree destination already exists")
        # safegit builds an argv list, checks repository config and runs the pinned Git without a shell.
        root = safegit.run(source, "rev-parse", "--show-toplevel", timeout=10)
        if root.returncode or root.stdout != os.fsencode(source) + b"\n":
            raise ConfigError("worktree source must be the main checkout root")
        head_check = safegit.run(source, "rev-parse", "--verify", "--quiet", "HEAD^{commit}", timeout=10)
        if head_check.returncode:
            if poolguard.is_unborn_head(str(source)):
                raise ConfigError(
                    "git worktree add requires at least one commit (empty repository with unborn HEAD); "
                    "create an initial commit on main first "
                    "(e.g., git commit --allow-empty -m 'Initial commit') before creating a 0700 worktree"
                )
            raise ConfigError(
                f"git HEAD could not be verified (rev-parse exited {head_check.returncode}); "
                "inspect .git/HEAD and repository integrity before creating a worktree"
            )
        target.mkdir(mode=0o700)
        fd = os.open(target, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            original = os.fstat(fd)
            os.fchmod(fd, stat.S_IRWXU)
            _verify(target, original)
            result = safegit.run(
                source, "worktree", "add", "-b", branch, str(target), "HEAD", timeout=120, private=True
            )
            if result.returncode:
                raise ConfigError(f"git worktree add exited {result.returncode}, inspect the branch and destination")
            _verify(target, original)
        finally:
            os.close(fd)
    except FileExistsError:
        raise ConfigError("worktree path already exists or a parent is unavailable") from None
    except OSError as exc:
        raise ConfigError(f"cannot prepare or verify worktree ({type(exc).__name__})") from None
    return target
