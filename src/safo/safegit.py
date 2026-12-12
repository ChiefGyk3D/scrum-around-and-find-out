# SPDX-License-Identifier: Apache-2.0
"""Run git on a directory that may be an untrusted checkout (#1024).

A repository's own config can make git start a program: `core.fsmonitor` runs on `status`, `diff`, `add` and more,
hooks run on `commit`, `merge`, `push` and `worktree add`, a pager runs on output, `protocol.ext` runs a command for a
URL. Other agent tools had advisories where git ran inside such a checkout. Every caller that runs git on a fork
head, an agent worktree or a review export goes through here:

- the command line carries `-c` overrides that beat the repository's config (command scope wins over every file);
- git is one absolute path, resolved once from a short list of system directories (never the caller's PATH, never the
  current directory), and the child's PATH is that same list;
- the environment is built, not inherited: every `GIT_*` variable is dropped except the author and committer
  identity, the system config is off, the user's global config is off unless the caller asks for it (a commit or a
  push needs the user's identity and credential helper; the repository still cannot reach them), and a terminal prompt
  is off;
- the child starts in `/` and the folder is passed as an absolute `-C`, so nothing in the caller's working directory
  (a `.env`, a planted file) is read by the child, and this module reads no file but git itself;
- every call has a timeout, and a start failure or a timeout is one `GitUnavailable` error.

Limits: command-scope overrides do not cover a merge or diff driver or a `filter` named in the repository's config and
chosen by a `.gitattributes` file; `gitconfig.py` (an allowlist of the whole config) covers that for the callers that
need it. Nothing here makes it safe to run the repository's own code afterwards.
"""

from __future__ import annotations

import functools
import os
import stat
import subprocess
from collections.abc import Mapping

from safo.errors import SafoError

TRUSTED_DIRS: tuple[str, ...] = ("/usr/local/bin", "/usr/bin", "/bin")
DEFAULT_TIMEOUT = 30.0
# Command-scope settings. `core.fsmonitor=` is the empty value, which git reads as no monitor.
OVERRIDES: tuple[str, ...] = (
    "core.fsmonitor=",
    "core.hooksPath=/dev/null",
    "core.pager=cat",
    "protocol.ext.allow=never",
)
# The only GIT_* variables kept from the caller: who the commit is by.
KEEP_GIT_VARS = frozenset(
    {
        "GIT_AUTHOR_NAME",
        "GIT_AUTHOR_EMAIL",
        "GIT_AUTHOR_DATE",
        "GIT_COMMITTER_NAME",
        "GIT_COMMITTER_EMAIL",
        "GIT_COMMITTER_DATE",
    }
)
# Other variables that git needs from the caller and that choose nothing about what runs.
KEEP_VARS = frozenset({"HOME", "LANG", "LC_ALL", "TZ", "SSH_AUTH_SOCK"})


class GitUnavailable(SafoError):
    """git could not be found in a trusted directory, could not start, or ran out of time (`timed_out`)."""

    def __init__(self, message: str, *, timed_out: bool = False):
        super().__init__(message)
        self.timed_out = timed_out


def _acceptable(path: str) -> bool:
    try:
        info = os.stat(path)
    except OSError:
        return False
    owner_ok = info.st_uid in (0, os.geteuid())
    unwritable = not info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
    return stat.S_ISREG(info.st_mode) and owner_ok and unwritable and os.access(path, os.X_OK)


@functools.lru_cache(maxsize=1)
def git_path() -> str:
    """The absolute path of git, resolved once from TRUSTED_DIRS; a file others can write is not accepted."""
    for folder in TRUSTED_DIRS:
        candidate = os.path.join(folder, "git")
        if os.path.isabs(candidate) and _acceptable(candidate):
            return candidate
    raise GitUnavailable("git was not found in a trusted directory")


def hardened_env(base: Mapping[str, str] | None = None, *, user_config: bool = False) -> dict[str, str]:
    """The child's environment, built from `base` (default: the process environment) by keeping a short list."""
    source = os.environ if base is None else base
    env = {k: v for k, v in source.items() if k in KEEP_VARS or k in KEEP_GIT_VARS}
    env["PATH"] = os.pathsep.join(TRUSTED_DIRS)
    env.setdefault("LC_ALL", "C")
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_OPTIONAL_LOCKS"] = "0"
    if not user_config:
        env["GIT_CONFIG_GLOBAL"] = os.devnull
    return env


def override_flags() -> list[str]:
    """The `-c` pairs alone, for a caller that keeps its own trusted git path and environment."""
    return [word for setting in OVERRIDES for word in ("-c", setting)]


def argv(*args: str, git: str | None = None) -> list[str]:
    """The full command line: the pinned git, the overrides, then `args`."""
    return [git or git_path(), *override_flags(), *args]


def run(
    folder: str | os.PathLike[str],
    *args: str,
    timeout: float = DEFAULT_TIMEOUT,
    env: Mapping[str, str] | None = None,
    user_config: bool = False,
    text: bool = False,
    extra_env: Mapping[str, str] | None = None,
    input: bytes | str | None = None,
) -> subprocess.CompletedProcess[str] | subprocess.CompletedProcess[bytes]:
    """`git -C folder *args` with every protection above. `env` adds to the process environment before the
    filter; `extra_env` is set after it, for settings the caller names itself. A non-zero exit is returned, not raised;
    a start failure or a timeout raises."""
    base = {**os.environ, **(env or {})}
    environment = hardened_env(base, user_config=user_config)
    environment.update(extra_env or {})
    command = argv("-C", os.path.abspath(os.fspath(folder)), *args)
    try:
        return subprocess.run(  # noqa: S603 - pinned absolute git, fixed overrides, no shell, bounded time
            command,
            cwd="/",
            env=environment,
            stdin=subprocess.DEVNULL if input is None else None,
            input=input,
            capture_output=True,
            text=text,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise GitUnavailable(f"git {args[0] if args else ''} timed out after {timeout:g}s", timed_out=True) from None
    except OSError as error:
        raise GitUnavailable(f"git could not be started ({type(error).__name__})") from None
