# SPDX-License-Identifier: Apache-2.0
"""Run git on a directory that may be an untrusted checkout (#1024).

A repository's own config can make git start a program: `core.fsmonitor` runs on `status`, `diff`, `add` and more,
hooks run on `commit`, `merge`, `push` and `worktree add`, `core.sshCommand`, `remote.<n>.uploadpack` and a credential
helper run on network calls, a `filter`, `textconv` or merge driver runs on files, a pager runs on output,
`protocol.ext` runs a command for a URL. Other agent tools had advisories where git ran inside such a checkout. Every
caller that runs git on a fork head, an agent worktree or a review export goes through here:

- the command line carries `-c` overrides that beat the repository's config (command scope wins over every file): a
  fixed list for the keys that name a program (OVERRIDES), plus one override for every program-naming key the
  repository's own config actually sets under a name of its own (filters, diff and merge drivers, remote commands,
  url-scoped credential helpers, pagers; see `_repo_settings`);
- a setting the caller legitimately needs from the user (ssh command, credential helpers, gpg program) is read from the
  user's own global config and passed explicitly (`user_config=True`), never from the repository's config;
- git is one absolute path, resolved once from a short list of system directories (never the caller's PATH, never the
  current directory), and the child's PATH is that same list;
- the environment is built, not inherited: every `GIT_*` variable is dropped except the author and committer
  identity, the system config and system attributes are off, the user's global config is never loaded by the
  child (a checkout's .gitattributes could pick a filter or driver defined there); what the caller needs from it is
  extracted and passed as `-c`, an ssh command and a terminal prompt are pinned, lazy fetch is off;
- the child starts in `/` and the folder is passed as an absolute `-C`, so nothing in the caller's working directory
  (a `.env`, a planted file) is read by the child, and this module reads no file but through git;
- every call has a timeout, and a start failure or a timeout is one `GitUnavailable` error;
- `ensure_inert_config` runs the allowlist of `gitconfig.py` over the repository's own config and submodules before
  every git command except init, clone and version.

Limits: a program named by a key this module does not know is stopped by `ensure_inert_config` on the guarded calls;
`pager.<cmd>` is neutralised but cannot be shown to fire (output is a pipe). Nothing here
makes it safe to run the repository's own code afterwards.
"""

from __future__ import annotations

import functools
import logging
import os
import re
import stat
import subprocess
from collections.abc import Iterable, Mapping

from safo import gitconfig
from safo.errors import SafoError

_LOG = logging.getLogger(__name__)
TRUSTED_DIRS: tuple[str, ...] = ("/usr/local/bin", "/usr/bin", "/bin")
DEFAULT_TIMEOUT = 30.0
# Command-scope settings. An empty value resets the key (`core.fsmonitor=` is no monitor, `credential.helper=` clears
# the helper list). The first four are the ones named in the brief for #1024 and stay first.
OVERRIDES: tuple[str, ...] = (
    "core.fsmonitor=",
    "core.hooksPath=/dev/null",
    "core.pager=cat",
    "protocol.ext.allow=never",
    "core.sshCommand=ssh",
    "core.askPass=",
    "core.editor=true",
    "core.alternateRefsCommand=",
    "core.attributesFile=/dev/null",
    "sequence.editor=true",
    "credential.helper=",
    "commit.gpgSign=false",
    "tag.gpgSign=false",
    "push.gpgSign=false",
    "gpg.program=gpg",
    "gpg.ssh.program=ssh-keygen",
    "gpg.x509.program=gpgsm",
    "diff.external=",
    "uploadpack.packObjectsHook=",
    "interactive.diffFilter=cat",  # `add -p` pipes the diff through this program; `cat` is the neutral filter
)
# Repository-set keys by (section, name), any subsection, and the harmless value to put over them.
NEUTRAL: dict[tuple[str, str], str] = {
    ("remote", "uploadpack"): "git-upload-pack",
    ("remote", "receivepack"): "git-receive-pack",
    ("remote", "vcs"): "",
    ("remote", "proxy"): "",
    ("filter", "clean"): "cat",
    ("filter", "smudge"): "cat",
    ("filter", "process"): "",
    ("filter", "required"): "false",
    ("diff", "textconv"): "cat",
    ("diff", "command"): "",
    ("merge", "driver"): "",
    ("credential", "helper"): "",
    ("trailer", "command"): "",
    ("pager", ""): "false",
}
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
KEEP_VARS = frozenset({"HOME", "XDG_CONFIG_HOME", "LANG", "LC_ALL", "TZ", "SSH_AUTH_SOCK"})
_REPOSITORY_SCOPES = frozenset({"local", "worktree", "submodule"})


class GitUnavailable(SafoError):
    """git could not be found in a trusted directory, could not start, or ran out of time (`timed_out`)."""

    def __init__(self, message: str, *, timed_out: bool = False):
        super().__init__(message)
        self.timed_out = timed_out


def _trusted_uids() -> tuple[int, ...]:
    return (0, os.geteuid())


def _links_ok(path: str) -> bool:
    """Every symbolic link on the way to `path` (each component, checked without following) is owned by root or the
    caller: a link someone else made could point anywhere."""
    prefix = "/"
    for part in path.split("/"):
        if not part:
            continue
        prefix = os.path.join(prefix, part)
        info = os.lstat(prefix)
        if stat.S_ISLNK(info.st_mode) and info.st_uid not in _trusted_uids():
            return False
    return True


def _parents_ok(path: str, below: str | None = None) -> bool:
    """Every directory above `path` (up to the root, or up to but not including `below`) is owned by root or the
    caller and is not writable by group or others, so nobody else can swap the file or a link in it."""
    folder = os.path.dirname(path)
    while True:
        if folder == below:
            return True
        info = os.stat(folder)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid not in _trusted_uids():
            return False
        if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return False
        parent = os.path.dirname(folder)
        if parent == folder:
            return True
        folder = parent


def _acceptable(path: str, below: str | None = None) -> bool:
    """`path` is an absolute, executable, regular file once links are resolved, owned by root or the caller and not
    writable by others, reached through links and directories that only root or the caller control (`below` stops
    the directory walk early; tests use it)."""
    try:
        if not os.path.isabs(path) or not _links_ok(path):
            return False
        real = os.path.realpath(path, strict=True)
        if not (_parents_ok(path, below) and _parents_ok(real, below) and _links_ok(real)):
            return False
        info = os.stat(real)
        owner_ok = info.st_uid in _trusted_uids()
        unwritable = not info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        return stat.S_ISREG(info.st_mode) and owner_ok and unwritable and os.access(real, os.X_OK)
    except (OSError, ValueError):
        return False


@functools.lru_cache(maxsize=1)
def git_path() -> str:
    """The absolute path of git, resolved once from TRUSTED_DIRS; a file others can write is not accepted."""
    for folder in TRUSTED_DIRS:
        candidate = os.path.join(folder, "git")
        if os.path.isabs(candidate) and _acceptable(candidate):
            return candidate
    raise GitUnavailable("git was not found in a trusted directory")


UNGUARDED_COMMANDS = frozenset({("init",), ("clone",), ("--version",), ("version",)})


def hardened_env(
    base: Mapping[str, str] | None = None, *, user_config: bool = False, keep: Iterable[str] = ()
) -> dict[str, str]:
    """The child's environment, built from `base` (default: the process environment) by keeping a short list plus the
    names in `keep` (a token a credential helper needs, for example)."""
    source = os.environ if base is None else base
    allowed = KEEP_VARS | KEEP_GIT_VARS | frozenset(keep)
    env = {k: v for k, v in source.items() if k in allowed}
    env["PATH"] = os.pathsep.join(TRUSTED_DIRS)
    env.setdefault("LC_ALL", "C")
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_ATTR_NOSYSTEM"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_OPTIONAL_LOCKS"] = "0"
    env["GIT_NO_LAZY_FETCH"] = "1"  # a missing object in a partial clone must not start a fetch
    env["GIT_SSH_COMMAND"] = "ssh"  # beats core.sshCommand; `run` puts the user's own there for user_config
    env["GIT_PROXY_COMMAND"] = (
        ""  # core.gitProxy is first-wins, so the repository's would beat a -c; the variable beats it
    )
    if not user_config:
        env["GIT_CONFIG_GLOBAL"] = os.devnull
    return env


def _flags(settings: Iterable[str]) -> list[str]:
    return [word for setting in settings for word in ("-c", setting)]


def override_flags() -> list[str]:
    """The fixed `-c` pairs alone."""
    return _flags(OVERRIDES)


def argv(*args: str, git: str | None = None, settings: Iterable[str] | None = None) -> list[str]:
    """The full command line: the pinned git, the overrides, then `args`."""
    return [git or git_path(), *_flags(OVERRIDES if settings is None else settings), *args]


def _quiet(git: str, env: Mapping[str, str], args: list[str], timeout: float) -> str | None:
    """stdout of one read-only git call started in `/`; None on any failure."""
    try:
        done = subprocess.run(  # noqa: S603 - pinned absolute git, fixed arguments, no shell, bounded time
            [git, *args],
            cwd="/",
            env=dict(env),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="surrogateescape",
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout if done.returncode == 0 else None


@functools.lru_cache(maxsize=8)
def _user_settings(home: str, xdg: str = "") -> tuple[str | None, tuple[str, ...], str | None, tuple[str, ...]]:
    """The user's own ssh command, credential helpers, gpg program and commit identity from the global config only
    (`~/.gitconfig` under `home`, `git/config` under `xdg`); the cache is keyed on both locations."""
    source = {"HOME": home, **({"XDG_CONFIG_HOME": xdg} if xdg else {})}
    env = hardened_env(source, user_config=True)
    listing = _quiet(git_path(), env, ["config", "--global", "--list", "-z"], DEFAULT_TIMEOUT) or ""
    ssh: str | None = None
    gpg: str | None = None
    helpers: list[str] = []
    identity: dict[str, str] = {}
    for record in listing.split("\0"):
        key, _, value = record.partition("\n")
        low = key.lower()
        if low == "core.sshcommand":
            ssh = value
        elif low == "credential.helper" and value:
            helpers.append(value)
        elif low == "gpg.program" and value:
            gpg = value
        elif low in ("user.name", "user.email"):
            identity[low] = value
    return ssh, tuple(helpers), gpg, tuple(f"{k}={v}" for k, v in identity.items())


def _forms(path: str) -> set[str]:
    """The lexical absolute form (`..` folded, no links followed) and the resolved form of a path."""
    return {os.path.normpath(os.path.abspath(path)), os.path.realpath(path)}


def _inside(path: str, folder: str, *, around: bool) -> bool:
    """The checkout, or under it, by EITHER the lexical or the resolved form of `path` (a link inside the checkout
    that points out today could be swapped for one that points in); with `around`, also a folder that holds it."""
    for here in _forms(path):
        for root in _forms(folder):
            if here == root or here.startswith(root + os.sep) or (around and root.startswith(here + os.sep)):
                return True
    return False


def _location_ok(name: str, value: str, folder: str | None, files: tuple[str, ...], *, around: bool) -> str | None:
    """A config location named in the environment: absolute, and neither it nor the config files that would be read
    from it are, or resolve into, the checkout (whose contents the repository controls). Returns the RESOLVED path to
    use from here on, so a later swap of the original path changes nothing; None means it is ignored."""
    paths = [(value, around), *((os.path.join(value, f), False) for f in files)]
    if not os.path.isabs(value):
        reason = "is not an absolute path"
    elif folder is not None and any(_inside(path, folder, around=wide) for path, wide in paths):
        reason = "is, or resolves into, the checkout"
    else:
        return os.path.realpath(value)
    _LOG.warning("safegit: %s %s; it is ignored and the user's default config location is used", name, reason)
    return None


def trusted_base(base: Mapping[str, str], folder: str | os.PathLike[str] | None = None) -> dict[str, str]:
    """`base` without a `HOME` or `XDG_CONFIG_HOME` that the repository could control: such a value is dropped, so a
    config read of the user's global config never lands in the checkout. With no `folder`, only a relative path is
    refused."""
    where = None if folder is None else os.path.abspath(os.fspath(folder))
    result = dict(base)
    xdg = result.get("XDG_CONFIG_HOME", "")
    if xdg:
        checked = _location_ok("XDG_CONFIG_HOME", xdg, where, ("git/config",), around=True)
        if checked is None:
            del result["XDG_CONFIG_HOME"]
        else:
            result["XDG_CONFIG_HOME"] = checked
    home = result.get("HOME", "")
    if home:
        checked = _location_ok("HOME", home, where, (".gitconfig", ".config/git/config"), around=False)
        if checked is None:
            del result["HOME"]
        else:
            result["HOME"] = checked
    return result


# One program word (a bare name, found through the scrubbed PATH, or an absolute path), then arguments of plain
# characters separated by single spaces. No quote, `;`, `&`, `|`, `$`, backtick, `<`, `>`, parenthesis, backslash,
# `!`, `~`, tab or newline can appear, so the value cannot carry shell syntax.
_PLAIN = r"[A-Za-z0-9_.,:=@%+/-]"
_PROGRAM_SHAPE = re.compile(rf"(?:[A-Za-z0-9_+][A-Za-z0-9_.+-]*|/{_PLAIN}*)(?: {_PLAIN}+)*")


def _program_ok(name: str, value: str, folder: str | None) -> None:
    """A program the user's global config names (ssh command, credential helper, gpg program) is accepted only when
    the whole value has the plain shape above and every path in it (the program, and any argument or `key=value`
    argument that contains a slash) is absolute and outside the checkout, by its lexical and its resolved form.
    Anything else, such as `./payload`, `ssh; ./payload` or a path inside the checkout, would run checkout code."""
    refused = GitUnavailable(
        f"the user's global {name} is not a plain program and arguments, or names a path in or relative to the "
        "checkout; nothing was run"
    )
    if _PROGRAM_SHAPE.fullmatch(value) is None:
        raise refused
    for token in value.split(" "):
        if "/" not in token:
            continue
        path = token.partition("=")[2] if "=" in token else token
        if not os.path.isabs(path) or (folder is not None and _inside(path, folder, around=False)):
            raise refused


def _settings_for(
    user_config: bool, env: Mapping[str, str], folder: str | os.PathLike[str] | None = None
) -> tuple[list[str], str]:
    """The fixed overrides, with the user's own values in place of the stock ones, and the ssh command to pin. The
    global config itself is never loaded by the child: only these extracted values reach it."""
    if not user_config:
        return list(OVERRIDES), "ssh"
    where = None if folder is None else os.path.abspath(os.fspath(folder))
    safe = trusted_base(env, where)
    ssh, helpers, gpg, identity = _user_settings(safe.get("HOME", ""), safe.get("XDG_CONFIG_HOME", ""))
    if ssh:
        _program_ok("core.sshCommand", ssh, where)
    for helper in helpers:
        _program_ok("credential.helper", helper, where)
    if gpg:
        _program_ok("gpg.program", gpg, where)
    settings: list[str] = list(identity)
    for item in OVERRIDES:
        if item.startswith("core.sshCommand="):
            settings.append(f"core.sshCommand={ssh or 'ssh'}")
        elif item.startswith("gpg.program=") and gpg:
            settings.append(f"gpg.program={gpg}")
        else:
            settings.append(item)
            if item == "credential.helper=":
                settings += [f"credential.helper={h}" for h in helpers]
    return settings, ssh or "ssh"


def neutral_setting(key: str) -> str | None:
    """`key=value` that neutralises a repository-set key which names a program, or None for any other key."""
    if any(ch in key for ch in "=\n\0"):
        return None
    section, _, rest = key.partition(".")
    section = section.lower()
    if section == "pager":
        return f"{key}={NEUTRAL[('pager', '')]}" if rest else None
    subsection, dot, name = rest.rpartition(".")
    value = NEUTRAL.get((section, name.lower())) if dot and subsection else None
    return None if value is None else f"{key}={value}"


def _repo_settings(folder: str, git: str, env: Mapping[str, str]) -> list[str]:
    """An override for every program-naming key the repository's own config sets under a name of its own. Reading the
    config starts nothing; an unreadable or malformed listing is refused."""
    listing = _quiet(
        git,
        {**env, "GIT_CONFIG_GLOBAL": os.devnull},
        [*_flags(OVERRIDES), "-C", folder, "config", "--list", "--show-scope", "-z"],
        DEFAULT_TIMEOUT,
    )
    if listing is None:
        raise GitUnavailable("git could not enumerate repository config")
    tokens = listing.split("\0")
    if tokens[-1] != "":
        raise GitUnavailable("git returned a malformed repository config listing")
    tokens.pop()
    if len(tokens) % 2:
        raise GitUnavailable("git returned a malformed repository config listing")
    found: list[str] = []
    for scope, record in zip(tokens[0::2], tokens[1::2], strict=True):
        if scope not in gitconfig.CONFIG_SCOPES or "\n" not in record:
            raise GitUnavailable("git returned a malformed repository config listing")
        key = record.partition("\n")[0]
        if not key or any(ch in key for ch in "=\n\0"):
            raise GitUnavailable("git returned a malformed repository config key")
        if scope in _REPOSITORY_SCOPES:
            setting = neutral_setting(key)
            if setting and setting not in found:
                found.append(setting)
    return found


def _transport_args(args: tuple[str, ...], found: list[str]) -> list[str]:
    """`remote.<n>.uploadpack` and `receivepack` are first-wins, so a `-c` cannot beat the repository's value; the
    command-line option does. Other commands that would contact a remote are refused when either key is set."""
    up = any(f.startswith("remote.") and f.endswith(".uploadpack=git-upload-pack") for f in found)
    rp = any(f.startswith("remote.") and f.endswith(".receivepack=git-receive-pack") for f in found)
    if not (up or rp):
        return list(args)
    at = 0
    while args[at : at + 1] == ("-c",):  # leading `-c key=value` pairs come before the subcommand
        at += 2
    lead, head, rest = list(args[:at]), args[at : at + 1], list(args[at + 1 :])
    if up and head in (("ls-remote",), ("fetch",), ("pull",)):
        return [*lead, *head, "--upload-pack=git-upload-pack", *rest]
    if rp and head == ("push",):
        return [*lead, *head, "--receive-pack=git-receive-pack", *rest]
    if head in (("remote",), ("submodule",), ("clone",), ("maintenance",)):
        raise GitUnavailable(
            f"git {head[0]} was refused: the repository config names its own upload-pack or receive-pack"
        )
    return list(args)


def prepare(
    folder: str | os.PathLike[str],
    *args: str,
    base: Mapping[str, str],
    git: str | None = None,
    user_config: bool = False,
    extra_env: Mapping[str, str] | None = None,
    keep: Iterable[str] = (),
) -> tuple[list[str], dict[str, str]]:
    """The command line and environment for `git -C folder *args` with every protection above. `git` is the binary to
    run when the caller has its own trusted one; the config reads here always use the pinned one."""
    where = os.path.abspath(os.fspath(folder))
    # the global config stays off; `_settings_for` passes what is needed; a HOME or XDG_CONFIG_HOME that points into
    # the checkout is dropped first
    environment = hardened_env(trusted_base(base, where), keep=keep)
    settings, ssh = _settings_for(user_config, environment, where)
    environment["GIT_SSH_COMMAND"] = ssh
    environment.update(extra_env or {})
    at = 0
    while args[at : at + 1] == ("-c",):
        at += 2
    command = args[at : at + 1]
    # Every command judges the repository's config first; only these never read an existing repository's config.
    if command not in UNGUARDED_COMMANDS:
        try:
            ensure_inert_config(where, git=git or git_path(), user_config=user_config, base=base)
        except gitconfig.GitConfigRefused as error:
            raise GitUnavailable(str(error)) from None
    found = _repo_settings(where, git_path(), environment)
    if command == ("push",):
        settings.append("protocol.file.allow=never")
    return argv(
        "-C", where, *_transport_args(args, found), git=git or git_path(), settings=[*settings, *found]
    ), environment


def run(
    folder: str | os.PathLike[str],
    *args: str,
    timeout: float = DEFAULT_TIMEOUT,
    env: Mapping[str, str] | None = None,
    user_config: bool = False,
    text: bool = False,
    extra_env: Mapping[str, str] | None = None,
    keep: Iterable[str] = (),
    input: bytes | str | None = None,
) -> subprocess.CompletedProcess[str] | subprocess.CompletedProcess[bytes]:
    """`git -C folder *args` with every protection above. `env` adds to the process environment before the
    filter; `extra_env` is set after it, for settings the caller names itself. A non-zero exit is returned, not raised;
    a start failure or a timeout raises."""
    command, environment = prepare(
        folder,
        *args,
        base={**os.environ, **(env or {})},
        user_config=user_config,
        extra_env=extra_env,
        keep=keep,
    )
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


def ensure_inert_config(
    folder: str | os.PathLike[str],
    *,
    git: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    user_config: bool = False,
    base: Mapping[str, str] | None = None,
) -> None:
    """Refuse (gitconfig.GitConfigRefused) a repository whose own config, or a submodule's, has a key that is not on
    the allowlist of inert keys. The user's global config is not read, so only what the repository controls is judged.
    Local paths are accepted only when the owner's global config names them."""
    path = git or git_path()
    env = hardened_env()
    skip = {(k.lower(), v) for k, _, v in (s.partition("=") for s in OVERRIDES)}

    def listing(where: str, *args: str, errors: str = "strict") -> str:
        out = _quiet(path, env, [*_flags(OVERRIDES), "-C", where, *args], timeout)
        if out is None:
            raise gitconfig.GitConfigRefused("git could not read the repository config; nothing was run")
        return out

    owner_paths: set[str] = set()
    if user_config:
        global_env = hardened_env(trusted_base(os.environ if base is None else base, folder), user_config=True)
        global_listing = _quiet(path, global_env, ["config", "--global", "--list", "-z"], timeout)
        for record in (global_listing or "").split("\0"):
            key, sep, value = record.partition("\n")
            if sep and value.startswith("/") and (key.endswith(".url") or key.endswith(".pushurl")):
                owner_paths.add(value)
            if sep and key.startswith("url./") and key.endswith(".insteadof"):
                owner_paths.add(key[4:-10])
    gitconfig.check_repo_config(listing, os.path.abspath(os.fspath(folder)), skip, owner_local_paths=owner_paths)
