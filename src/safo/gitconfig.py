# SPDX-License-Identifier: Apache-2.0
"""The git config ALLOWLIST shared by safo-codex-run and safo-digest.

A repository's own config can make git start a program (a filter, a textconv, an alias, an include, a helper, a proxy,
an upload-pack command, a submodule's own config). Instead of a list of bad keys that someone has to keep complete, the
config is read with `git config --list --show-scope -z` and EVERY key must be on a short list of inert ones, with the
values that move trust or traffic held to exact shapes; a key nobody thought of is refused (fail closed). The same
check runs in every submodule, because a submodule keeps its own config.

The callers run git themselves (their own binary, environment and hardening) and pass `run(folder, *args, errors=...)`,
a function that returns git's stdout for `git -C folder *args` and raises on any failure. This module never starts a
process. The settings a wrapper forces at command scope are passed in as `skip`, the exact (key, value) pairs the
listing may show for them; nothing else in command scope is skipped.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Container

from safo import output
from safo.errors import SafoError

Runner = Callable[..., str]

CONFIG_SCOPES = frozenset({"system", "global", "local", "worktree", "command", "submodule"})
# Keys are compared in lower case.
INERT_CONFIG_KEYS = frozenset(
    {
        "core.repositoryformatversion",
        "core.filemode",
        "core.bare",
        "core.logallrefupdates",
        "core.ignorecase",
        "core.precomposeunicode",
        "core.symlinks",
        "core.autocrlf",
        "core.safecrlf",
        "core.eol",
        "extensions.worktreeconfig",
        "extensions.objectformat",
        "user.name",
        "user.email",
        "init.defaultbranch",
        "pull.rebase",
        "fetch.prune",
        "submodule.active",
    }
)
# Section -> names allowed under any subsection (remote.<name>.url). A subsection may hold dots.
INERT_SUBSECTION_NAMES = {
    "remote": frozenset({"url", "pushurl", "fetch", "tagopt", "prune"}),
    "branch": frozenset({"remote", "merge", "rebase", "description", "pushremote", "vscode-merge-base"}),
    "submodule": frozenset({"url", "active"}),
}

URL_FORMS = (
    re.compile(r"^https://[\w.-]+(:\d+)?(/[\w.~%+@:/-]*)?$"),
    re.compile(r"^ssh://([\w.-]+@)?[\w.-]+(:\d+)?/[\w.~%+/-]*$"),
    re.compile(r"^[\w.-]+@[\w.-]+:(?!-)[\w.~/-]+$"),  # scp-like user@host:path
)
REFSPEC_FORM = re.compile(r"^\+?refs/[\w./*-]+:refs/[\w./*-]+$")
REF_FORM = re.compile(r"^refs/[\w./-]+$")
NAME_FORM = re.compile(r"^[\w./-]+$")

MIN_GIT_VERSION = (2, 32)  # `config --list --show-scope -z` (2.26), GIT_CONFIG_COUNT (2.31), GIT_CONFIG_GLOBAL (2.32)
MAX_SUBMODULE_DEPTH = 4


class GitConfigRefused(SafoError):
    """The repository's config is not acceptable; the message names why (no value is echoed beyond a short key)."""


def base_git_env(home: str) -> dict[str, str]:
    """The git settings in the environment that every caller forces: no system or global config, no attributes from
    the system, no terminal prompt, and no lazy fetch from a promisor remote."""
    return {
        "HOME": home,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_NO_LAZY_FETCH": "1",
    }


def config_key_is_inert(key: str) -> bool:
    key = key.lower()
    if key in INERT_CONFIG_KEYS:
        return True
    section, _, rest = key.partition(".")
    subsection, dot, name = rest.rpartition(".")
    return bool(dot and subsection and name in INERT_SUBSECTION_NAMES.get(section, ()))


def config_value_is_inert(key: str, value: str, owner_local_paths: Container[str] = ()) -> bool:
    """A value must not carry a control byte or newline, name a helper (`::`) or look like an option (leading `-`,
    except the two tag options), and the subsection keys that move trust or traffic must have their exact shape.
    Local paths are accepted only when the owner's global config names that exact path."""
    key = key.lower()
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value) or "::" in value or ".." in value.split("/"):
        return False
    section, _, rest = key.partition(".")
    name = rest.rpartition(".")[2] if "." in rest else rest
    subsectioned = "." in rest
    if section in INERT_SUBSECTION_NAMES and subsectioned:
        if name in {"url", "pushurl"}:
            return any(form.fullmatch(value) for form in URL_FORMS) or (
                value.startswith("/") and value in owner_local_paths
            )
        if name == "fetch":
            return bool(REFSPEC_FORM.match(value))
        if name == "tagopt":
            return value in {"--tags", "--no-tags"}
        if name in {"prune", "active"}:
            return value in {"true", "false"}
        if name == "rebase":
            return value in {"true", "false", "merges", "interactive"}
        if name == "merge":
            return bool(REF_FORM.match(value))
        if name in {"remote", "pushremote", "vscode-merge-base"}:
            return bool(NAME_FORM.match(value)) and not value.startswith("-")
    return not value.startswith("-")


def check_git_version(version_output: str, minimum: tuple[int, int] = MIN_GIT_VERSION) -> None:
    """Fail closed unless git reports a version that has the config listing form and the environment config settings
    the callers rely on."""
    found = re.match(r"^git version (\d+)\.(\d+)", version_output)
    if not found or (int(found.group(1)), int(found.group(2))) < minimum:
        needed = ".".join(str(n) for n in minimum)
        raise GitConfigRefused(f"git is missing or older than {needed}; nothing was run")


def check_config_keys(
    run: Runner,
    folder: str,
    skip: Container[tuple[str, str]],
    submodule: bool = False,
    owner_local_paths: Container[str] = (),
) -> None:
    """Git prints `scope NUL key [NEWLINE value] NUL` per setting. Anything that does not fit that shape is refused, and
    only the (key, value) pairs in `skip`, in command scope, are passed over."""
    listing = run(folder, "config", "--list", "--show-scope", "-z")
    tokens = listing.split("\0")
    if tokens and tokens[-1] == "":
        tokens.pop()
    if not tokens or len(tokens) % 2:
        raise GitConfigRefused("the repository config listing is not in the expected form; nothing was run")
    urls: dict[str, dict[str, list[str]]] = {}  # remote name -> {"url": [...], "pushurl": [...]}
    for scope, record in zip(tokens[0::2], tokens[1::2], strict=True):
        key, _, value = record.partition("\n")
        key = key.lower()
        if scope not in CONFIG_SCOPES or not key:
            raise GitConfigRefused("the repository config listing is not in the expected form; nothing was run")
        if scope == "command" and (key, value) in skip:
            continue
        head, _, tail = key.partition(".")
        remote_name, _, field = tail.rpartition(".")
        if head == "remote" and remote_name and field in {"url", "pushurl"}:
            urls.setdefault(remote_name, {"url": [], "pushurl": []})[field].append(value)
        if submodule and key == "core.worktree":
            # git writes a relative path from the submodule's git directory to its working folder. Resolve it the way
            # git does and require it to be exactly that folder; anything else moves the worktree somewhere unchecked.
            gitdir = run(folder, "rev-parse", "--absolute-git-dir").strip()
            if value and os.path.realpath(os.path.join(gitdir, value)) == os.path.realpath(folder):
                continue
            raise GitConfigRefused(
                "a submodule's core.worktree does not name the submodule's own folder; nothing was run"
            )
        if not config_key_is_inert(key):
            raise GitConfigRefused(
                f"the repository config sets {output.line(key[:60])}, which is not on the list of inert settings; "
                "nothing was run"
            )
        if not config_value_is_inert(key, value, owner_local_paths):
            raise GitConfigRefused(
                f"the repository config sets {output.line(key[:60])} to a value that is not an accepted form; "
                "nothing was run"
            )
    for name, found in urls.items():
        check_remote_targets(name, found["url"], found["pushurl"])


_HOST_SPLIT = re.compile(r"((?:[A-Za-z][A-Za-z0-9+.-]*://)?(?:[^@/\s]*@)?)(\[[^\]]*\]|[^:/\s]+)(.*)", re.DOTALL)


def url_target(value: str) -> str:
    """The url as one comparable string: whitespace trimmed, then at most ONE trailing `/` and then at most one `.git`,
    and the host (only) lower-cased. Nothing else is normalized: scp-like `host:o/r` is never equated with
    `ssh://host/o/r` (git sends `o/r`, relative to the home, for one and `/o/r` for the other), the user part is part
    of the identity, a trailing-dot host or a port is a different target, and a local path is its own value."""
    trimmed = value.strip().removesuffix("/").removesuffix(".git")
    found = _HOST_SPLIT.fullmatch(trimmed)
    if found is None:
        return trimmed
    return found.group(1) + found.group(2).lower() + found.group(3)


def check_remote_targets(name: str, urls: list[str], pushurls: list[str]) -> None:
    """A remote has one url; its pushurl is absent or is the same string as that url (`url_target`), so a branch can
    only be pushed where the validated url says. A second url, a second pushurl, a pushurl with no url, or
    another string is refused. (`url.<base>.insteadOf` and `pushInsteadOf` are not on the inert list
    at all, so they are refused as unknown keys before this point.)"""
    label = output.line(name[:60])
    if len(urls) > 1:
        raise GitConfigRefused(f"the repository config gives remote {label} more than one url; nothing was run")
    if len(pushurls) > 1:
        raise GitConfigRefused(f"the repository config gives remote {label} more than one pushurl; nothing was run")
    if pushurls and (not urls or url_target(pushurls[0]) != url_target(urls[0])):
        raise GitConfigRefused(
            f"the repository config gives remote {label} a pushurl that is not the same url as its own "
            "(only a trailing slash, `.git` or the case of the host may differ); nothing was run"
        )


def submodule_folders(run: Runner, folder: str) -> list[str]:
    """The folders of the gitlinks (mode 160000) in the index of `folder`. Listing the index runs nothing."""
    raw = run(folder, "ls-files", "--stage", "-z", errors="surrogateescape")
    found: list[str] = []
    for entry in raw.split("\0"):
        meta, _, name = entry.partition("\t")
        if meta.startswith("160000 ") and name:
            try:
                round_trip = os.fsdecode(os.fsencode(name)) == name
            except UnicodeError:
                round_trip = False
            if not round_trip:
                raise GitConfigRefused("a submodule path does not round trip through the filesystem; nothing was run")
            found.append(os.path.join(folder, name))
    return found


def check_repo_config(
    run: Runner,
    root: str,
    skip: Container[tuple[str, str]],
    depth: int = 0,
    max_depth: int = MAX_SUBMODULE_DEPTH,
    submodules: Callable[[str], list[str]] | None = None,
    owner_local_paths: Container[str] = (),
) -> None:
    """Refuse a repository whose own config has any key that is not known to be inert. The same check runs on every
    submodule, nested ones too, because a submodule keeps its own config. Listing config runs nothing."""
    find = submodules or (lambda folder: submodule_folders(run, folder))
    check_config_keys(run, root, skip, submodule=depth > 0, owner_local_paths=owner_local_paths)
    if depth >= max_depth:
        if find(root):
            raise GitConfigRefused("the repository nests submodules too deeply to check; nothing was run")
        return
    for folder in find(root):
        if os.path.islink(folder):
            raise GitConfigRefused("a submodule path is a symbolic link; nothing was run")
        if not os.path.lexists(folder):
            raise GitConfigRefused("a submodule path is missing from the worktree; nothing was run")
        if not os.path.isdir(folder):
            raise GitConfigRefused("a submodule path is not a folder; nothing was run")
        if os.path.realpath(folder) != os.path.join(os.path.realpath(root), os.path.relpath(folder, root)):
            raise GitConfigRefused("a submodule folder resolves outside its place in the worktree; nothing was run")
        try:
            with os.scandir(folder) as entries:
                if next(entries, None) is None:
                    continue  # uninitialized empty submodule directory: git has no repository of its own there
        except OSError:
            raise GitConfigRefused("a submodule folder cannot be inspected; nothing was run") from None
        check_repo_config(run, folder, skip, depth + 1, max_depth, submodules, owner_local_paths)


# The one shape a remote may have to be used for a push or fetch: github-style, no port, no query, no local path.
_REPO_PART = r"[\w.-]+"
_REMOTE_REPO_FORMS = (
    re.compile(rf"https://(?P<host>[\w.-]+)/(?P<owner>{_REPO_PART})/(?P<name>{_REPO_PART}?)(?:\.git)?"),
    re.compile(rf"ssh://(?:[\w.-]+@)?(?P<host>[\w.-]+)/(?P<owner>{_REPO_PART})/(?P<name>{_REPO_PART}?)(?:\.git)?"),
    re.compile(rf"[\w.-]+@(?P<host>[\w.-]+):(?P<owner>{_REPO_PART})/(?P<name>{_REPO_PART}?)(?:\.git)?"),
)
REPO_FORM = re.compile(r"[\w.-]+/[\w.-]+")


def remote_url_is_repo(url: str, repo: str, host: str) -> bool:
    """`url` names `repo` (exactly `owner/name`, one optional `.git`) on `host` (case-insensitive), over https, ssh://
    or scp-like ssh, with no port. A local path, another host, another owner or another repository is not."""
    for form in _REMOTE_REPO_FORMS:
        found = form.fullmatch(url)
        if found:
            named = f"{found.group('owner')}/{found.group('name')}"
            return found.group("host").lower() == host.lower() and named == repo
    return False


def check_remotes_match_repo(remotes: dict[str, list[str]], repo: str | None, host: str) -> None:
    """Every url and pushurl of every configured remote must be `repo` on `host`, so whichever remote a push or fetch
    uses (named, default, or all of them) it reaches the repository that was asked for and nothing else. Refuses, with
    the remote's name, when `repo` is unknown or malformed."""
    if repo is None or REPO_FORM.fullmatch(repo) is None:
        raise GitConfigRefused("the repository to push to or fetch from is not known; nothing was run")
    for name, urls in remotes.items():
        for url in urls:
            if not remote_url_is_repo(url, repo, host):
                wanted = f"{output.line(repo[:80])} on {output.line(host[:80])}"
                raise GitConfigRefused(f"remote {output.line(name[:60])} does not name {wanted}; nothing was run")
