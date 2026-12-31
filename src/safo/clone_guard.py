# SPDX-License-Identifier: Apache-2.0
"""PreToolUse gate for literal repository acquisition commands (#736). Never execute the input.

Scope boundary: this hook inspects literal acquisition commands, option overrides,
and direct shell/interpreter invocations without executing untrusted input. Opaque
program logic that constructs commands dynamically at runtime is bounded by the
tier-2 Podman sandbox and OS/network confinement rather than static AST evaluation.
"""

from __future__ import annotations

import os
import re
import selectors
import stat
import sys
import time
from collections.abc import Iterator, Sequence
from pathlib import Path

from safo import bounded, output, precheck, rmguard, trust

LIMIT = 64 * 1024
STDIN_SECONDS = 2.0
OWNER = re.compile(r"[A-Za-z0-9](?:-?[A-Za-z0-9])*")
REMOTE = re.compile(r"(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)(.+)")
LOCAL = re.compile(r"(?:file:///|/|\.\.?/)(?!/)[A-Za-z0-9._/ +~-]+")
HELP = "Usage: safo-clone-guard [--allow-local] [--check-command CMD]  (default: PreToolUse JSON on stdin)"


def _event() -> tuple[str | None, Path | None]:
    fd = sys.stdin.fileno()
    deadline = time.monotonic() + STDIN_SECONDS
    data = bytearray()
    blocking = os.get_blocking(fd)
    with selectors.PollSelector() as poll:
        poll.register(fd, selectors.EVENT_READ)
        os.set_blocking(fd, False)
        try:
            while len(data) <= LIMIT:
                left = deadline - time.monotonic()
                if left <= 0 or not poll.select(left):
                    raise TimeoutError
                try:
                    chunk = os.read(fd, LIMIT + 1 - len(data))
                except BlockingIOError:
                    continue
                if not chunk:
                    break
                data.extend(chunk)
        finally:
            os.set_blocking(fd, blocking)
    event = bounded.loads(bytes(data), LIMIT)
    if not isinstance(event, dict) or not isinstance(event.get("tool_name"), str) or not event["tool_name"].strip():
        raise ValueError
    if event["tool_name"] != "Bash":
        return None, None
    args = event.get("tool_input")
    if not isinstance(args, dict) or not isinstance(command := args.get("command"), str):
        raise ValueError
    cwd = event.get("cwd")
    if cwd is None:
        return command, Path.cwd()
    return command, Path(cwd) if isinstance(cwd, str) and os.path.isabs(cwd) else None


def _owners() -> set[str]:
    path = Path.home() / ".config/safo/clone-guard.json"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return {"chiefgyk3d"}
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise ValueError
        config = bounded.loads(handle.read(LIMIT + 1), LIMIT)
    if not isinstance(config, dict) or set(config) != {"trusted_owners"}:
        raise ValueError
    owners = config["trusted_owners"]
    if not isinstance(owners, list) or not all(
        isinstance(o, str) and len(o) <= 39 and OWNER.fullmatch(o) for o in owners
    ):
        raise ValueError
    return {o.lower() for o in owners}


def _trusted(target: str, gh: bool, owners: set[str], local: bool) -> bool:
    if local and not gh and LOCAL.fullmatch(target):
        return True
    remote = REMOTE.fullmatch(target)
    if not remote and not gh:
        return False
    slug = remote[1] if remote else target
    if slug.endswith("/") or "?" in slug or "#" in slug:
        return False
    try:
        source = precheck.canonical_source("https://github.com/" + slug, ("github.com",))
    except precheck.PrecheckRefusal:
        return False
    return source.split("/")[3].lower() in owners


# A value-taking option must never turn its argument into a trusted decoy source.
_VALUES = {
    "--depth",
    "--branch",
    "-b",
    "--origin",
    "-o",
    "--filter",
    "--jobs",
    "-j",
    "--shallow-since",
    "--shallow-exclude",
    "--reference",
    "--reference-if-able",
    "--separate-git-dir",
    "--template",
    "--upload-pack",
    "-u",
    "--name",
    "--ref-format",
    "--revision",
}
_FLAGS = {
    "-q",
    "--quiet",
    "-v",
    "--verbose",
    "--progress",
    "--bare",
    "--mirror",
    "--single-branch",
    "--no-single-branch",
    "--no-tags",
    "--no-checkout",
    "-n",
    "--sparse",
    "--dissociate",
    "--local",
    "-l",
    "--no-local",
    "--no-hardlinks",
    "--shared",
    "-s",
    "--force",
    "-f",
    "--no-fetch",
    "--remote",
    "--shallow-submodules",
}


_REMOTE_VALUES = {"-t", "--track", "-m", "--master", "--branch", "-b", "--name"}
_REMOTE_FLAGS = {"-f", "--fetch", "--tags", "--no-tags", "--push", "--add", "--quiet", "-q"}
_FETCH_VALUES = {
    "--depth",
    "--deepen",
    "--shallow-since",
    "--shallow-exclude",
    "--filter",
    "--jobs",
    "-j",
    "--server-option",
    "-o",
    "--negotiation-tip",
    "--refmap",
    "--strategy",
    "-s",
    "--strategy-option",
    "-X",
    "--submodule-prefix",
}
_FETCH_FLAGS = {
    "-q",
    "--quiet",
    "-v",
    "--verbose",
    "--progress",
    "-f",
    "--force",
    "-p",
    "--prune",
    "--prune-tags",
    "-t",
    "--tags",
    "-n",
    "--no-tags",
    "--all",
    "--atomic",
    "--dry-run",
    "--unshallow",
    "--update-shallow",
    "--no-recurse-submodules",
    "--no-write-fetch-head",
    "--no-progress",
    "--ff",
    "--ff-only",
    "--no-ff",
    "-r",
    "--rebase",
    "--no-rebase",
    "--autostash",
    "--no-edit",
    "--heads",
    "-h",
    "--branches",
    "--refs",
    "--get-url",
    "--exit-code",
    "--symref",
    "--show-forced-updates",
    "--no-show-forced-updates",
}


def _operands(args: list[str], values: set[str], flags: set[str]) -> Iterator[str]:
    """Skip known options only. A value is never a candidate for the remote."""
    it = iter(args)
    for arg in it:
        if arg == "--":
            yield from it
            return
        if not arg.startswith("-"):
            yield arg
        elif arg in values:
            if "\0" in next(it, "\0"):
                raise ValueError
        elif arg not in flags and not ("=" in arg and arg.partition("=")[0] in values):
            raise ValueError


def _source(args: list[str], gh: bool = False) -> str:
    if gh and args and args[0].startswith("-"):
        raise ValueError
    operands = list(_operands(args, _VALUES, _FLAGS))
    if not operands or not operands[0]:
        raise ValueError
    return operands[0]


_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")


def _check_system_binary(binary: Path) -> None:
    if ".." in binary.parts or binary.anchor != "/":
        raise ValueError
    # System paths can have a mapped root UID in a read-only user namespace.
    system_uid = Path("/").stat().st_uid
    for path in (*reversed(binary.parents), binary):
        info = path.lstat()
        expected = stat.S_ISREG if path == binary else stat.S_ISDIR
        if not expected(info.st_mode) or info.st_uid != system_uid or info.st_mode & 0o022:
            raise ValueError
        if path == binary and info.st_mode & (stat.S_ISUID | stat.S_ISGID):
            raise ValueError
    if not os.access(binary, os.X_OK):
        raise ValueError


def _query(cwd: Path | None, deadline: float, *args: str, optional: bool = False, end: bytes = b"\n") -> str:
    """Only local Git queries. Never pass an input command or a URL to Git."""
    if cwd is None:
        raise ValueError
    binary = Path("/usr/bin/git")
    _check_system_binary(binary)
    # Git defaults to HOME/.config. Never forward an inherited config path.
    env = {"PATH": "/usr/bin", "HOME": str(Path.home()), "LC_ALL": "C", "GIT_ALLOW_PROTOCOL": ""}

    if time.monotonic() >= deadline:
        raise TimeoutError
    code, data = precheck._run_bounded([str(binary), "-C", str(cwd), "-c", "core.hooksPath=/dev/null", *args], env, 2)
    if optional and code == 1 and not data:
        return ""
    if code or not data.endswith(end):
        raise ValueError
    return data[:-1].decode()


_SAFE_CREDENTIAL_HELPERS = frozenset(
    {
        "!/usr/bin/gh auth git-credential",
        "!/usr/local/bin/gh auth git-credential",
    }
)


def _check_rewrites(cwd: Path | None, deadline: float, targets: list[str], gh: bool) -> None:
    # Reject any persisted execution-capable, submodule-recursion, or TLS/HTTP-weakening Git config.
    exec_cfg = _query(
        cwd,
        deadline,
        "config",
        "--show-scope",
        "--null",
        "--get-regexp",
        r"^(core\.(sshcommand|gitproxy|fsmonitor|hookspath|pager|askpass|editor)|"
        r"remote\..*\.(vcs|uploadpack|proxy|receivepack|promisor)|"
        r"fetch\.recursesubmodules|submodule\.recurse|init\.templatedir|"
        r"http\.|pager\.|filter\.|diff\.|difftool\.|merge\.|mergetool\.|gpg\.|uploadpack\.)",
        optional=True,
        end=b"\0",
    )
    # Only the command-scope setting injected by _query is expected, even
    # when a persisted hooksPath has the same value.
    if exec_cfg != "command\0core.hookspath\n/dev/null":
        raise ValueError
    credentials = _query(
        cwd,
        deadline,
        "config",
        "--show-scope",
        "--null",
        "--get-regexp",
        r"^credential\.",
        optional=True,
        end=b"\0",
    )
    if credentials:
        fields = iter(credentials.split("\0"))
        for scope, record in zip(fields, fields, strict=True):
            key, sep, helper = record.partition("\n")
            if scope not in {"system", "global"} or not key.startswith("credential."):
                raise ValueError
            if not key.endswith(".helper"):
                continue
            if scope == "global" and sep and helper == "":
                continue
            if not sep or helper not in _SAFE_CREDENTIAL_HELPERS:
                raise ValueError
            try:
                precheck._checked_binary(helper.removeprefix("!").split()[0], precheck.R_START)
            except precheck.PrecheckRefusal as exc:
                raise ValueError from exc
    # Git uses extended regular expressions and lowercases the variable name.
    rules = _query(
        cwd,
        deadline,
        "config",
        "--null",
        "--get-regexp",
        r"^url\..*\.(insteadof|pushinsteadof)$",
        optional=True,
        end=b"\0",
    )
    if not rules:
        return
    # gh chooses the transport and constructs its own URL. Any rule could apply.
    for record in rules.split("\0"):
        _, separator, prefix = record.partition("\n")
        if gh or not separator or any(target.startswith(prefix) for target in targets):
            raise ValueError


def _remote_urls(cwd: Path | None, names: list[str], deadline: float, *, all_remotes: bool = False) -> list[str]:
    def query(*args: str, optional: bool = False, end: bytes = b"\n") -> str:
        return _query(cwd, deadline, *args, optional=optional, end=end)

    configured = query("remote").split("\n")
    if all_remotes:
        names = configured
    elif not names:
        branch = query("symbolic-ref", "-q", "HEAD", optional=True)
        upstream = ""
        if branch.startswith("refs/heads/"):
            upstream = query("config", "--get", f"branch.{branch.removeprefix('refs/heads/')}.remote", optional=True)
        default = upstream or ("origin" if "origin" in configured else None)
        names = [default] if default else configured

    # Refuse any configured remote.*.vcs / remote.*.uploadpack helper (even if set to an empty value),
    # and refuse remotes.<group> entries that could redirect `git remote update <name>` or default update.
    helpers = query(
        "config",
        "--null",
        "--get-regexp",
        r"^remote\..*\.(vcs|uploadpack|proxy|receivepack|promisor)$",
        optional=True,
        end=b"\0",
    )
    if helpers:
        raise ValueError
    groups_raw = query(
        "config",
        "--null",
        "--get-regexp",
        r"^remotes\.",
        optional=True,
        end=b"\0",
    )
    if groups_raw:
        group_names = {rec.partition("\n")[0].removeprefix("remotes.").lower() for rec in groups_raw.split("\0") if rec}
        if not names or "default" in group_names or any(name.lower() in group_names for name in names):
            raise ValueError

    urls = []
    for name in dict.fromkeys(names):
        if not _NAME.fullmatch(name) or name not in configured:
            raise ValueError
        urls.extend(query("remote", "get-url", "--all", name).split("\n"))
    # --allow-local applies only to paths explicitly supplied on the command line.
    if not urls or any(LOCAL.fullmatch(url) for url in urls):
        raise ValueError
    return urls


_LOCAL_VERBS = {
    "add",
    "blame",
    "branch",
    "cat-file",
    "check-ignore",
    "checkout",
    "cherry-pick",
    "clean",
    "commit",
    "describe",
    "diff",
    "for-each-ref",
    "grep",
    "hash-object",
    "init",
    "log",
    "ls-files",
    "merge",
    "merge-base",
    "mv",
    "push",
    "rebase",
    "reset",
    "restore",
    "rev-list",
    "rev-parse",
    "rm",
    "shortlog",
    "show",
    "show-ref",
    "stash",
    "status",
    "switch",
    "symbolic-ref",
    "tag",
    "update-index",
    "worktree",
}
_OVERRIDES = {"--exec-path", "--git-dir", "--work-tree", "--namespace", "--super-prefix"}
_SAFE_GIT_CFG_KEY = re.compile(
    r"^(?:user\.(?:name|email|signingkey)|(?:commit|tag)\.gpgsign|init\.defaultbranch|"
    r"core\.(?:autocrlf|quotepath|filemode|eol|safecrlf|ignorecase)|"
    r"(?:color|advice|status|log|format)\.[a-z0-9._-]+)$",
    re.IGNORECASE,
)


def _vcs(words: list[str], gh: bool, cwd: Path | None, deadline: float) -> list[str] | None:
    """Return targets, or None for a potential config write."""
    i = 1
    unsafe = False
    while i < len(words) and words[i].startswith("-"):
        arg = words[i]
        if arg in _OVERRIDES or arg in ("-C", "-c", "--config-env"):
            i += 1
        if i >= len(words):
            raise ValueError
        if arg.startswith("-C"):
            directory = words[i] if arg == "-C" else arg[2:]
            if "\0" in directory:
                cwd = None
            elif os.path.isabs(directory):
                cwd = Path(directory)
            elif cwd is not None:
                cwd /= directory
        elif arg.startswith(("-c", "--config-env")):
            if arg in ("-c", "--config-env"):
                setting = words[i]
            elif arg.startswith("-c"):
                setting = arg[2:]
            else:
                setting = arg.partition("=")[2]
            key, _, value = setting.partition("=")
            if "\0" in setting or not _SAFE_GIT_CFG_KEY.fullmatch(key.strip()) or value.lstrip().startswith("!"):
                raise ValueError
            unsafe = True
        elif arg.partition("=")[0] in _OVERRIDES:
            unsafe = True
        i += 1
    if i >= len(words):
        return []
    verb = words[i]
    args = words[i + 1 :]
    if "\0" in verb and set(args).intersection({"clone", "add", "set-url", "fetch", "pull", "ls-remote", "archive"}):
        raise ValueError
    if gh:
        if verb == "alias":
            raise ValueError
        if verb == "pr":
            if "checkout" in args or (args and args[0].startswith("-")):
                raise ValueError
            return []
        if verb != "repo":
            return []
        if not args or args[0].startswith("-"):
            raise ValueError
        if args[0] == "fork":
            if any(
                a == "--clone" or a.startswith("--clone=") or bool(re.fullmatch(r"-[a-zA-Z]*c[a-zA-Z]*", a))
                for a in args[1:]
            ):
                raise ValueError
            return []
        if args[0] != "clone":
            return []
        args = args[1:]
        verb = "clone"
    if unsafe and verb not in _LOCAL_VERBS:
        raise ValueError
    if verb == "config":
        if args[:1] in (["--get"], ["--get-all"], ["--get-regexp"], ["--list"], ["-l"], ["get"], ["list"]):
            return []
        return None
    if verb == "remote":
        remote_action = next((a for a in args if not a.startswith("-")), "")
        if remote_action in ("remove", "rm", "rename", "set-branches", "set-head", "prune"):
            return None
    if verb in ("checkout", "switch"):
        return None
    if verb == "branch":
        # Any branch mutation (including attached --set-upstream-to=..., -u..., --track...)
        # can change tracking state before a later fetch/pull in the same command.
        read_flags = {"-l", "--list", "--contains", "--no-contains", "--merged", "--no-merged", "--points-at"}
        has_read_filter = any(a in read_flags or a.partition("=")[0] in read_flags for a in args)
        if any(
            a.startswith(
                (
                    "-u",
                    "--set-upstream",
                    "--unset-upstream",
                    "--track",
                    "-m",
                    "-M",
                    "--move",
                    "-c",
                    "-C",
                    "--copy",
                    "-d",
                    "-D",
                    "--delete",
                    "-f",
                    "--force",
                    "--edit-description",
                )
            )
            or (not a.startswith("-") and not has_read_filter)
            for a in args
        ):
            return None
    targets = _sources(verb, args, gh, cwd, deadline)
    if targets:
        _check_rewrites(cwd, deadline, targets, gh)
    return targets


def _sources(verb: str, args: list[str], gh: bool, cwd: Path | None, deadline: float) -> list[str]:
    if verb == "clone":
        # Git accepts options after the URL, including flags forwarded by gh.
        disallowed = (
            "--rec",
            "--also",
            "-c",
            "--conf",
            "--bundle-uri",
            "--reference",
            "--upload-pack",
            "-u",
            "--template",
        )
        if any(a.startswith(disallowed) or "\0" in a for a in args):
            raise ValueError
        return [_source(args, gh)]
    if verb in ("remote", "submodule"):
        actions = iter(args)
        action = next((a for a in actions if not a.startswith("-")), "")
        args = list(actions)
        if verb == "submodule" and action in ("update", "sync", "foreach"):
            raise ValueError
        if verb == "remote" and action == "update":
            names = list(_operands(args, set(), {"-p", "--prune", "--no-prune"}))
            return _remote_urls(cwd, names, deadline, all_remotes=not names)
        if action not in ("add", "set-url"):
            return []
        if verb == "submodule" and action == "add":
            return [_source(args)]
        operands = list(_operands(args, _REMOTE_VALUES, _REMOTE_FLAGS))
        if len(operands) < 2 or not operands[0] or "\0" in operands[0] or not operands[1]:
            raise ValueError
        return [operands[1]]
    if verb in ("fetch", "pull", "ls-remote"):
        if verb == "ls-remote":
            operands = list(_operands(args, {"--server-option", "-o", "--sort"}, _FETCH_FLAGS | {"-s"}))
        else:
            operands = list(_operands(args, _FETCH_VALUES, _FETCH_FLAGS))
        source = operands[0] if operands else None
        if "--all" in args or source is None:
            if source is not None:
                raise ValueError
            return _remote_urls(cwd, [], deadline, all_remotes="--all" in args)
        target = source
    elif verb == "archive":
        remotes = []
        for index, arg in enumerate(args):
            if arg == "--remote":
                if index + 1 >= len(args):
                    raise ValueError
                remotes.append(args[index + 1])
            elif arg.startswith("--remote="):
                remotes.append(arg.partition("=")[2])
        if not remotes:
            return []
        if len(remotes) != 1:
            raise ValueError
        target = remotes[0]
    else:
        if verb not in _LOCAL_VERBS:
            # Fail closed on unrecognized git verbs/plumbing (e.g. fetch-pack, maintenance,
            # http-fetch, subtree) and custom aliases rather than treating them as local no-ops.
            raise ValueError
        return []
    return _remote_urls(cwd, [target], deadline) if _NAME.fullmatch(target) else [target]


_OVERRIDE = re.compile(
    r"(?:GIT_(?:CONFIG\w*|SSH\w*|ASKPASS|PROXY\w*|ALLOW_PROTOCOL|PROTOCOL_FROM_USER|"
    r"TEMPLATE_DIR|DIR|WORK_TREE|COMMON_DIR|EXEC_PATH|PAGER|EDITOR|SEQUENCE_EDITOR|"
    r"INDEX_FILE|OBJECT_DIRECTORY|ALTERNATE_OBJECT_DIRECTORIES|NAMESPACE|SUPER_PREFIX|"
    r"GRAFT_FILE|REPLACE_REF_BASE|NO_REPLACE_OBJECTS|"
    r"EXTERNAL_DIFF|DIFF_OPTS|CREDENTIAL_HELPER|SSL\w*|CURL_\w+)|"
    r"LD_(?:PRELOAD|AUDIT|LIBRARY_PATH)|DYLD_\w+|BASH_ENV|BASH_FUNC_\S+|"
    r"PAGER|EDITOR|VISUAL|SSH_ASKPASS|GH_HOST|GH_CONFIG_DIR)(?:\+?=|$)"
)
_CONFIG_HOME = re.compile(r"(?:HOME|XDG_CONFIG_HOME|PATH)(?:\+?=|$)")
_ACQUISITION = re.compile(
    r"\b(?:clone|submodule|fetch|pull|remote|ls-remote|archive|repo)\b|://|git@|\.git|"
    r"github\.com|gitlab\.com|codeberg\.org|--recurse|insteadof",
    re.IGNORECASE,
)


_INDIRECT = {
    "eval",
    "watch",
    "xargs",
    "source",
    ".",
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "python",
    "python3",
    "node",
    "ruby",
    "perl",
    "awk",
    "ssh",
    "sudo",
    "su",
    "env",
}
_INTERPRETER_RE = re.compile(
    r"^(?:python|pypy|ruby|perl|node|nodejs|lua|php|pwsh|sh|bash|zsh|dash|ksh|ash|fish|csh|tcsh)(?:\d+(?:\.\d+)*)?$"
)
_SAFE_CHAIN_PREFIX = frozenset({"git", "gh", "cd", "pushd", "popd", "pwd", "true", "bouncer"})


def _is_indirect(name: str) -> bool:
    return name in _INDIRECT or bool(_INTERPRETER_RE.fullmatch(name))


def _config_override() -> bool:
    value = os.environ.get("XDG_CONFIG_HOME")
    if value is None:
        return False
    default = Path.home() / ".config"
    if not default.is_absolute() or value != str(default) or not trust.trusted_directory_chain(default.parent):
        return True
    try:
        if default.resolve() != default:
            return True
        info = default.lstat()
    except FileNotFoundError:
        return False
    except (OSError, RuntimeError):
        return True
    return not trust.trusted_directory(info, allow_sticky_root=False)


def _path_override() -> bool:
    if "PATH" not in os.environ:
        return False
    # gh may be installed after /usr/bin, even when Git is provided by the system.
    remaining = {"git", "gh"}
    for entry in os.environ["PATH"].split(os.pathsep):
        if not os.path.isabs(entry):
            return True
        for name in remaining.copy():
            candidate = Path(entry) / name
            if candidate.is_file() and os.access(candidate, os.X_OK):
                try:
                    _check_system_binary(candidate)
                except (OSError, ValueError):
                    return True
                remaining.remove(name)
        if not remaining:
            break
    return False


def _targets(command: str, cwd: Path | None) -> tuple[list[tuple[str, bool]], bool]:
    override = any(_OVERRIDE.match(key) for key in os.environ)
    unresolved = False
    pending: list[tuple[list[str], bool, Path | None]] = []

    def scan(script: str, base: Path | None, depth: int) -> None:
        nonlocal override, unresolved
        if depth > 8 or "\0" in script:
            raise ValueError
        scanner = rmguard.Scanner(script, None)
        scanner.no_bind = True
        parser = rmguard.Checker("/", None, None)
        for cmd in scanner.run():
            tokens = parser.drop_redirects(cmd.words)
            # Redirections or arbitrary preceding commands can mutate ~/.gitconfig before an acquisition.
            if len(tokens) != len(cmd.words):
                override = True
            # Inline changes can select config files outside the environment we inspect.
            override |= any(_OVERRIDE.match(w.text) or _CONFIG_HOME.match(w.text) for w in cmd.words)
            prefix = parser.prefix(tokens)
            here = base if prefix.chdir is None else None
            if prefix.split is not None:
                scan(prefix.split, here, depth + 1)
                continue
            if prefix.at >= len(tokens):
                continue
            first = tokens[prefix.at]
            words = [w.text for w in tokens[prefix.at :]]
            name = os.path.basename(first.text)
            if first.expands or first.glob is not None or "\0" in first.text:
                unresolved = True
                if any(_ACQUISITION.search(w.text) for w in cmd.words):
                    raise ValueError
            elif name in ("git", "gh"):
                if first.text != name:
                    if first.text not in {f"/usr/bin/{name}", f"/usr/local/bin/{name}", f"/bin/{name}"}:
                        override = True
                    else:
                        try:
                            _check_system_binary(Path(first.text))
                        except (OSError, ValueError):
                            override = True
                pending.append((words, name == "gh", here))
            elif name in ("cd", "pushd", "popd"):
                base = None
            elif _is_indirect(name) or any(os.path.basename(w.text) in ("sudo", "env") for w in tokens[: prefix.at]):
                override = True
                indirect = words[1:] if _is_indirect(name) else words
                if name in ("bash", "sh"):
                    for j, option in enumerate(words[1:], 1):
                        if re.fullmatch(r"-[a-zA-Z]*c[a-zA-Z]*", option):
                            if j + 1 >= len(words):
                                raise ValueError
                            scan(words[j + 1], here, depth + 1)
                            indirect = words[1:j] + words[j + 2 :]
                            break
                        if not option.startswith("-") or option == "--":
                            break
                    for body in cmd.stdin:
                        scan(body, here, depth + 1)
                elif any(_ACQUISITION.search(body) or "$" in body or "`" in body for body in cmd.stdin):
                    raise ValueError
                if any(_ACQUISITION.search(arg) for arg in indirect):
                    raise ValueError
            elif name not in _SAFE_CHAIN_PREFIX:
                override = True
        for nested in scanner.nested:
            scan(nested, base, depth + 1)

    scan(command, cwd, 0)
    if pending or unresolved:
        override = override or _config_override() or _path_override()
    deadline = time.monotonic() + 2.0
    acquisitions: list[tuple[str, bool]] = []
    for words, gh, directory in pending:
        targets = _vcs(words, gh, directory, deadline)
        if targets is None:
            override = True
        else:
            acquisitions.extend((target, gh) for target in targets)
    return acquisitions, override and (unresolved or bool(acquisitions))


def _label(target: str) -> str:
    # Never repeat URL credentials, query contents, helper commands or terminal controls.
    clean = re.split(r"[?#]", target, maxsplit=1)[0]
    if "::" in clean or "\0" in clean or not clean.isprintable():
        return "<dynamic or unsupported source>"
    return re.sub(r"^([^/]+://)[^/]*@", r"\1", clean)[:200]


def _deny(reason: str, dry: bool) -> int:
    reason += ". Use bouncer scan and safo.precheck before acquiring the repository (#736)."
    output.write(sys.stdout, rmguard.deny_json(reason))
    return 1 if dry else 0


def main(argv: Sequence[str]) -> int:
    if list(argv) in (["--help"], ["-h"]):
        output.write(sys.stdout, HELP)
        return 0
    args = list(argv)
    local = args[:1] == ["--allow-local"] or (len(args) == 3 and args[-1] == "--allow-local")
    if local:
        args.pop(0 if args[0] == "--allow-local" else -1)
    dry = bool(args)
    reason = "Invalid hook input or unsupported command"
    try:
        if not args:
            command, cwd = _event()
        elif len(args) == 2 and args[0] == "--check-command":
            command, cwd = args[1], Path.cwd()
        else:
            raise ValueError
        if command is None:
            return 0
        if not command.strip() or len(command.encode()) > LIMIT:
            raise ValueError
        owners = None
        targets, blocked = _targets(command, cwd)
        for target, gh in targets:
            if owners is None:
                reason = "Cannot validate clone-guard.json"
                owners = _owners()
                reason = "Unsupported clone command"
            if not _trusted(target, gh, owners, local):
                return _deny(f"Untrusted clone target {_label(target)}", dry)
        # A specific target denial takes precedence over the generic override denial.
        if blocked:
            return _deny(reason, dry)
        return 0
    except Exception:
        # Never echo parse exceptions (they can include command text or config values).
        return _deny(reason, dry)


def run() -> None:
    raise SystemExit(main(sys.argv[1:]))


if __name__ == "__main__":
    run()
