# SPDX-License-Identifier: Apache-2.0
"""Shared-directory guard: `safo-rmguard`, a PreToolUse hook for Bash (#422).

On 2026-11-23 a reviewer agent ran `rm -rf ... *.py *.log` inside `~/.local/share/reach-around-dev` and deleted another
session's logs and helper scripts. Brief text is instruction only, so this is a check on the command itself.

It is its own entry point and its own module on purpose: the dispatch guard (`safo.guard`, `safo.modes.hooks`,
`safo.geminibrief`) is frozen (owner decision 2026-10-30), so nothing here touches it. The installed hook list gets one
more PreToolUse entry for Bash (docs/rmguard.md); nothing installs it for you.

PROGRAM FAMILIES JUDGED (and only these; docs/rmguard.md has the table): `rm`, `rmdir`, `unlink`, `shred`; `find` with
`-delete` or an `-exec` of anything not read-only (after the GNU global options); `git` (a short list of read-mostly
subcommands passes, every other subcommand is judged by its work tree); `truncate`; `rsync` and `tar` with delete or
remove options or an unknown long option (abbreviations included); `mv`; `cp` onto /dev/null sources or an existing
file; `dd of=`; `tee`; `sed -i`, `perl -i`, `awk -i inplace`, `ed`, `install`, `ln -f` on existing files; an inline
`python -c`, `perl -e`, `ruby -e`, `node -e`, `php -r`; and truncating redirections. Not covered: any other program, a
script, a container bind mount, an alias or a function, or generic non-git symlinks into a zone (`cwd` and git
repository/config targets are symlink-resolved via `realpath()`).

WHAT IS EVALUATED: when the working directory (lexical or `realpath()`) is inside a shared zone or is the parent of
one, every command. Elsewhere, a command whose text
(backslash-newline pairs removed) holds a delete word (`rm`, `rmdir`, `unlink`, `shred`, a whole-word `-delete`, `find`
with `-exec`/`-execdir`/`-ok`/`-okdir`; quotes and backslashes removed first, so `r''m` counts), a character that can
build one (`$`, a backtick, `?`, `*`, `[`, `{`), a shared zone name (`-dev`, `/tmp/claude`, `.local`; also with its
quotes or backslashes removed, so `reach-around-d''ev` counts), or a `git` command with target-selecting flags
(`--git-dir`, `--work-tree`, `-C`, `-f`, `--file`, `config`) or inherited `GIT_DIR`/`GIT_WORK_TREE`/`GIT_COMMON_DIR`/
`GIT_CONFIG*` environment variables. Every other command returns allow at once, unparsed. A command over MAX_SCAN_CHARS
is decided by its first MAX_SCAN_CHARS characters (a delete word, zone name, zone/parent `cwd`, or inherited git
path environment variable with `git` there is a deny, otherwise an allow that is logged).

MODE: `safo-rmguard --mode enforce` (the default, and what any other value means) or `--mode warn`. The mode lives in
the hook command in the settings entry the owner controls, never in an environment variable an agent could set. In warn
mode nothing is ever blocked; each would-be block is appended, redacted, to
`~/.local/share/reach-around-lead/rmguard-warn.log` (folder 0700, file 0600, written through directory descriptors with
no symlink followed). `--record-integrity` records hashes of the launcher and the settings entry; warn mode logs once
when either differs (visibility only, not tamper-proof: a same-UID agent can change both).

SHARED ZONES (where the rule applies):

* `~/.local/share/<anything>-dev` (the folder itself and everything below it), and the parents above it
  (`~/.local/share`, `~/.local`, `~`), since removing a parent removes the zone;
* the harness scratchpad parent `/tmp/claude-*` (and `/tmp`, `/`, for the same reason).

WHAT IS ALLOWED: an exact path (no glob, no expansion) STRICTLY BELOW `<dev>/agents/<name>/` (files, and recursive
removal of a subfolder), or strictly below a session's `/tmp/claude-*/<project>/<session>/scratchpad`. DENIED in a zone:
any glob, a zone or its parent, any other path, and the agent folder root `<dev>/agents/<name>` itself, recursive or
not: the hook cannot tell whose folder it is, so agent folder roots are removed by the owner in a batch. A target that
cannot be resolved is denied (an expansion other than `$HOME`/`~` or a literal variable, in a recursive delete or
unquoted; a quoted one when a zone is in sight or the cwd is unknown or inside one).

FAIL CLOSED: for an evaluated command, whatever cannot be read (a syntax error, nesting deeper than MAX_DEPTH, a
timeout after TIMEOUT_SECONDS, an internal error) is a deny; so is an unreadable event whose text holds a delete word.
For a command that was never evaluated a crash is an allow, logged to `rmguard-error.log`. Not Bash, or no command:
allowed.

It is a tokenizer for the common shapes, not a shell parser. NOT covered: generic non-git path arguments are compared
as text without walking arbitrary outside-zone symlinks (whereas `cwd` and git repository/config targets resolve
symlinks via `realpath()` and fail closed on symlinks resolving into zones), `xargs` input the command does not show, a
command word built from an expansion whose own arguments name no zone, HOME changed by means the text scan does not
see, and which agent is running (the hook has no session identity).
"""

from __future__ import annotations

import datetime as dt
import fnmatch
import hashlib
import json
import os
import posixpath
import re
import shlex
import signal
import stat
import sys
import unicodedata
from collections.abc import Callable, Iterable, Sequence
from typing import Any, NamedTuple

from safo import output, trust
from safo.bounded import loads
from safo.leadwait import WRAPPERS, _ansi_c

# The shared scratch parent. Built, not written as a literal: this module only compares paths against it and never
# creates anything there, so the temp-file lint (S108) does not apply.
TMP = os.sep + "tmp"
MAX_DEPTH = 3
MAX_SCAN_CHARS = 64 * 1024  # a command longer than this is decided by its first MAX_SCAN_CHARS characters
TIMEOUT_SECONDS = 3.0
LEAD_FOLDER = (".local", "share", "reach-around-lead")
MAX_LOGGED_CHARS = 500
# xargs and parallel run a command on input the line does not show, so they are handled apart, not skipped over.
WRAPS = {name: opts for name, opts in WRAPPERS.items() if name not in ("xargs", "parallel")}
WRAPS["builtin"] = frozenset()
POSITIONAL = frozenset({"flock", "taskset", "chrt"})  # one operand (lock file, CPU mask, priority) before the command


def _names(text: str) -> frozenset[str]:
    return frozenset(text.split())


# Git subcommands that cannot change a work tree: anything not here is judged by the tree it runs in (that covers
# `clean`, `reset`, `checkout`, `restore`, `rm`, `stash`, `switch`, `merge`, `rebase`, `pull`, `worktree`, an alias).
GIT_SAFE = _names(
    """
    add archive blame branch bundle cat-file check-attr check-ignore check-ref-format cherry clone commit
    config count-objects describe diff diff-files diff-index diff-tree fetch for-each-ref format-patch fsck
    get-tar-commit-id grep hash-object help init log ls-files ls-remote ls-tree merge-base merge-tree name-rev
    notes push range-diff reflog remote rev-list rev-parse shortlog show show-branch show-ref status symbolic-
    ref tag var verify-commit verify-tag version whatchanged
    """
)
# Per-worktree git subcommands that may run at an agent folder root: they change files inside that one work tree and
# never remove the folder itself. Each one still has its arguments vetted (see `agent_git_args`).
GIT_AGENT_ROOT_OK = _names("merge rebase switch checkout restore stash pull reset")
GIT_REBASE_RESUME = ("continue", "skip", "edit-todo", "quit")
GIT_STASH_OK = _names("push save pop apply list show create store branch")
# Long options (matched by any abbreviation) that run a program, move the work tree or the repository, read paths
# from a file or write to a named file: never allowed on the root fast path.
GIT_AGENT_BAD_LONG = tuple(
    _names(
        """
        exec upload-pack receive-pack work-tree git-dir exec-path config super-prefix namespace output
        pathspec-from-file template separate-git-dir reference recurse-submodules submodules
        """
    )
)
# The only merge strategies built into git: any other name runs `git-merge-<name>` from PATH.
GIT_SAFE_STRATEGIES = _names("ort recursive resolve ours subtree octopus")
_STRATEGY_OPTION = re.compile(r"[A-Za-z][A-Za-z0-9-]*(?:=[A-Za-z0-9._-]+)?\Z")
_REMOTE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")
# Short options of merge, pull and rebase that take a value (the rest of the cluster, else the next word).
_SHORT_VALUE_NEXT = frozenset("sXmFoj")
_SHORT_VALUE_ATTACHED = frozenset("SCx")
SYSTEM_GITCONFIG = "/etc/gitconfig"
GIT_LFS_FILTERS = frozenset(
    {
        ("clean", "git-lfs clean -- %f"),
        ("smudge", "git-lfs smudge -- %f"),
        ("process", "git-lfs filter-process"),
    }
)
# Remote URLs a pull from an agent root may use: an HTTPS URL or a GitHub SSH URL. Never a helper, a path or a file.
GIT_SAFE_URL_PREFIXES = ("https://", "git@github.com:")
# Configuration keys (any section) that run a program, move the repository or add a transport behind a name.
GIT_CONFIG_BAD_KEYS = _names(
    """
    sshcommand fsmonitor hookspath gitproxy uploadpack receivepack vcs proxy worktree twohead octopus driver
    askpass recurse pager editor
    """
)
# (section, key) pairs that run a program or a driver: a diff or merge driver, a signing program.
# Section `diff` and `merge` carry a subsection (the driver name) that is not part of the pair.
GIT_CONFIG_BAD_PAIRS = frozenset(
    {
        ("interactive", "difffilter"),
        ("extensions", "partialclone"),
        ("remote", "promisor"),
        ("remote", "partialclonefilter"),
        ("diff", "textconv"),
        ("diff", "command"),
        ("diff", "external"),
        ("merge", "driver"),
        ("gpg", "program"),
        ("gpg", "defaultkeycommand"),
    }
)
GIT_CREDENTIAL_HELPERS = frozenset(
    {
        "",
        '""',
        "store",
        "cache",
        "libsecret",
        "osxkeychain",
        "manager",
        "manager-core",
        "!/usr/bin/gh auth git-credential",
        "!/usr/local/bin/gh auth git-credential",
    }
)
GIT_TODO_VERBS = _names(
    "pick p reword r edit e squash s fixup f drop d break b label l reset t merge m update-ref u noop"
)
_PARENT_SEGMENT = re.compile(r"(?:^|/)\.\.(?:/|$)")
GIT_GLOBAL_LONG = _names(
    """
    --bare --config-env --exec-path --git-dir --glob-pathspecs --help --html-path --icase-pathspecs --info-
    path --literal-pathspecs --man-path --namespace --no-advice --no-optional-locks --no-pager --no-replace-
    objects --noglob-pathspecs --paginate --super-prefix --version --work-tree
    """
)
TAR_LONG = _names(
    """
    absolute-names after-date anchored append auto-compress backup blocking-factor bzip2 catenate checkpoint
    checkpoint-action compare compress concatenate confirmation create delete dereference diff directory
    exclude exclude-backups exclude-caches exclude-from exclude-tag exclude-vcs extract file files-from format
    get gnu group gunzip gzip hard-dereference help hole-detection ignore-case ignore-failed-read ignore-zeros
    include incremental index-file info-script interactive keep-newer-files keep-old-files label level list
    listed-incremental lzip lzma lzop mode mtime multi-volume new-volume-script newer newer-mtime no-anchored
    no-ignore-case no-null no-overwrite-dir no-recursion no-same-owner no-same-permissions no-wildcards null
    numeric-owner older-mtime one-file-system overwrite overwrite-dir owner pax-option posix preserve-order
    preserve-permissions quiet read-full-records record-size recursion recursive-unlink remove-files same-
    order same-owner same-permissions show-defaults show-omitted-dirs silent skip-old-files sort sparse strip-
    components suffix tape-length test-label to-command to-stdout totals touch transform uncompress ungzip
    unlink-first update usage use-compress-program verbose verify version volno-file warning wildcards xform
    xz zstd
    """
)
RSYNC_LONG = _names(
    """
    append archive backup backup-dir bwlimit checksum chmod chown compare-dest compress contimeout copy-dest
    copy-links debug delete delete-after delete-before delete-delay delete-during delete-excluded delete-
    missing-args dirs dry-run exclude exclude-from existing files-from filter force from0 fuzzy group groupmap
    hard-links help human-readable ignore-errors ignore-existing include include-from info inplace itemize-
    changes link-dest links list-only log-file log-file-format max-size min-size mkpath modify-window munge-
    links no-dirs no-motd no-relative no-whole-file numeric-ids old-args one-file-system owner partial
    partial-dir perms port progress protect-args prune-empty-dirs quiet recursive relative remove-sent-files
    remove-source-files rsh rsync-path safe-links size-only sparse stats suffix temp-dir timeout times update
    usermap verbose version whole-file
    """
)
DELETERS = frozenset({"rm", "unlink", "shred", "rmdir"})
SHELLS = frozenset({"bash", "sh", "zsh", "dash", "ksh", "ash", "mksh", "fish", "csh", "tcsh", "rbash", "yash"})
# Interpreters whose program can come from an inline option (`-c`, `-e`) or from standard input.
INTERPRETERS = frozenset({"python", "ruby", "node", "nodejs", "php", "lua", "perl"})
# Options of a shell or interpreter that take a separate value, so the word after them is not the script operand.
SHELL_VALUE_OPTIONS = frozenset({"--rcfile", "--init-file", "--debugger"})
INTERP_VALUE_OPTIONS = frozenset(
    {"-W", "-X", "-Q", "-I", "-r", "-C", "-M", "-F", "-l", "-d", "-x", "-E", "--require", "--import", "--loader"}
)
PROCSUB = "\0<("  # the text of a word that is a process substitution (it holds a NUL, so it reads as an expansion)
SHELL_KNOWN_LONG = frozenset(
    {
        "--login", "--norc", "--noprofile", "--posix", "--rcfile", "--init-file", "--restricted", "--verbose",
        "--version", "--help", "--noediting", "--debugger", "--interactive", "--command", "--init-command",
        "--no-config", "--private", "--no-execute", "--profile", "--debug",
    }
)  # fmt: skip
SHELL_KNOWN_SHORT = frozenset("abefhilmnprstuvxBCDEHILOPTcokCNPV+")
STDIN_PATHS = frozenset({"/dev/stdin", "/proc/self/fd/0", "/dev/fd/0"})
# Program-running settings of git: a configuration key that names a command, and the environment names that do.
_GIT_EXEC_KEY = re.compile(r"(?i)(?:pager|fsmonitor|command|editor|external|helper|program|textconv|askpass|cmd|exec)")
_GIT_EXEC_ENV = frozenset(
    {
        "GIT_PAGER",
        "GIT_EXTERNAL_DIFF",
        "GIT_SSH",
        "GIT_SSH_COMMAND",
        "GIT_ASKPASS",
        "GIT_EDITOR",
        "GIT_SEQUENCE_EDITOR",
        "GIT_PROXY_COMMAND",
        "SSH_ASKPASS",
        "PAGER",
        "EDITOR",
        "VISUAL",
    }
)
# Exact literal inherited values for IDE/harness non-executing git variables; each still requires PATH resolution
# to a root-owned system executable outside HOME and the worktree, with no LD_* variables set.
_GIT_BENIGN_ENV: dict[str, frozenset[str]] = {
    "GIT_EDITOR": frozenset({"false", "true"}),
    "GIT_PAGER": frozenset({"cat"}),
    "PAGER": frozenset({"cat"}),
}
# Read-only `git config` options permitted inside shared or agent zones (all mutating `git config` forms fail closed).
_GIT_CONFIG_READ_ACTIONS = frozenset({"-l", "--list", "--get", "--get-all", "--get-regexp"})
_GIT_CONFIG_READ_FLAGS = frozenset(
    {
        "--local",
        "--global",
        "--system",
        "--worktree",
        "--show-origin",
        "--show-scope",
        "--show-names",
        "--name-only",
        "--null",
        "-z",
        "--includes",
        "--no-includes",
        "--bool",
        "--int",
        "--bool-or-int",
        "--path",
        "--fixed-value",
    }
)
_GIT_CONFIG_GET_EXTRA_FLAGS = frozenset({"--all", "--regexp"})
_GIT_PATH_ENV_VARS = frozenset(
    {"GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_CONFIG", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM"}
)
_GIT_WORD = re.compile(r"(?<![A-Za-z0-9_])git(?![A-Za-z0-9_])")
_GIT_TARGET_OPT = re.compile(
    r"(?<![A-Za-z0-9_-])(?:--git-dir|--work-tree|--fil|-C|-f)|\bconfig\b"
    r"|(?<![A-Za-z0-9_])GIT_(?:DIR|WORK_TREE|COMMON_DIR|CONFIG(?:_GLOBAL|_SYSTEM)?)(?![A-Za-z0-9_])"
)
# Identity-only `-c key=value` options allowed on the agent worktree path (exact lowercase key).
GIT_SAFE_CONFIG_KEYS = frozenset({"user.name", "user.email"})
MAX_SAFE_CONFIG_VALUE = 512
# `find -exec <tool>` is not a delete when the tool is one of these (after any wrapper such as env or nice).
READ_ONLY = frozenset(
    {"ls", "cat", "head", "tail", "wc", "grep", "egrep", "fgrep", "file", "stat", "du", "echo", "printf", "test", "["}
    | {"basename", "dirname", "md5sum", "sha1sum", "sha256sum", "readlink", "realpath", "true", "false", "diff", "cmp"}
)
_KEYWORDS = frozenset({"do", "then", "else", "elif", "if", "!", "{", "}", "while", "until"})
_ASSIGN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
_OPERATOR = re.compile(r"&>>?|<<<|<<-?|<>|<&|>&|>>|>\||<|>")
_NUMBERISH = re.compile(r"\d+(?:\.\d+)?[smhd]?")
_QUOTES = re.compile(r"[\\'\"]")
_DELETE_WORD = re.compile(r"(?<![A-Za-z0-9_])(?:rm|rmdir|unlink|shred)(?![A-Za-z0-9_])")
_FIND_WORD = re.compile(r"(?<![A-Za-z0-9_])find(?![A-Za-z0-9_])")
_DELETE_FLAG = re.compile(r"(?<![A-Za-z0-9_-])-delete(?![A-Za-z0-9_-])")
_EXEC_FLAG = re.compile(r"-(?:exec|execdir|ok|okdir)(?![A-Za-z])")
# A GNU-style long option that deletes or removes (rsync, tar, ...), or an abbreviation that is only `--del`/`--dele`.
_LONG_DELETE = re.compile(
    r"(?<![A-Za-z0-9_-])--(?:(?:delete|remove|unlink|recursive-unlink)|del(?:e(?:t)?)?(?![A-Za-z-]))"
)
# Names that something other than a plain `NAME=value` can change: loop variables, read, `+=`, declare. Never tracked.
_TAINT_CLAUSE = re.compile(
    r"(?:^|[;&|\n({]|\bdo\b|\bthen\b)\s*(?:for|select|read|mapfile|readarray|getopts|local|declare|typeset|export|printf\s+-v|unset)\b[^;\n|&)]*"
)
_TAINT_APPEND = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\+=")
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_ZONE_WORDS = re.compile(r"-dev(?:/|\Z)|/tmp/claude")
# A zone NAME (not a parent): a dev folder or the scratchpad parent. A parent needs a name or a building character
# to reach one.
_ZONE_NAME = re.compile(r"-dev(?![A-Za-z0-9_.])|/tmp/claude")
# Git environment that moves the work tree, the repository or the configuration (so an alias can appear from nowhere).
_GIT_ENV = re.compile(r"GIT_(?:WORK_TREE|DIR|COMMON_DIR|INDEX_FILE|NAMESPACE|CONFIG\w*|ALTERNATE\w*|OBJECT_DIRECTORY)")
# Environment names that make git run a program or load one from another place. Besides `_GIT_EXEC_ENV` these are
# GIT_EXEC_PATH and GIT_TEMPLATE_DIR. The text scan finds them anywhere (an `export`, a prior assignment).
_GIT_RISK_ENV = re.compile(
    r"(?<![A-Za-z0-9_])(?:GIT_(?:PAGER|EXTERNAL_DIFF|SSH(?:_COMMAND)?|ASKPASS|EDITOR|SEQUENCE_EDITOR|PROXY_COMMAND"
    r"|EXEC_PATH|TEMPLATE_DIR)|SSH_ASKPASS|PAGER|EDITOR|VISUAL|HOME|XDG_CONFIG_HOME|PATH(?=\+?=)"
    r"|LD_[A-Za-z0-9_]+)(?![A-Za-z0-9_])"
)
_CONFIG_SECTION = re.compile(r'\[([A-Za-z0-9.-]+)(?:[ \t]+"((?:[^"\\]|\\.)*)")?\][ \t]*(.*)\Z')
_CONFIG_KEY = re.compile(r"([A-Za-z][A-Za-z0-9-]*)[ \t]*(?:=[ \t]*(.*))?\Z")
# Text that makes a shared zone worth a look even when no delete word shows: a dev folder, the scratchpad parent, or a
# zone parent (`.local/share`, `.local`).
_ZONE_TEXT = re.compile(r"-dev(?![A-Za-z0-9_.])|/tmp/claude|\.local(?![A-Za-z0-9_.-])")
# Characters that can build a word the plain text does not show: `r?`, `r[m]`, `/bin/r*`, `r{m,}`, `$RM`, `$'..'`,
# a backtick substitution.
_SUSPECT = re.compile(r"[$`?*\[{]")
# Any mention of HOME that is not a plain `$HOME` or `${HOME}` read: an assignment, export, unset, read, `${HOME:=x}`...
_HOME_REDEFINED = re.compile(r"(?<![\w$])(?<!\$\{)HOME(?!\w)|\$\{HOME[^}]")
# Commands that can set a variable in ways the text scan does not follow: HOME is then unknown too (A3).
_HOME_COMMANDS = re.compile(
    r"(?<![\w-])(?:eval|declare|typeset|read|source|mapfile|readarray)(?![\w-])|printf\s+-v|(?:^|[;&|\n(])\s*\.\s+\S"
)
# Text that defeats variable tracking altogether: eval, source, `. file`, a function definition.
# What an interpreter program fed on standard input must hold to be judged: a call that removes, moves, runs a command
# or opens a file for writing.
_PROGRAM_DESTRUCTIVE = re.compile(
    r"(?i)rmtree|unlink|os\.remove|rmdir|rename|shutil|os\.replace|\.move\(|truncate|os\.system|popen|exec[lv]|spawn"
    r"|\brm\b|rmSync|rimraf|write_text|write_bytes|writeFile|appendFile|symlink|open\s*\([^)]*,\s*(?:mode\s*=\s*)?[\"'][rbt]*[wax+][wabxt+]*[\"']"
)
# Text of an awk program that can run a command: `system(...)`, `| "cmd"`, `"cmd" |`, `|&`, `getline`.
_AWK_RUNS = re.compile(r"system\s*\(|\|\s*[\"'(]|[\"')]\s*\||\|&|\bgetline\b")
_NO_BIND = re.compile(r"(?<![\w-])(?:eval|source|function)(?![\w-])|(?:^|[;&|\n(])\s*\.\s+\S|[\w-]+\s*\(\)\s*\{?")


class Word(NamedTuple):
    text: str
    glob: int | None  # index of the first unquoted glob character, else None
    expands: bool  # holds a `$` expansion or substitution whose value is unknown
    quoted: bool
    redir: bool = False  # a redirection operator (its operand is the next word)


class Cmd(NamedTuple):
    words: list[Word]
    prev: str  # the separator that ended the command before this one ("" at the start)
    nxt: str  # the separator that ends this command ("" at the end)
    paren: str = ""  # "(" or ")" for a subshell boundary marker (words is empty then)
    stdin: tuple[str, ...] = ()  # heredoc bodies fed to this command (read as written, quoted or not)


class Unparseable(Exception):
    """The command cannot be read with confidence."""


class UnknownCommand(Unparseable):
    """The command word is built from an expansion or a glob and an argument points into a shared zone: it may be a
    delete word in disguise."""


class Finding(NamedTuple):
    reason: str  # fixed wording per kind
    target: str  # the offending path as written (shortened), "" when none
    hint: str = ""  # "agent-root" when the target is an agents/<name> folder root


class Timeout(Exception):
    """The check ran past TIMEOUT_SECONDS."""


def plain_delete_word(text: str) -> bool:
    """A delete word as written (quotes and backslashes removed)."""
    text = text.replace("\\\n", "")
    # quotes removed (`r''m`) and quotes read as spaces (`-S'rm -rf x'`): either spelling can put the word in view
    for flat in (_QUOTES.sub("", text), _QUOTES.sub(" ", text)):
        if (
            _DELETE_WORD.search(flat)
            or _DELETE_FLAG.search(flat)
            or _LONG_DELETE.search(flat)
            or (_FIND_WORD.search(flat) and _EXEC_FLAG.search(flat))
        ):
            return True
    return False


# A word that names a dev folder or the scratchpad parent, or is a bare zone parent (`~/.local`, `~/.local/share`).
_ZONE_TOKEN = re.compile(
    r"[^\s'\"]*(?:-dev(?![A-Za-z0-9_.])|/tmp/claude)[^\s'\"]*|[^\s'\"]*\.local(?:/share)?/?(?=[\s'\"]|$)"
)


def _agent_area(piece: str, zones: Zones) -> bool:
    """Is the piece, normalized, a path at the agent folder root or below it, or below a harness scratchpad? Anything
    with a `..` segment, a relative or unreadable path, or a lexical match only (`x-dev/shared/agents/f`) is not."""
    cut = [i for i in (piece.find("/"), piece.find("~"), piece.find("$HOME"), piece.find("${HOME}")) if i >= 0]
    piece = piece[min(cut) :].strip(";|&()<>,") if cut else piece  # drop `os.remove(`, `path=` in front of the path
    if piece.startswith("~/") or piece == "~":
        piece = zones.home + piece[1:]
    for var in ("${HOME}", "$HOME"):
        if piece.startswith(var):
            piece = zones.home + piece[len(var) :]
    if not piece.startswith("/") or any(seg == ".." for seg in piece.split("/")) or "$" in piece or "\0" in piece:
        return False
    path = norm(piece)
    root = zones.roots(path)
    return root is not None and zones.agent_exact(path, root)


# Anything that builds or changes a path at run time: a join, a concatenation, a format, an f-string, a chdir, a
# relative segment. A program holding one cannot be judged token by token.
_PATH_BUILD = re.compile(
    r"\.\.|\bjoin|pathlib|\bPath\b|chdir|\bcd\b|os\.path|resolve|expanduser|getcwd|\bcwd\b|\+|%|\.format|\{|"
    r"\bf[\"']|\bsprintf|\bconcat|\$|`"
)


def _safe_path_env(base: str) -> bool:
    """Keep Git helpers such as git-lfs from resolving to worktree executables."""
    path = os.environ.get("PATH")
    if path is None:
        return True
    for entry in path.split(os.pathsep):
        if not entry or not os.path.isabs(entry):
            return False
        resolved = os.path.realpath(entry)
        if resolved == base or resolved.startswith(base + "/"):
            return False
    return True


def names_zone_outside_agents(text: str, home: str) -> bool:
    """Does the text name a zone in a path that is not, once normalized, an agent folder or a scratchpad? Checked on
    the text as written and with its quotes and backslashes removed. Fails closed: a token it cannot place counts."""
    text = text.replace("\\\n", "")
    zones = Zones(home)
    built = bool(_PATH_BUILD.search(text))  # a program that builds paths gets no agent-area exemption at all
    for flat in (text, _QUOTES.sub("", text)):
        for token in _ZONE_TOKEN.findall(flat):
            if built or not _agent_area(token, zones):
                return True
    return False


def zone_text(text: str) -> bool:
    """Does the text name a zone, as written or with its quotes and backslashes removed (`reach-around-d''ev`)?"""
    text = text.replace("\\\n", "")
    return any(_ZONE_TEXT.search(v) for v in (text, _QUOTES.sub("", text), _QUOTES.sub(" ", text)))


def has_delete_word(text: str, cwd: str | None = None, home: str | None = None) -> bool:
    """Should this command be evaluated? True when the working directory is inside a shared zone (every command there
    is judged: `git clean`, a redirection and `mv` hold no delete word; the same for the parent of a zone, since a
    relative path from there reaches a zone without naming it), when the text holds a delete word as written,
    when it holds a character that can build one (`$`, a backtick, `?`, `*`, `[`, `{`: `r?`, `r[m]`, `/bin/r*`, `$RM`,
    `r$'m'`), or when it mentions a shared zone, also with its name quoted or split by backslashes. Backslash-newline
    pairs are removed first. Only a command that does none of these is allowed without being parsed."""
    if cwd and home and cwd.startswith("/"):
        zones = Zones(home)
        here = norm(cwd)
        real_here = norm(os.path.realpath(cwd))
        # inside a zone, or in the parent of one (lexical or symlink-resolved: a relative path or symlink reaches one)
        if (
            zones.roots(here) is not None
            or zones.is_parent(here)
            or zones.roots(real_here) is not None
            or zones.is_parent(real_here)
        ):
            return True
    text = text.replace("\\\n", "")
    flat = _QUOTES.sub("", text)
    if _GIT_WORD.search(flat) and (
        any(os.environ.get(name) for name in _GIT_PATH_ENV_VARS) or _GIT_TARGET_OPT.search(flat)
    ):
        return True
    return plain_delete_word(text) or bool(_SUSPECT.search(text)) or zone_text(text)


def shifted(glob: int | None) -> int | None:
    """The glob offset of an option word with its two-letter flag (`-C`) cut off the front."""
    return glob - 2 if glob is not None and glob >= 2 else None


def norm(path: str) -> str:
    """normpath, with a leading run of slashes collapsed (`//x` and `/x` are the same file on Linux)."""
    out = posixpath.normpath(path)
    return "/" + out.lstrip("/") if out.startswith("/") else out


class Scanner:
    """Splits one command string into simple commands; substitutions and heredoc bodies that run code are collected in
    `nested` to be checked on their own. `home` is None when HOME may have been changed: `~` and `$HOME` are unknown."""

    def __init__(self, text: str, home: str | None) -> None:
        self.s = text
        self.home = home
        self.vars: dict[str, str] = {}  # NAME=literal assignments seen so far, so `$NAME` can be read
        self.staged: dict[str, str | None] = {}  # this command's assignments; kept only if it has no command word
        self.tainted: set[str] = {"HOME"}
        for clause in _TAINT_CLAUSE.finditer(text):
            self.tainted.update(_NAME.findall(clause.group()))
        self.tainted.update(_TAINT_APPEND.findall(text))
        self.no_bind = bool(_NO_BIND.search(text))  # eval, source or a function: nothing is bound
        self.depth = 0  # open parentheses: an assignment inside a subshell does not reach the caller
        self.i = 0
        self.has_expansion = False
        self.nested: list[str] = []
        self.commands: list[Cmd] = []
        self.cur: list[Word] = []
        self.only_assign = True  # every word of the current command so far is an assignment word
        self.last = ""  # the separator that ended the previous command
        self.pending: list[tuple[str, bool, bool, int]] = []  # (delimiter, strip tabs, quoted, command index)
        self.bodies: dict[int, list[str]] = {}  # command index -> heredoc bodies

    def home_text(self, st: dict[str, Any]) -> str:
        if self.home is None:
            st["expands"] = True
            return "\0"
        return self.home

    def end_word(self, buf: list[str], st: dict[str, Any]) -> None:
        if buf or st["quoted"]:
            word = Word("".join(buf), st["glob"], st["expands"], st["quoted"])
            m = _ASSIGN.match(word.text)
            if m and self.only_assign:  # an assignment word at command position
                name = word.text[: m.end() - 1]
                clean = not word.expands and word.glob is None and not re.search(r"[\s*?\[{]", word.text[m.end() :])
                self.staged[name] = word.text[m.end() :] if clean and name not in self.tainted else None
            if not m:
                self.only_assign = False
            self.cur.append(word)
        buf.clear()
        st.update(glob=None, expands=False, quoted=False)

    def separator(self, sep: str) -> None:
        """A command boundary. A newline or `;` with nothing before it changes nothing."""
        if self.cur and self.only_assign:  # assignments only: they bind for what follows
            # Bound only when it surely ran in this shell: not after `&&`, `||`, `|` or `&`, not before `|` or `&`
            # (a pipeline stage or a background job is a subshell), not inside parentheses, not near eval or a function.
            sure = (
                not self.no_bind
                and self.depth == 0
                and self.last in ("", ";", "\n", ")")
                and sep not in ("|", "|&", "&")
            )
            for name, value in self.staged.items():
                if value is None or not sure:
                    self.vars.pop(name, None)
                    self.tainted.add(name)
                else:
                    self.vars[name] = value
        if self.cur:
            self.staged = {}
            self.only_assign = True
        if self.cur:
            self.commands.append(Cmd(self.cur, self.last, sep, "", tuple(self.bodies.get(len(self.commands), ()))))
            self.cur = []
            self.last = sep
        elif sep not in (";", "\n", ""):
            self.last = sep

    def matching(self, i: int, open_c: str, close_c: str) -> int:
        """Index of the close character matching an opener just before i, honoring quotes; Unparseable if none."""
        depth = 1
        s = self.s
        bodies: list[tuple[str, bool]] = []  # heredocs opened on this line: their bodies start after the newline
        while i < len(s):
            c = s[i]
            if c == "\\":
                i += 2
                continue
            if c == "\n" and bodies:
                i = self.skip_bodies(i + 1, bodies)
                bodies = []
                continue
            if c == "<" and s.startswith("<<", i) and not s.startswith("<<<", i):
                delim, strip, _, end = self.read_delimiter(i + 2)
                bodies.append((delim, strip))
                i = end
                continue
            if c in "'\"":
                j = s.find(c, i + 1) if c == "'" else self.dq_end(i + 1)
                if j < 0:
                    raise Unparseable
                i = j + 1
                continue
            if c == open_c:
                depth += 1
            elif c == close_c:
                depth -= 1
                if depth == 0:
                    return i
            i += 1
        raise Unparseable

    def after_continuations(self, i: int) -> int:
        """Look past line joins only where the scanner expects an unescaped token."""
        while self.s.startswith("\\\n", i):
            i += 2
        return i

    def dq_end(self, i: int) -> int:
        s = self.s
        while i < len(s):
            if s[i] == "\\":
                i += 2
                continue
            if s[i] == '"':
                return i
            if s[i] == "$" and s.startswith("(", opener := self.after_continuations(i + 1)):
                i = self.matching(opener + 1, "(", ")") + 1
                continue
            i += 1
        return -1

    def dollar(self, buf: list[str], st: dict[str, Any], in_dq: bool = False) -> None:
        """At a `$` (index self.i): ANSI-C or locale quoting, variable, `${...}`, `$(...)` or anything else."""
        self.has_expansion = True
        s = self.s
        i = self.i
        opener = self.after_continuations(i + 1)
        if not in_dq and s.startswith("$'", i):
            text, j = _ansi_c(s, i + 2)
            if j < i + 3 or s[j - 1] != "'":
                raise Unparseable
            if "\0" in text:
                st["expands"] = True
            buf.append(text)
            st["quoted"] = True
            self.i = j
        elif not in_dq and s.startswith('$"', i):
            self.i = i + 1
            self.double(buf, st)
        elif s.startswith("(", opener):
            self.i = self.substitution_end(i, opener) + 1
            st["expands"] = True
            buf.append("\0")
        elif s.startswith("{", opener):
            end = self.parameter_end(opener + 1, in_dq)
            name = s[opener + 1 : end]
            if name == "HOME":
                buf.append(self.home_text(st))
            else:
                self.variable(name, buf, st)
            self.i = end + 1
        else:
            m = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*|[0-9@*#?$!-])").match(s, i)
            if m:
                if m.group(1) == "HOME":
                    buf.append(self.home_text(st))
                else:
                    self.variable(m.group(1), buf, st)
                self.i = m.end()
            else:
                nxt = s[i + 1 : i + 2]
                if nxt == "" or nxt in " \t\n;|&)<>\"'":
                    buf.append("$")  # a lone dollar sign is just that
                else:
                    st["expands"] = True  # an expansion form this scanner does not model: fail closed
                    buf.append("\0")
                self.i = i + 1

    def substitution_end(self, i: int, opener: int) -> int:
        """Queue commands from a command, process, or arithmetic substitution and return its closing parenthesis."""
        start = opener + 1
        close = self.matching(start, "(", ")")
        if self.s[i] == "$" and self.s.startswith("(", start):
            self.arithmetic_substitutions(start + 1, close)
        else:
            self.nested.append(self.s[start:close])
        return close

    def parameter_end(self, i: int, in_dq: bool) -> int:
        """Queue commands in a parameter expansion and return its closing brace."""
        s = self.s
        # Each expansion can introduce its own quotes inside an enclosing double quote.
        # Walk once with an explicit stack bounded by the input length.
        parents: list[tuple[bool, bool]] = []
        quoted = False
        while i < len(s):
            c = s[i]
            if c == "\\":
                i += 2
                continue
            if c == "'" and not (in_dq or quoted):
                close = s.find("'", i + 1)
                if close < 0:
                    raise Unparseable
                i = close + 1
                continue
            if c == '"':
                quoted = not quoted
            elif c == "$" or (c in "<>" and not (in_dq or quoted)):
                opener = self.after_continuations(i + 1)
                if s.startswith("(", opener):
                    i = self.substitution_end(i, opener) + 1
                    continue
                if c == "$" and s.startswith("{", opener):
                    parents.append((in_dq, quoted))
                    in_dq, quoted = in_dq or quoted, False
                    i = opener + 1
                    continue
            elif c == "`":
                close = i + 1
                while close < len(s) and s[close] != "`":
                    close += 2 if s[close] == "\\" else 1
                if close >= len(s):
                    raise Unparseable
                self.nested.append(s[i + 1 : close])
                i = close + 1
                continue
            elif c == "{" and not quoted:
                parents.append((in_dq, quoted))
                in_dq, quoted = in_dq or quoted, False
                i += 1
                continue
            elif c == "}" and not quoted:
                if not parents:
                    return i
                in_dq, quoted = parents.pop()
            i += 1
        raise Unparseable

    def arithmetic_substitutions(self, j: int, end: int) -> None:
        """Queue every `$(...)`, backtick and `<(...)` inside an arithmetic body: they are commands."""
        s = self.s
        while j < end:
            opener = self.after_continuations(j + 1) if s[j] in "$<>" else j + 1
            if s[j] in "$<>" and s.startswith("(", opener) and not (s[j] == "$" and s.startswith("((", opener)):
                close = self.matching(opener + 1, "(", ")")
                self.nested.append(s[opener + 1 : close])
                j = close + 1
            elif s[j] == "`":
                close = s.find("`", j + 1)
                if close < 0:
                    raise Unparseable
                self.nested.append(s[j + 1 : close])
                j = close + 1
            else:
                j += 1

    def variable(self, name: str, buf: list[str], st: dict[str, Any]) -> None:
        """`$name`: its value when it was assigned a plain literal earlier in this command line, else unknown."""
        value = self.vars.get(name)
        if value is None or name in self.tainted:
            st["expands"] = True
            buf.append("\0")
        else:
            buf.append(value)

    def heredoc_bodies(self) -> None:
        """At the newline after a heredoc operator: read each pending body to its delimiter."""
        s = self.s
        for delim, strip, quoted, index in self.pending:
            start = self.i
            while True:
                if start > len(s):
                    raise Unparseable
                nl = s.find("\n", start)
                line = s[start : nl if nl >= 0 else len(s)]
                if (line.lstrip("\t") if strip else line) == delim:
                    body = s[self.i : start]
                    self.bodies.setdefault(index, []).append(body)
                    if index < len(self.commands):  # the command was closed by the newline that starts the body
                        self.commands[index] = self.commands[index]._replace(stdin=tuple(self.bodies[index]))
                    if not quoted and ("$" in body or "`" in body):
                        self.has_expansion = True
                    if not quoted and ("$(" in body or "`" in body):
                        self.nested.append(body)
                    self.i = nl + 1 if nl >= 0 else len(s)
                    break
                if nl < 0:
                    raise Unparseable
                start = nl + 1
        self.pending = []

    def skip_bodies(self, i: int, bodies: list[tuple[str, bool]]) -> int:
        """Index just past the closing delimiter lines of the heredocs opened on the line that ended at i."""
        s = self.s
        for delim, strip in bodies:
            while True:
                if i > len(s):
                    raise Unparseable
                nl = s.find("\n", i)
                line = s[i : nl if nl >= 0 else len(s)]
                i = nl + 1 if nl >= 0 else len(s) + 1
                if (line.lstrip("\t") if strip else line) == delim:
                    break
                if nl < 0:
                    raise Unparseable
        return min(i, len(s))

    def heredoc_start(self, op_end: int, strip: bool) -> None:
        """After `<<` or `<<-` (ending at op_end): note the delimiter word."""
        delim, strip2, quoted, _ = self.read_delimiter(op_end)
        self.pending.append((delim, strip or strip2, quoted, len(self.commands)))

    def read_delimiter(self, op_end: int) -> tuple[str, bool, bool, int]:
        """The heredoc delimiter word after `<<` (index op_end): (word, `<<-`, any part quoted, index past it)."""
        s = self.s
        j = op_end
        strip = j < len(s) and s[j] == "-"
        if strip:
            j += 1
        while j < len(s) and s[j] in " \t":
            j += 1
        out: list[str] = []
        quoted = False
        while j < len(s) and s[j] not in " \t\n;|&<>()":
            c = s[j]
            if c in "'\"":
                k = s.find(c, j + 1)
                if k < 0:
                    raise Unparseable
                out.append(s[j + 1 : k])
                quoted = True
                j = k + 1
                continue
            if c == "\\" and j + 1 < len(s):
                quoted = True
                j += 1
                c = s[j]
            out.append(c)
            j += 1
        if not out:
            raise Unparseable
        return "".join(out), strip, quoted, j

    def operator(self, buf: list[str], st: dict[str, Any]) -> None:
        """At an unquoted `<`, `>` or `&>`: a word boundary. A file-descriptor number glued in front is part of it."""
        s = self.s
        if buf and not st["quoted"] and "".join(buf).isdigit():
            buf.clear()
        self.end_word(buf, st)
        m = _OPERATOR.match(s, self.i)
        if not m:
            raise Unparseable
        op = m.group()
        end = self.after_continuations(m.end()) if op in ("<", ">") else m.end()
        if op in ("<", ">") and s.startswith("(", end):  # process substitution: code, and a word of its own
            close = self.matching(end + 1, "(", ")")
            self.nested.append(s[end + 1 : close])
            self.cur.append(Word(PROCSUB, None, True, False))
            self.only_assign = False
            self.i = close + 1
            return
        if op in ("<<", "<<-"):
            self.heredoc_start(end, op == "<<-")
        self.cur.append(Word(op, None, False, False, True))
        self.only_assign = False
        self.i = end

    def run(self) -> list[Cmd]:
        s = self.s
        buf: list[str] = []
        st: dict[str, Any] = {"glob": None, "expands": False, "quoted": False}
        while self.i < len(s):
            c = s[self.i]
            if c in " \t\r":
                self.end_word(buf, st)
                self.i += 1
            elif c == "\n":
                self.end_word(buf, st)
                self.separator("\n")
                self.i += 1
                if self.pending:
                    self.heredoc_bodies()
            elif c == "\\":
                if s.startswith("\\\n", self.i):
                    self.i += 2
                    continue
                if self.i + 1 >= len(s):
                    raise Unparseable
                buf.append(s[self.i + 1])
                st["quoted"] = True
                self.i += 2
            elif c == "'":
                end = s.find("'", self.i + 1)
                if end < 0:
                    raise Unparseable
                buf.append(s[self.i + 1 : end])
                st["quoted"] = True
                self.i = end + 1
            elif c == '"':
                self.double(buf, st)
            elif c == "`":
                end = s.find("`", self.i + 1)
                if end < 0:
                    raise Unparseable
                self.nested.append(s[self.i + 1 : end])
                st["expands"] = True
                buf.append("\0")
                self.i = end + 1
            elif c == "$":
                self.dollar(buf, st)
            elif c == "#" and not buf and not st["quoted"]:
                end = s.find("\n", self.i)
                self.i = len(s) if end < 0 else end
            elif c in "<>" or (c == "&" and s.startswith("&>", self.i)):
                self.operator(buf, st)
            elif c in "()":
                self.end_word(buf, st)
                self.depth += 1 if c == "(" else -1
                self.separator(c)  # closes any command before it
                self.commands.append(Cmd([], self.last, c, c))
                self.last = c
                self.i += 1
            elif c in ";|&":
                self.end_word(buf, st)
                two = s[self.i : self.i + 2]
                sep = two if two in ("&&", "||", "|&", ";;") else c
                self.separator(";" if sep == ";;" else sep)
                self.i += len(sep)
            else:
                if c == "~" and not st["quoted"] and self.tilde_position(buf):
                    j = self.i + 1
                    if j >= len(s) or s[j] in "/ \t\n;|&)<>":
                        buf.append(self.home_text(st))
                        self.i += 1
                        continue
                    st["expands"] = True  # ~user
                if st["glob"] is None and (c in "*?[" or (c == "{" and self.brace_list())):
                    st["glob"] = len("".join(buf))
                buf.append(c)
                self.i += 1
        if self.pending:
            raise Unparseable
        self.end_word(buf, st)
        self.separator("")
        return self.commands

    @staticmethod
    def tilde_position(buf: list[str]) -> bool:
        """A `~` expands at the start of a word and after the `=` (or a `:`) of an assignment word."""
        if not buf:
            return True
        # Linear: only the last piece and the first few are looked at, never the whole buffer again.
        return buf[-1].endswith(("=", ":")) and bool(_ASSIGN.match("".join(buf[:64])))

    def brace_list(self) -> bool:
        end = self.s.find("}", self.i)
        if end < 0:
            return False
        inner = self.s[self.i + 1 : end]
        return "," in inner or ".." in inner

    def double(self, buf: list[str], st: dict[str, Any]) -> None:
        s = self.s
        self.i += 1
        st["quoted"] = True
        while True:
            if self.i >= len(s):
                raise Unparseable
            c = s[self.i]
            if c == '"':
                self.i += 1
                return
            if c == "\\" and self.i + 1 < len(s):
                nxt = s[self.i + 1]
                if nxt != "\n":
                    buf.append(nxt if nxt in '"\\$`' else "\\" + nxt)
                self.i += 2
            elif c == "$":
                self.dollar(buf, st, in_dq=True)
            elif c == "`":
                end = s.find("`", self.i + 1)
                if end < 0:
                    raise Unparseable
                self.nested.append(s[self.i + 1 : end])
                st["expands"] = True
                buf.append("\0")
                self.i = end + 1
            else:
                buf.append(c)
                self.i += 1


# -- zones -----------------------------------------------------------------------------------------------------------


class Zones:
    def __init__(self, home: str) -> None:
        self.home = norm(home)
        self.share = posixpath.join(self.home, ".local", "share")
        self.parents = {"/", TMP, self.home, posixpath.join(self.home, ".local"), self.share}

    def roots(self, path: str) -> str | None:
        """The shared root that `path` is at or below, else None."""
        if posixpath.dirname(path) == self.share and fnmatch.fnmatchcase(posixpath.basename(path), "*-dev"):
            return path
        if path.startswith(self.share + "/"):
            top = path[len(self.share) + 1 :].split("/", 1)[0]
            if fnmatch.fnmatchcase(top, "*-dev"):
                return posixpath.join(self.share, top)
        if path.startswith(TMP + "/"):
            top = path[len(TMP) + 1 :].split("/", 1)[0]
            if fnmatch.fnmatchcase(top, "claude-*"):
                return TMP + "/" + top
        return None

    def is_parent(self, path: str) -> bool:
        """The path is a zone's parent: the home or an ancestor of the home, `~/.local`, `~/.local/share`, /tmp, `/`."""
        return path in self.parents or path == "/" or self.home.startswith(path.rstrip("/") + "/")

    def agent_exact(self, path: str, root: str) -> bool:
        parts = path[len(root) :].strip("/").split("/") if path != root else []
        if posixpath.dirname(root) == TMP:  # a harness scratchpad parent, not a dev folder of a home that is under /tmp
            return len(parts) >= 4 and parts[2] == "scratchpad"
        # Strictly below agents/<name>/: the <name> folder itself (the root) is removed by the owner, in a batch.
        return len(parts) >= 3 and parts[0] == "agents" and parts[1] not in ("", ".", "..")

    def is_agent_root(self, path: str, root: str) -> bool:
        parts = path[len(root) :].strip("/").split("/") if path != root else []
        return posixpath.dirname(root) != TMP and len(parts) == 2 and parts[0] == "agents" and parts[1] != ""

    def judge(self, path: str, glob: bool) -> str:
        """'ok' (exact, under a per-agent folder), 'shared' (blocked), 'outside' (not our business)."""
        path = norm(path)
        root = self.roots(path)
        if root is not None:
            return "ok" if (not glob and self.agent_exact(path, root)) else "shared"
        if self.is_parent(path):
            return "shared"
        return "outside"


def resolve(word: Word, cwd: str | None) -> tuple[str, bool] | None:
    """(absolute path of the literal part, whether a glob follows), or None when it cannot be resolved."""
    text = word.text
    glob = word.glob is not None
    if glob:
        text = text[: word.glob]
        text = text[: text.rfind("/") + 1] if "/" in text else ""
    if "\0" in text:
        return None
    if text.startswith("/"):
        return norm(text), glob
    if cwd is None:
        return None
    return norm(posixpath.join(cwd, text or ".")), glob


# -- the check -------------------------------------------------------------------------------------------------------


class Prefix(NamedTuple):
    at: int  # where the command word is
    chdir: tuple[str | None] | None  # a directory change by `env -C` or `sudo -D`: (resolved directory or None)
    split: str | None  # `env -S` text, to be scanned as a command line
    assigns: tuple[Word, ...] = ()  # the NAME=value words in front of the command (also those after `env`)


class Checker:
    def __init__(self, home: str, cwd: str | None, scan_home: str | None) -> None:
        self.home = home
        self.scan_home = scan_home
        self.zones = Zones(home)
        self.cwd = norm(cwd) if cwd and cwd.startswith("/") else None
        self.started_in_zone = self._path_in_zone(self.cwd)
        self.seen_cwds: list[str] = [self.cwd] if self.cwd is not None else []
        self.cd_failed_fallthrough = False  # a `cd` that may fail while a subsequent command can still run
        self.mentions_zone = False
        self.zone_named = False  # the text names a zone (as written, or with quotes and backslashes removed)
        self.plain = False  # the text holds a delete word as written
        self.git_env = False  # the text sets GIT_DIR, GIT_WORK_TREE or GIT_CONFIG*
        self.exec_env = False  # the text names a program-running git variable (GIT_SSH_COMMAND, GIT_EXEC_PATH, ...)
        self.created: set[str] = set()  # targets an earlier command of this line wrote (so they exist by now)
        self.unknown_write = False  # an earlier command wrote somewhere that could not be resolved
        self.moved = False  # the command being checked changed the shell's directory
        self.assigns: tuple[Word, ...] = ()
        self.bodies: tuple[str, ...] = ()  # heredoc bodies fed to the command being checked
        self.here: tuple[Word, ...] = ()  # here-string words fed to it
        self.fd_in = False  # its standard input is a descriptor (`<&3`)
        self.upstream: tuple[Cmd, ...] | None = None  # the earlier stages of the pipeline it reads from (None: none)
        self.standalone = False
        self.pure_git_line = False  # top-level line contains only sequential `cd`/`git` without writes or substitutions
        self.depth = 0  # nesting depth of the command being checked (handlers that scan text need it)

    def near_zone(self) -> bool:
        """Is a zone in sight: named in the command, or the working directory in one or above one?"""
        if self.mentions_zone or self.zone_named:
            return True
        return self.cwd is not None and (self.zones.roots(self.cwd) is not None or self.zones.is_parent(self.cwd))

    def blind(self) -> bool:
        """Is there a reason to doubt an expansion we cannot read: a zone in the command, or no safe directory?"""
        return self.near_zone() or self.cwd is None

    def judge_word(self, word: Word, recursive: bool) -> Finding | None:
        shown = word.text.replace("\0", "?").replace(self.home, "~")[:120]
        resolved = resolve(word, self.cwd)
        if resolved is None:
            if recursive or not word.quoted or word.glob is not None or self.blind():
                return Finding(
                    "a target that cannot be resolved (an expansion, or a relative path after an unfollowed cd)",
                    shown,
                )
            return None
        path, glob = resolved
        if self.zones.judge(path, glob) != "shared":
            return None
        return self.shared_finding(word, path, shown)

    def shared_finding(self, word: Word, path: str, shown: str) -> Finding:
        if word.glob is not None:
            return Finding("a glob inside a shared dev directory", shown)
        root = self.zones.roots(path)
        if self.zones.is_parent(path) or path == root:
            return Finding("removal of a shared dev directory or one of its parents", shown)
        if root is not None and self.zones.is_agent_root(path, root):
            return Finding("removal of an agent folder root", shown, "agent-root")
        return Finding("a path in a shared dev directory outside a per-agent folder", shown)

    def judge_soft(self, word: Word) -> Finding | None:
        """For programs other than the deleters (a redirection, mv, truncate...): a target that cannot be resolved only
        counts when a zone is in sight or the working directory is inside one."""
        shown = word.text.replace("\0", "?").replace(self.home, "~")[:120]
        resolved = resolve(word, self.cwd)
        if resolved is None:
            if self.near_zone():
                return Finding("a target that cannot be resolved (an expansion, or a relative path)", shown)
            return None
        path, glob = resolved
        if self.zones.judge(path, glob) != "shared":
            return None
        return self.shared_finding(word, path, shown)

    @staticmethod
    def drop_redirects(words: list[Word]) -> list[Word]:
        out: list[Word] = []
        skip = False
        for w in words:
            if skip:
                skip = False
            elif w.redir:
                skip = True
            else:
                out.append(w)
        return out

    def prefix(self, words: list[Word]) -> Prefix:
        """Skip leading assignments, keywords and transparent wrappers; find the command word."""
        i = 0
        chdir: tuple[str | None] | None = None
        assigns: list[Word] = []
        while i < len(words):
            w = words[i]
            # an assignment is one whether or not its value is quoted (`NAME='a b' rm`); a quoted keyword is a command
            if _ASSIGN.match(w.text) or (not w.quoted and w.text in _KEYWORDS):
                if _ASSIGN.match(w.text):
                    assigns.append(w)
                i += 1
            elif posixpath.basename(w.text) in WRAPS and not w.expands:
                name = posixpath.basename(w.text)
                i += 1
                takes = WRAPS[name]
                while i < len(words):
                    nxt = words[i]
                    t = nxt.text
                    flag = "-C" if name == "env" else "-D"
                    if (nxt.expands or nxt.glob is not None) and not (
                        _ASSIGN.match(t) or t in takes or t.startswith("-")
                    ):
                        break  # the command word itself is built from an expansion: simple() decides what that means
                    if name == "env" and self.is_split(t):
                        return Prefix(i, chdir, self.split_text(words, i), tuple(assigns))
                    if name == "flock" and (t in ("-c", "--command") or t.startswith("--command=")):
                        return Prefix(i, chdir, self.flock_text(words, i), tuple(assigns))
                    if name in ("env", "sudo") and (t in (flag, "--chdir") or t.startswith("--chdir=")):
                        if t.startswith("--chdir="):
                            chdir = self.chdir_of(Word(t.split("=", 1)[1], None, False, False))
                            i += 1
                        else:
                            if i + 1 >= len(words):
                                raise Unparseable
                            chdir = self.chdir_of(words[i + 1])
                            i += 2
                    elif name == "env" and t.startswith("-C") and not t.startswith("--") and len(t) > 2:
                        chdir = self.chdir_of(Word(t[2:], None, False, False))
                        i += 1
                    elif t in takes:
                        i += 2
                    elif (
                        t.startswith("-")
                        or _ASSIGN.match(t)
                        or (_NUMBERISH.fullmatch(t) and name in ("timeout", "nice"))
                    ):
                        if _ASSIGN.match(t):
                            assigns.append(nxt)
                        i += 1
                    else:
                        break
                if name in POSITIONAL and i < len(words):
                    i += 1
                    if (
                        name == "flock"
                        and i < len(words)
                        and (words[i].text in ("-c", "--command") or words[i].text.startswith("--command="))
                    ):
                        return Prefix(i, chdir, self.flock_text(words, i), tuple(assigns))
            else:
                break
        return Prefix(i, chdir, None, tuple(assigns))

    @staticmethod
    def flock_text(words: list[Word], i: int) -> str:
        """The command string of `flock ... -c <command>` (the shell runs it)."""
        t = words[i].text
        if t.startswith("--command="):
            return t.split("=", 1)[1]
        if i + 1 >= len(words):
            raise Unparseable
        return words[i + 1].text

    @staticmethod
    def is_split(t: str) -> bool:
        return t in ("-S", "--split-string") or t.startswith("--split-string=") or (t.startswith("-S") and len(t) > 2)

    @staticmethod
    def split_text(words: list[Word], i: int) -> str:
        """The command line `env -S` builds: its string, then the remaining words (quoted unless they hold a glob)."""
        t = words[i].text
        if t in ("-S", "--split-string"):
            if i + 1 >= len(words) or words[i + 1].expands:
                raise Unparseable
            value, rest = words[i + 1].text, words[i + 2 :]
        elif t.startswith("--split-string="):
            value, rest = t.split("=", 1)[1], words[i + 1 :]
        else:
            value, rest = t[2:], words[i + 1 :]
        parts = [value]
        for r in rest:
            parts.append(r.text if r.glob is not None else shlex.quote(r.text))
        return " ".join(parts)

    @staticmethod
    def chdir_from(cwd: str | None, word: Word) -> str | None:
        if word.expands or word.glob is not None:
            return None
        res = resolve(word, cwd)
        return res[0] if res else None

    def chdir_of(self, word: Word) -> tuple[str | None]:
        return (self.chdir_from(self.cwd, word),)

    def note_written(self, word: Word) -> None:
        """An earlier command of this line writes `word`: from now on that target exists (or may, if unplaced)."""
        resolved = resolve(word, self.cwd)
        if resolved is None or resolved[1]:
            self.unknown_write = True
        else:
            self.created.add(resolved[0])

    def literal_agent_prefix(self, word: Word) -> bool:
        """The written part of the target, before its first unknown piece, already lies strictly below an agent folder
        or the scratchpad (`$HOME/.../agents/me/work/$name`). A known limit: the unknown piece could hold `..`."""
        head = word.text.split("\0", 1)[0]
        if not head.startswith("/") or ".." in head.split("/"):
            return False
        return self.zones.judge(posixpath.join(norm(head.rsplit("/", 1)[0] or "/"), "x"), False) == "ok"

    def existing_shared(self, word: Word) -> Finding | None:
        """For a redirection, `tee`, `cp` onto a file and the in-place editors: a target in a shared zone that exists,
        or that an earlier command of this same line created or may have created. Creating a brand-new file truncates
        nothing. A target that cannot be resolved follows the soft rule (judged when a zone is in sight)."""
        shown = word.text.replace("\0", "?").replace(self.home, "~")[:120]
        resolved = resolve(word, self.cwd)
        if resolved is None:
            if self.near_zone() and not self.literal_agent_prefix(word):
                return Finding("a target that cannot be resolved (an expansion, or a relative path)", shown)
            return None
        path, glob = resolved
        if self.zones.judge(path, glob) != "shared":
            return None
        if not glob and not (path in self.created or self.unknown_write or os.path.lexists(path)):
            return None
        return self.shared_finding(word, path, shown)

    def redirections(self, words: list[Word]) -> Finding | None:
        """A `>`, `>|` or `&>` truncates its target (`: > file`, `echo x > file`); `>>` appends and is not judged. A
        target that does not exist yet is only created, unless an earlier command of this line made it."""
        for n, w in enumerate(words):
            if not w.redir or n + 1 >= len(words):
                continue
            target = words[n + 1]
            writes = w.text in (">", ">|", "&>", ">>", "&>>", "<>") or (
                w.text == ">&" and not target.text.isdigit() and target.text != "-"
            )
            if not writes:
                continue
            if w.text != ">>" and w.text != "&>>":
                found = self.existing_shared(target)
                if found:
                    return Finding("a redirection that truncates " + found.reason, found.target, found.hint)
            self.note_written(target)
        return None

    def command(self, words: list[Word], depth: int, *, recursed: bool = False) -> Finding | None:
        if not recursed:  # a multicall binary hands the SAME redirections to the command it runs
            self.here = tuple(
                words[n + 1] for n, w in enumerate(words) if w.redir and w.text == "<<<" and n + 1 < len(words)
            )
            self.fd_in = any(
                w.redir and w.text == "<&" and n + 1 < len(words) and words[n + 1].text.isdigit()
                for n, w in enumerate(words)
            )
        found = self.redirections(words)
        if found:
            return found
        words = self.drop_redirects(words)
        pre = self.prefix(words)
        if pre.split is not None:
            split = pre.split
            return self.in_cwd(pre.chdir, lambda: self.nested_text(split, depth))
        if pre.at >= len(words):
            if self.sudo_shell(words):  # `sudo -s` / `sudo -i` with no command: a shell reading standard input
                return self.stdin_program(depth, program_runs_sh=True)
            return None
        rest = words[pre.at :]
        self.assigns = pre.assigns
        return self.in_cwd(pre.chdir, lambda: self.simple(rest, depth))

    @staticmethod
    def sudo_shell(words: list[Word]) -> bool:
        """`sudo` given -s, -i (or --shell, --login), possibly bundled (`-Es`), and left with no command to run."""
        seen = False
        for w in words:
            t = w.text
            if posixpath.basename(t) == "sudo" and not w.expands:
                seen = True
            elif seen and (t in ("--shell", "--login") or re.fullmatch(r"-[a-zA-Z]*[si][a-zA-Z]*", t)):
                return True
        return False

    def _record_cwd(self, path: str | None) -> None:
        if path is not None and path not in self.seen_cwds:
            self.seen_cwds.append(path)

    def in_cwd(self, chdir: tuple[str | None] | None, fn: Callable[[], Finding | None]) -> Finding | None:
        """Run fn with the working directory a wrapper such as `env -C` sets for the command it runs."""
        if chdir is None:
            return fn()
        saved = self.cwd
        self.cwd = chdir[0]
        self._record_cwd(self.cwd)
        try:
            return fn()
        finally:
            self.cwd = saved

    def args_touch_zone(self, args: list[Word]) -> bool:
        """Does any argument name a shared zone, or a path in the working directory when that is inside one?"""
        for a in args:
            if a.text.startswith("-") and not a.quoted:
                continue
            resolved = resolve(a, self.cwd)
            if resolved is None:
                if _ZONE_WORDS.search(a.text) and "/scratchpad/" not in a.text and "/agents/" not in a.text:
                    return True
                if self.cwd is not None and (self.zones.roots(self.cwd) is not None or self.zones.is_parent(self.cwd)):
                    return True  # an argument it cannot place, from a directory in or above a zone
            elif self.zones.judge(*resolved) == "shared":
                return True
        return False

    def simple(self, words: list[Word], depth: int) -> Finding | None:
        head = words[0]
        if head.expands or (head.glob is not None and head.text not in ("[", "[[")):
            # A command built from an expansion cannot be shown not to delete. It is refused when one of ITS OWN
            # arguments points into (or cannot be told from) a shared zone; a zone named elsewhere in the line does
            # not make every unknown command word suspect. An unquoted expanding head can also expand to zero words,
            # turning a following `git` word into the real command after running a substitution.
            tail = self.drop_redirects(words[1:])
            if self.args_touch_zone(tail) or (
                not head.quoted
                and self.near_zone()
                and any(not w.expands and posixpath.basename(w.text) == "git" for w in tail)
            ):
                raise UnknownCommand
            return None
        self.depth = depth
        if any(ch.isspace() for ch in head.text):
            # a command word that holds blanks (`sudo -s 'rm -rf x'`): a shell reads it as a command line
            return self.nested_text(" ".join(w.text for w in words), depth)
        name = posixpath.basename(head.text)
        args = words[1:]
        if name in ("cd", "pushd"):
            self.follow_cd(args)
            return None
        if name == "popd":
            self.cwd = None
            self.moved = True
            return None
        if name in SHELLS:
            return self.shell(args, depth)
        if name in ("su", "script"):
            if self.c_body(args) is None:  # no -c: it starts a shell that reads its commands from standard input
                return self.stdin_program(depth, program_runs_sh=True)
            return self.shell_c(args, depth)
        if name in ("source", "."):
            return self.source(args, depth)
        if name in ("busybox", "toybox"):
            if not args:
                return None
            if depth >= MAX_DEPTH:
                raise Unparseable
            return self.command(args, depth + 1, recursed=True)
        if name == "watch":
            return self.watch(args, depth)
        if name == "eval":
            return self.nested_text(" ".join(a.text for a in args), depth)
        if name in ("xargs", "parallel"):
            return self.xargs(args, depth)
        if name == "find":
            return self.find(args)
        if name in DELETERS:
            return self.delete(args, extra_dynamic=False)
        if name == "git":
            return self.git(args, head)
        base = name.rstrip("0123456789.")
        if base in ("python", "pypy", "python-config"):
            base = "python"
        handler = {
            "truncate": self.truncate,
            "rsync": self.rsync,
            "tar": self.tar,
            "mv": self.mv,
            "cp": self.cp,
            "dd": self.dd,
            "tee": self.tee,
            "touch": self.touch,
            "sed": self.sed,
            "perl": self.perl,
            "ed": self.ed,
            "awk": self.awk,
            "gawk": self.awk,
            "mawk": self.awk,
            "nawk": self.awk,
            "install": self.install,
            "ln": self.ln,
            "python": self.interpreter,
            "ruby": self.interpreter,
            "node": self.interpreter,
            "nodejs": self.interpreter,
            "php": self.interpreter,
            "lua": self.interpreter,
        }.get(base if base in ("python", "ruby", "node", "nodejs", "php", "lua") else name)
        return handler(args) if handler else None

    @staticmethod
    def long_is(text: str, full: str, minimum: int = 3) -> bool:
        """Is `text` a GNU-style long option that is `--full` or an abbreviation of it (at least `minimum` letters)?"""
        if not text.startswith("--"):
            return False
        name = text[2:].split("=", 1)[0]
        return len(name) >= minimum and full.startswith(name)

    @classmethod
    def operands(cls, args: list[Word], takes: frozenset[str]) -> tuple[list[Word], list[Word]]:
        """(operands, values of the options in `takes`): words that are not options, and what those options consumed.
        A long option in `takes` also matches by abbreviation (`--target-dir` for `--target-directory`)."""
        out: list[Word] = []
        values: list[Word] = []
        longs = [t[2:] for t in takes if t.startswith("--")]
        after_dd = False
        skip = False
        for a in args:
            t = a.text
            if skip:
                values.append(a)
                skip = False
            elif not after_dd and not a.quoted and t == "--":
                after_dd = True
            elif not after_dd and t.startswith("-") and len(t) > 1:
                if t in takes or (t.startswith("--") and "=" not in t and any(cls.long_is(t, f) for f in longs)):
                    skip = True
                elif t.startswith("--") and "=" in t and any(cls.long_is(t, f) for f in longs):
                    values.append(Word(t.split("=", 1)[1], None, a.expands, a.quoted))
            else:
                out.append(a)
        return out, values

    def judge_all(self, words: list[Word]) -> Finding | None:
        for w in words:
            found = self.judge_soft(w)
            if found:
                return found
        return None

    def judge_existing_all(self, words: list[Word]) -> Finding | None:
        for w in words:
            found = self.existing_shared(w)
            if found:
                return found
        return None

    # git -----------------------------------------------------------------------------------------------------

    @staticmethod
    def _safe_git_c_option(cfg: Word) -> bool:
        """Allow `-c key=value` in agent worktrees only for exact lowercase identity keys with printable values."""
        if cfg.expands or cfg.glob is not None:
            return False
        key, sep, value = cfg.text.partition("=")
        if not sep or key not in GIT_SAFE_CONFIG_KEYS or len(value) > MAX_SAFE_CONFIG_VALUE:
            return False
        return not any(ord(ch) < 0x20 or ord(ch) == 0x7F or unicodedata.category(ch).startswith("C") for ch in value)

    def git(self, args: list[Word], git_cmd: Word | None = None) -> Finding | None:
        """Only a short list of subcommands that cannot change a work tree is passed. Anything else (clean, reset,
        checkout, rm, stash, an alias, an unknown option) is judged by the tree it would run in."""
        base = self.cwd
        unknown = False
        lost = False  # a `-C` directory that could not be resolved
        real_base: str | None = os.path.realpath(self.cwd) if self.cwd else None  # where git really stands (symlinks)
        c_parent = False  # a `-C` directory with a `..` segment
        redirected = False  # --work-tree, --git-dir, --namespace, --super-prefix, --bare
        zone_target = False  # `--git-dir`, `--work-tree`, `GIT_DIR`, or `git config -f` pointing into a zone
        configs: list[Word] = []  # the values of `-c key=value`
        moved_git = False  # a global option that moves the work tree, the repository or the configuration
        env_configs: list[str] = []  # the values of `--config-env key=ENVVAR`
        i = 0
        while i < len(args):
            t = args[i].text
            if t == "-C" and i + 1 < len(args):
                base = self.chdir_from(base, args[i + 1])
                lost = lost or base is None
                real_base = self.real_join(real_base, args[i + 1].text, base)
                c_parent = c_parent or bool(_PARENT_SEGMENT.search(args[i + 1].text))
                i += 2
            elif t.startswith("-C") and len(t) > 2:  # the attached form, `-C<dir>`
                attached = Word(t[2:], shifted(args[i].glob), args[i].expands, args[i].quoted)
                base = self.chdir_from(base, attached)
                lost = lost or base is None
                real_base = self.real_join(real_base, t[2:], base)
                c_parent = c_parent or bool(_PARENT_SEGMENT.search(t[2:]))
                i += 1
            elif t == "-c":
                if i + 1 >= len(args):
                    moved_git = True
                    unknown = True
                    i += 1
                else:
                    cfg = args[i + 1]
                    configs.append(cfg)
                    if not self._safe_git_c_option(cfg):
                        moved_git = True
                    i += 2
            elif t.startswith("-c") and len(t) > 2:  # the attached form, `-c<key>=<value>`
                cfg = Word(t[2:], shifted(args[i].glob), args[i].expands, args[i].quoted)
                configs.append(cfg)
                if not self._safe_git_c_option(cfg):
                    moved_git = True
                i += 1
            elif t in ("--exec-path", "--namespace", "--super-prefix", "--config-env") and i + 1 < len(args):
                moved_git = True
                redirected = redirected or t in ("--namespace", "--super-prefix")
                if t == "--config-env":
                    env_configs.append(args[i + 1].text)
                i += 2
            elif t.startswith("--config-env="):
                env_configs.append(t.split("=", 1)[1])
                moved_git = True
                i += 1
            elif t.startswith(("--work-tree=", "--git-dir=")):
                moved_git = True
                redirected = True
                val_word = Word(t.split("=", 1)[1], None, args[i].expands, args[i].quoted)
                zone_target = zone_target or self._word_targets_zone(val_word, base)
                if t.startswith("--work-tree="):
                    base = self.chdir_of(Word(t.split("=", 1)[1], None, False, False))[0]
                i += 1
            elif t in ("--work-tree", "--git-dir") and i + 1 < len(args):
                moved_git = True
                redirected = True
                zone_target = zone_target or self._word_targets_zone(args[i + 1], base)
                if t == "--work-tree":
                    base = self.chdir_of(args[i + 1])[0]
                i += 2
            elif t.startswith("--"):
                opt = t.split("=", 1)[0]
                if opt not in GIT_GLOBAL_LONG:
                    unknown = True
                if opt == "--paginate":
                    if not trust.path_all_trusted_dirs(os.environ.get("PATH")):
                        moved_git = True
                elif opt not in ("--no-pager", "--no-optional-locks", "--no-advice"):
                    moved_git = True  # fail closed: only the plain presentation options keep the root fast path
                    redirected = redirected or opt in ("--bare", "--namespace", "--super-prefix")
                i += 1
            elif t.startswith("-") and t not in ("-p", "-P", "-h", "-v"):
                unknown = True
                i += 1
            elif t.startswith("-"):
                if t == "-p" and not trust.path_all_trusted_dirs(os.environ.get("PATH")):
                    moved_git = True
                i += 1
            else:
                break
        sub = args[i].text if i < len(args) else ""
        # A setting that names a program (`-c core.pager=...`, `-c alias.x=!...`, GIT_PAGER=...) runs it, whatever the
        # subcommand: read its text like a command line.
        for cfg in configs:
            key, _, value = cfg.text.partition("=")
            if value and (_GIT_EXEC_KEY.search(key) or value.startswith("!") or cfg.expands):
                found = self.nested_text(value.removeprefix("!"), self.depth)
                if found:
                    return found
        found = self.git_env_config(env_configs)
        if found:
            return found
        for assign in self.assigns:
            name, _, value = assign.text.partition("=")
            if value and name in _GIT_EXEC_ENV:
                found = self.nested_text(value, self.depth)
                if found:
                    return found
        rest = args[i + 1 :]
        if self.git_env and self.near_zone():
            zone_target = True
        for assign in self.assigns:
            name, _, value = assign.text.partition("=")
            if name in _GIT_PATH_ENV_VARS and self._word_targets_zone(
                Word(value, None, assign.expands, assign.quoted), base
            ):
                zone_target = True
        for env_name in _GIT_PATH_ENV_VARS:
            env_val = os.environ.get(env_name)
            if env_val and self._word_targets_zone(Word(env_val, None, False, False), base):
                zone_target = True
        if sub == "config":
            for k, word in enumerate(rest):
                if word.text == "--":
                    break
                if word.text == "-f" and k + 1 < len(rest):
                    zone_target = zone_target or self._config_file_targets_zone(rest[k + 1], base)
                elif word.text.startswith("-f") and len(word.text) > 2:
                    attached = Word(word.text[2:], shifted(word.glob), word.expands, word.quoted)
                    zone_target = zone_target or self._config_file_targets_zone(attached, base)
                elif word.text.startswith("--"):
                    opt, eq, val = word.text[2:].partition("=")
                    if self.abbreviates(opt, "file", 3):
                        target_w = (
                            Word(val, None, word.expands, word.quoted)
                            if eq
                            else (rest[k + 1] if k + 1 < len(rest) else None)
                        )
                        if target_w is not None:
                            zone_target = zone_target or self._config_file_targets_zone(target_w, base)
        if zone_target:
            return Finding(f"`git {sub}` targeting a protected zone via git path override or environment", "")
        folder = self.agent_folder(base) or self.agent_folder(real_base)
        if folder and (
            lost or moved_git or c_parent or real_base != base or not self.agent_git_context_ok(folder, git_cmd, base)
        ):
            return Finding(f"`git {sub}` in an agent worktree with an unverified repository or environment", "")
        in_shared_zone = (base is not None and self.zones.roots(base) is not None) or (
            real_base is not None and self.zones.roots(real_base) is not None
        )
        cwd_in_zone = self.started_in_zone or self._path_in_zone(self.cwd)
        if (
            folder is None
            and (in_shared_zone or cwd_in_zone)
            and not unknown
            and sub in GIT_SAFE
            and (
                lost
                or moved_git
                or c_parent
                or real_base != base
                or base is None
                or not self._shared_git_safe_ok(base, git_cmd)
            )
        ):
            return Finding(f"`git {sub}` in a shared zone with an unverified repository or environment", "")
        if (
            (folder is not None or in_shared_zone or cwd_in_zone)
            and sub == "config"
            and not self._git_config_readonly_ok(rest)
        ):
            return Finding("mutating `git config` in a shared or agent zone is not allowed", "")
        if not unknown and sub in GIT_SAFE:
            return self.git_safe(sub, rest, base, lost)
        if (
            not unknown
            and not lost
            and not moved_git
            and self.agent_git_ok(sub, rest, base, real_base, c_parent, git_cmd)
        ):
            return None
        if self.escapes_agent_folder(lost or redirected or base != self.cwd, redirected or lost, real_base):
            return Finding("`git " + (sub or "?") + "` aimed outside its own agent folder by a redirecting option", "")
        dry = False
        pathspecs: list[Word] = []
        if sub == "clean" and not unknown:
            dry, pathspecs = self.clean_options(rest)
            if dry:
                return None  # a dry run removes nothing
        if lost:
            return Finding("`git -C` with a directory that could not be resolved", "")
        saved = self.cwd
        self.cwd = base
        try:
            env_set = self.git_env or any(_GIT_ENV.match(a.text) for a in self.assigns)
            # the work tree may come from GIT_WORK_TREE or GIT_DIR: it cannot be told, so a zone in sight decides
            if env_set and self.near_zone():
                return Finding("a git command whose work tree is set by the environment, aimed near a zone", "")
            if pathspecs:
                return self.judge_all(pathspecs)
            if base is None:
                if self.near_zone():
                    return Finding("`git " + (sub or "?") + "` in a working directory that could not be followed", "")
                return None
            found = self.judge_soft(Word(".", None, False, False))
            return Finding("`git " + (sub or "?") + "` in " + found.reason, found.target, found.hint) if found else None
        finally:
            self.cwd = saved

    @staticmethod
    def real_join(real: str | None, text: str, base: str | None) -> str | None:
        """Where a `-C <text>` really leads from `real`: git follows each symlink before it resolves a `..`, so the
        answer comes from the real file system and not from the lexical path."""
        if real is None or base is None or "\0" in text or text.startswith("~"):
            return None
        return os.path.realpath(posixpath.join(real, text))

    def _path_in_zone(self, path: str | None) -> bool:
        """True when `path` (lexical or real) lies inside a shared `*-dev`, `/tmp/claude-*`, or agent zone."""
        if path is None:
            return False
        return (
            self.agent_folder(path) is not None
            or self.zones.roots(path) is not None
            or self.zones.roots(os.path.realpath(path)) is not None
        )

    def agent_folder(self, path: str | None) -> str | None:
        """Return the enclosing lexical agent folder. Callers check symlinks separately."""
        if path is None:
            return None
        root = self.zones.roots(path)
        if root is None or posixpath.dirname(root) == TMP:
            return None
        parts = path[len(root) :].strip("/").split("/")
        if len(parts) < 2 or parts[0] != "agents" or not parts[1]:
            return None
        return posixpath.join(root, "agents", parts[1])

    def escapes_agent_folder(self, moved: bool, hard: bool, real_base: str | None) -> bool:
        """A redirected git (`-C`, `--work-tree`, `--git-dir`, `--namespace`, `--super-prefix`) run from inside a shared
        zone that does not end up, for real, inside the caller's own agent folder. It would be judged by the
        directory it names, which can lie outside every zone: fail closed instead."""
        if self.cwd is None or self.zones.roots(self.cwd) is None:
            return False
        if self.cwd and real_base != os.path.realpath(self.cwd):
            moved = True
        if not moved:
            return False
        if hard or real_base is None:
            return True
        folder = self.agent_folder(self.cwd)
        if folder is None or os.path.realpath(folder) != folder:
            return True
        return not (real_base == folder or real_base.startswith(folder + "/"))

    def agent_git_ok(
        self,
        sub: str,
        rest: list[Word],
        base: str | None,
        real_base: str | None = None,
        c_parent: bool = False,
        git_cmd: Word | None = None,
    ) -> bool:
        """A per-worktree git command aimed at the caller's own canonical agent folder root (`cwd` at `base`, a
        subdirectory of `base` targeting `base` via `-C`, or after `cd <base>`), with vetted subcommand arguments and a
        verified git executable, PATH/helper set, environment, and repository config/hooks. Anything doubtful returns
        False, and the caller then judges it as before."""
        if sub not in GIT_AGENT_ROOT_OK or base is None or self.cwd is None:
            return False
        if base != self.agent_folder(base) or self.agent_folder(self.cwd) != base:
            return False
        real_cwd = os.path.realpath(self.cwd)
        if real_cwd != base and not real_cwd.startswith(base + "/"):
            return False
        if self.escapes_agent_folder(base != self.cwd, False, real_base):
            return False
        if c_parent or real_base != base or os.path.realpath(base) != base:
            return False  # a `..` in `-C`, or a symlink between the lexical and the real directory
        root = self.zones.roots(base)
        if root is None or not self.zones.is_agent_root(base, root):
            return False
        if not self.agent_git_context_ok(base, git_cmd):
            return False
        skip = self.git_strategy_skip(sub, rest)
        if skip is None or not self.agent_git_args(sub, rest):
            return False
        if sub == "rebase":
            if (self.assigns or not self.standalone) and any(
                self.long_is(a.text, action, 1) for a in rest for action in GIT_REBASE_RESUME
            ):
                return False
            return self.git_rebase_ok(base)
        return self.pull_remote_ok(base, rest, skip) if sub == "pull" else True

    def _outside_home_and_base(self, path: str, base: str) -> bool:
        """Require `path` to stay strictly outside HOME and the worktree (both lexical and real paths)."""
        target = norm(path)
        for forbidden in (self.home, os.path.realpath(self.home), base, os.path.realpath(base)):
            root = norm(forbidden)
            if root == "/":
                continue
            prefix = root.rstrip("/") + "/"
            if target == root or target.startswith(prefix):
                return False
        return True

    @staticmethod
    def _find_git_repo_root(base: str) -> tuple[bool, str | None]:
        """Walk upward from `base` looking for a `.git` entry without following symlinks.

        Returns `(True, repo_root)` on the nearest non-symlink `.git` dir/file, `(True, None)` when no `.git` exists
        at any ancestor up to `/`, or `(False, None)` on a symlinked `.git`, non-absolute path, or OSError."""
        cur = norm(base)
        if not cur.startswith("/"):
            return False, None
        while True:
            dot = posixpath.join(cur, ".git")
            try:
                info = os.lstat(dot)
            except FileNotFoundError:
                parent = posixpath.dirname(cur)
                if parent == cur:
                    return True, None
                cur = parent
                continue
            except OSError:
                return False, None
            if stat.S_ISLNK(info.st_mode):
                return False, None
            return True, cur

    def _git_exec_env_and_path_ok(self, base: str, git_cmd: Word | None) -> bool:
        """Shared environment, PATH, executable, helper-shadow, and single-git checks for agent and shared zones."""
        if self.git_env or self.exec_env:
            return False
        if any(name.startswith("LD_") for name in os.environ):
            return False
        for assign in self.assigns:
            name = assign.text.partition("=")[0]
            if (
                name == "PATH"
                or _GIT_ENV.match(name)
                or name in _GIT_EXEC_ENV
                or name.startswith("LD_")
                or _GIT_RISK_ENV.fullmatch(name)
            ):
                return False
        for name, value in os.environ.items():
            if name in ("GIT_EXEC_PATH", "GIT_TEMPLATE_DIR") or _GIT_ENV.fullmatch(name):
                return False
            if name in _GIT_EXEC_ENV and not self._benign_git_env_ok(name, value, base):
                return False
        path_env = os.environ.get("PATH")
        if not (_safe_path_env(base) and self._trusted_git_cmd_ok(git_cmd, base)):
            return False
        if not trust.no_untrusted_git_helpers_on_path(path_env):
            return False
        return trust.path_all_trusted_dirs(path_env) or self.pure_git_line

    def _git_global_config_paths(self) -> list[tuple[str, bool]]:
        """Non-repository git configuration files read for `$HOME`, `$XDG_CONFIG_HOME`, and `/etc/gitconfig`."""
        paths = [
            (posixpath.join(self.home, ".gitconfig"), False),
            (posixpath.join(self.home, ".config", "git", "config"), False),
        ]
        xdg = os.environ.get("XDG_CONFIG_HOME")
        if xdg:
            paths.append((posixpath.join(xdg, "git", "config"), False))
        paths.append((SYSTEM_GITCONFIG, False))
        return paths

    def _git_config_list_ok(self, paths: list[tuple[str, bool]], base: str) -> bool:
        """Validate every git configuration file in `paths`, including explicit-path credential helper binaries."""
        for path, repo in paths:
            entries = self.git_config_file(path)
            if entries is None:
                return False
            for section, sub_section, key, value in entries:
                if self.git_entry_bad(section, sub_section, key, value, repo):
                    return False
                if section == "credential" and key == "helper" and value.startswith("!/"):
                    helper_bin = value[1:].split(None, 1)[0]
                    if os.path.lexists(helper_bin):
                        resolved = trust.trusted_system_executable_path(helper_bin)
                        if resolved is None or not self._outside_home_and_base(resolved, base):
                            return False
        return True

    def _verify_git_repo_at(self, path: str) -> bool:
        """Validate the nearest `.git` ancestor of `path` (if any), else global/system git config."""
        ok, repo_root = self._find_git_repo_root(path)
        if not ok:
            return False
        if repo_root is not None:
            return self.git_repo_ok(repo_root)
        return self._git_config_list_ok(self._git_global_config_paths(), path)

    def _shared_git_safe_ok(self, base: str, git_cmd: Word | None) -> bool:
        """For `GIT_SAFE` subcommands run in or started from a shared `*-dev`, `/tmp/claude-*`, or agent zone (when
        `folder is None`, with `started_in_zone` retained across `env -C`, `cd`, subshells, wrappers, nested shells,
        and `git -C` redirects): fail closed if an earlier `cd` could fail with fallthrough, enforce the same
        environment, PATH, executable, helper-shadow, single-git, and HOME/XDG checks as `agent_git_context_ok`, and
        validate every visited cwd (`seen_cwds`) plus `base` against its nearest `.git` ancestor or global config."""
        if self.cd_failed_fallthrough:
            return False
        if not (self._git_exec_env_and_path_ok(base, git_cmd) and self.git_home_ok()):
            return False
        return all(self._verify_git_repo_at(path) for path in dict.fromkeys([*self.seen_cwds, base]))

    def _trusted_system_cmd_ok(self, cmd: str, base: str) -> bool:
        """Require `cmd` to resolve on PATH to a root-owned system executable outside HOME and the worktree."""
        resolved = trust.trusted_path_executable(cmd, os.environ.get("PATH"))
        return resolved is not None and self._outside_home_and_base(resolved, base)

    def _trusted_git_cmd_ok(self, git_cmd: Word | None, base: str) -> bool:
        """Verify the invoked git executable: bare `git` via PATH, or an explicit absolute root-owned system path."""
        if git_cmd is None:
            return self._trusted_system_cmd_ok("git", base)
        if git_cmd.expands or git_cmd.glob is not None:
            return False
        text = git_cmd.text
        if text == "git":
            return self._trusted_system_cmd_ok("git", base)
        if "/" in text:
            if not os.path.isabs(text) or posixpath.basename(text) != "git":
                return False
            resolved = trust.trusted_system_executable_path(text)
            return (
                resolved is not None
                and self._outside_home_and_base(resolved, base)
                and self._outside_home_and_base(text, base)
            )
        return False

    def _benign_git_env_ok(self, name: str, value: str, base: str) -> bool:
        """Allow only exact non-executing IDE values whose command resolves on PATH to a root-owned system binary
        outside HOME and the worktree, with no `LD_*` variables set."""
        allowed = _GIT_BENIGN_ENV.get(name)
        if allowed is None or value not in allowed:
            return False
        if any(var.startswith("LD_") for var in os.environ):
            return False
        return self._trusted_system_cmd_ok(value, base)

    def _word_targets_zone(self, word: Word, base: str | None) -> bool:
        """True when a repository/worktree option (`--git-dir`, `--work-tree`, `GIT_DIR`, etc.) is expanded, globbed,
        unresolvable, or resolves into a shared/agent zone or one of its parents (such as `/tmp`, `~/.local/share`,
        `~/.local`, `~`, or `/`)."""
        if word.expands or word.glob is not None or "$" in word.text or "`" in word.text:
            return True
        resolved = resolve(word, base)
        if resolved is None:
            return True
        path, glob = resolved
        real = norm(os.path.realpath(path))
        return glob or self._path_in_zone(path) or self.zones.is_parent(path) or self.zones.is_parent(real)

    def _config_file_targets_zone(self, word: Word, base: str | None) -> bool:
        """True when `git config -f/--file <target>` is unresolved/expanded/globbed, traverses a symlink into a zone,
        targets a zone parent or shared zone outside an agent folder, targets a `.git`/`config`/`config.worktree` path
        inside a zone, or crosses from one agent folder into another."""
        if word.expands or word.glob is not None or "$" in word.text or "`" in word.text:
            return True
        resolved = resolve(word, base)
        if resolved is None:
            return True
        path, glob = resolved
        if glob:
            return True
        real = norm(os.path.realpath(path))
        if self.zones.is_parent(path) or self.zones.is_parent(real):
            return True
        in_zone = self.zones.roots(path) is not None or self.zones.roots(real) is not None
        if not in_zone:
            return False
        if real != path or os.path.islink(path):
            return True
        if self.zones.judge(path, False) != "ok":
            return True
        if ".git" in path.split("/") or posixpath.basename(path) in ("config", "config.worktree"):
            return True
        caller_agent = self.agent_folder(self.cwd)
        return caller_agent is not None and caller_agent != self.agent_folder(path)

    @staticmethod
    def _git_config_readonly_ok(rest: list[Word]) -> bool:
        """Allow only explicit read-only `git config` inspection (classic `--list`/`-l`, `--get`, `--get-all`,
        `--get-regexp`, or Git 2.46+ `list` and `get` subcommands) with allowlisted read flags and no expansions or
        globs."""
        if not rest or any(w.expands or w.glob is not None for w in rest):
            return False
        first = rest[0].text
        if first in ("list", "get"):
            positionals = 0
            after_dd = False
            skip_value = False
            for word in rest[1:]:
                if skip_value:
                    skip_value = False
                    continue
                t = word.text
                if not after_dd and t == "--":
                    after_dd = True
                    continue
                if not after_dd and t.startswith("-"):
                    if t in _GIT_CONFIG_READ_FLAGS:
                        continue
                    if first == "get" and (t in _GIT_CONFIG_GET_EXTRA_FLAGS or t.startswith("--value=")):
                        continue
                    if first == "get" and t == "--value":
                        skip_value = True
                        continue
                    return False
                positionals += 1
            if skip_value:
                return False
            return positionals == (0 if first == "list" else 1)
        action: str | None = None
        positionals = 0
        after_dd = False
        for word in rest:
            t = word.text
            if not after_dd and t == "--":
                after_dd = True
                continue
            if not after_dd and t.startswith("-"):
                if t in _GIT_CONFIG_READ_ACTIONS:
                    if action is not None:
                        return False
                    action = t
                elif t in _GIT_CONFIG_READ_FLAGS:
                    continue
                else:
                    return False
            else:
                positionals += 1
        if action is None:
            return False
        if action in ("-l", "--list"):
            return positionals == 0
        return positionals in (1, 2)

    def agent_git_context_ok(self, base: str, git_cmd: Word | None = None, target: str | None = None) -> bool:
        """Verify the invoked git executable (explicit path or PATH lookup), scan every non-system PATH directory to
        reject any `git`, `git-*`, `ssh`, `ssh-keygen`, `gpg`, `gpg2`, `cat`, `false`, `true`, `less`, `more`, `vi`,
        `vim`, `nano`, `ed`, `sh`, `bash`, `dash`, or `env` shadow entry, check inherited and inline environment
        (blocking every `LD_*` variable unconditionally and allowing only exact benign IDE literals
        `GIT_EDITOR=false|true`, `GIT_PAGER=cat`, `PAGER=cat` backed by trusted system binaries), verify PATH safety,
        HOME/XDG alignment, and repository/user config and hooks (including any nested `.git` at `target` or visited
        `seen_cwds`). When PATH contains any non-system or user-writable directory, `-p`/`--paginate` fail closed and
        only a single top-level `git` command (optionally preceded by a single literal `cd` joined by `&&` or `;`, with
        no other commands, file redirections, pipes, subshells, backgrounding, heredocs, or substitutions) passes."""
        if not (
            not self.cd_failed_fallthrough
            and self._git_exec_env_and_path_ok(base, git_cmd)
            and self.git_home_ok()
            and self.git_repo_ok(base)
        ):
            return False
        extra = [p for p in dict.fromkeys([*self.seen_cwds, *([target] if target is not None else [])]) if p != base]
        return all(self._verify_git_repo_at(path) for path in extra)

    def git_home_ok(self) -> bool:
        """git reads the global configuration from `$HOME` and `$XDG_CONFIG_HOME`; an inherited value that differs from
        the home this guard was told about would make git read a file the guard never checked."""
        env_home = os.environ.get("HOME")
        if env_home and os.path.realpath(env_home) != os.path.realpath(self.home):
            return False
        xdg = os.environ.get("XDG_CONFIG_HOME")
        if xdg:
            return os.path.isabs(xdg) and os.path.realpath(xdg) == xdg and xdg != "/"
        return True

    def git_config_paths(self, base: str) -> list[tuple[str, bool]] | None:
        """Every configuration file git reads for this work tree, each with a flag that is True for a file inside the
        repository (which an attacker may have written). None when the repository layout cannot be trusted."""
        local = self.git_dir_config_paths(base)
        if local is None:
            return None
        return [(path, True) for path in local] + self._git_global_config_paths()

    def git_hooks_ok(self, base: str) -> bool:
        """No hook git could run: the hooks folder of the common git dir and of the git dir may be missing or hold
        only `*.sample` files; a symlink, an executable file or anything unreadable fails closed."""
        dirs = self.git_dirs(base)
        if dirs is None:
            return False
        for folder in dict.fromkeys(posixpath.join(d, "hooks") for d in dirs):
            try:
                mode = os.lstat(folder).st_mode
            except FileNotFoundError:
                continue
            except OSError:
                return False
            if not stat.S_ISDIR(mode):
                return False  # a symlink or a file where the hooks folder belongs
            try:
                with os.scandir(folder) as entries:
                    for entry in entries:
                        if entry.name.endswith(".sample"):
                            continue
                        info = entry.stat(follow_symlinks=False)
                        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o111:
                            return False
            except OSError:
                return False
        return True

    @staticmethod
    def git_state_file(name: str, folder: int | None = None) -> str:
        """Read a bounded regular file optionally relative to an open directory."""
        limit = 256 * 1024
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
                raise ValueError("invalid git state file")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                data = stream.read(limit + 1)
            if len(data) != info.st_size or b"\x00" in data:
                raise ValueError("invalid git state contents")
            return data.decode("utf-8")
        finally:
            os.close(fd)

    def git_rebase_ok(self, base: str) -> bool:
        """Only resume a merge-backend sequence with a complete, non-executing todo list."""
        dirs = self.git_dirs(base)
        if dirs is None:
            return False
        gitdir = dirs[1]
        # The shell has not run yet. Its writes can create or replace rebase state.
        if self.unknown_write:
            return False
        for path in self.created:
            for target in (path, os.path.realpath(path)):
                if target == gitdir or target.startswith(gitdir + "/"):
                    return False
        try:
            try:
                os.lstat(posixpath.join(gitdir, "rebase-apply"))
            except FileNotFoundError:
                pass
            else:
                return False  # the apply backend has a different state format
            try:
                folder = os.open(
                    posixpath.join(gitdir, "rebase-merge"), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK
                )
            except FileNotFoundError:
                return True
            try:
                if not re.fullmatch(r"[0-9]+\n?", self.git_state_file("end", folder)):
                    return False
                try:
                    strategy = self.git_state_file("strategy", folder).removesuffix("\n")
                except FileNotFoundError:
                    pass  # Git uses the default strategy.
                else:
                    if strategy not in GIT_SAFE_STRATEGIES:
                        return False
                for name in ("git-rebase-todo", "done"):
                    try:
                        contents = self.git_state_file(name, folder)
                    except FileNotFoundError:
                        if name == "done":
                            continue
                        return False
                    for line in contents.split("\n"):
                        words = line.split(maxsplit=1)
                        if words and not words[0].startswith("#") and words[0].lower() not in GIT_TODO_VERBS:
                            return False
                return True
            finally:
                os.close(folder)
        except (OSError, ValueError):
            return False

    @staticmethod
    def git_entry_bad(section: str, sub_section: str, key: str, value: str, repo: bool) -> bool:
        """The parser folds dotted and quoted subsections into the same base section."""
        if section in ("include", "includeif") or key in GIT_CONFIG_BAD_KEYS or key.startswith("recurse"):
            return True
        if section == "filter":
            if repo or sub_section.lower() != "lfs":
                return True
            if key == "required":
                return value != "true"
            if value.startswith('"') and value.endswith('"'):
                value = value[1:-1]
            return (key, value) not in GIT_LFS_FILTERS
        if (section, key) in GIT_CONFIG_BAD_PAIRS:
            return True
        if section == "credential" and key == "helper":
            return repo or value not in GIT_CREDENTIAL_HELPERS
        return repo and section == "url"

    def git_repo_ok(self, base: str) -> bool:
        """The checks every agent root git command gets: the hooks folders and every configuration file.
        `pull_remote_ok` judges the remote URLs on top of this."""
        if not self.git_hooks_ok(base):
            return False
        paths = self.git_config_paths(base)
        if paths is None:
            return False
        return self._git_config_list_ok(paths, base)

    @staticmethod
    def git_strategy_skip(sub: str, rest: list[Word]) -> set[int] | None:
        """For merge, pull and rebase: only built-in strategies (any other name runs `git-merge-<name>` from PATH) and
        plain strategy options. Returns the indexes of option values (not positional words), or None to refuse."""
        skip: set[int] = set()
        if sub not in ("merge", "pull", "rebase"):
            return skip
        i = 0
        while i < len(rest):
            t = rest[i].text
            if t == "--":
                break
            kind = ""  # "s" (a strategy) or "X" (a strategy option) when this word holds one
            value: str | None = None
            if t.startswith("--"):
                name, eq, val = t[2:].partition("=")
                if name and "strategy".startswith(name):
                    kind = "s"
                elif name.startswith("strategy-") and "strategy-option".startswith(name):
                    kind = "X"
                if kind and eq:
                    value = val
                elif kind:
                    if i + 1 >= len(rest):
                        return None
                    i += 1
                    skip.add(i)
                    value = rest[i].text
            elif t.startswith("-") and len(t) > 1:
                for j, ch in enumerate(t[1:], start=1):
                    if ch in _SHORT_VALUE_ATTACHED:
                        break
                    if ch in _SHORT_VALUE_NEXT:
                        value = t[j + 1 :]
                        if not value:
                            if i + 1 >= len(rest):
                                return None if ch in "sX" else skip
                            i += 1
                            skip.add(i)
                            value = rest[i].text
                        kind = ch if ch in "sX" else ""
                        break
            if kind == "s" and value not in GIT_SAFE_STRATEGIES:
                return None
            if kind == "X" and (value is None or not _STRATEGY_OPTION.match(value)):
                return None
            i += 1
        return skip

    def git_config_file(self, path: str) -> list[tuple[str, str, str, str]] | None:
        """Entries (section, subsection, key, value) of one git configuration file, read without following a symlink.
        A missing file is an empty list; a file that cannot be read or understood is None (the caller fails closed)."""
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return []
        except OSError:
            return None
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return None
            raw = os.read(fd, 1_000_001)
        except OSError:
            return None
        finally:
            os.close(fd)
        if len(raw) > 1_000_000:
            return None
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return None
        entries: list[tuple[str, str, str, str]] = []
        section = sub_section = ""
        for line in text.splitlines():
            line = line.strip()
            if not line or line[0] in "#;":
                continue
            if line.endswith("\\"):
                return None  # a continued line
            rest = line
            head = _CONFIG_SECTION.match(line) if line.startswith("[") else None
            if line.startswith("["):
                if head is None:
                    return None
                section, sub_section, rest = head.group(1).lower(), head.group(2) or "", head.group(3).strip()
                if head.group(2) is None and "." in section:
                    # old style `[remote.origin]`: git reads the text after the first dot as the subsection
                    section, _, sub_section = head.group(1).partition(".")
                    section = section.lower()
                    sub_section = sub_section.lower()
                if not rest or rest[0] in "#;":
                    continue
            key = _CONFIG_KEY.match(rest)
            if key is None or not section:
                return None
            entries.append((section, sub_section, key.group(1).lower(), (key.group(2) or "").strip()))
        return entries

    def git_pointer(self, path: str, prefix: str = "") -> str:
        """Resolve one Git metadata line without silently trimming or following symlinks."""
        line = self.git_state_file(path).removesuffix("\n").removesuffix("\r")
        target = line.removeprefix(prefix)
        if not line.startswith(prefix) or not target or "\n" in target or "\r" in target:
            raise ValueError("invalid git pointer")
        raw = posixpath.join(posixpath.dirname(path), target)
        resolved = norm(raw)
        if os.path.realpath(raw, strict=True) != resolved:
            raise ValueError("indirect git pointer")
        return resolved

    def git_dirs(self, base: str) -> tuple[str, str] | None:
        """Accept a standalone .git or a linked worktree registered back to this exact marker."""
        dot = posixpath.join(base, ".git")
        try:
            if dot in self.created:
                return None
            mode = os.lstat(dot).st_mode
            if stat.S_ISDIR(mode):
                try:
                    os.lstat(posixpath.join(dot, "commondir"))
                except FileNotFoundError:
                    return dot, dot
                return None
            if not stat.S_ISREG(mode):
                return None
            gitdir = self.git_pointer(dot, "gitdir: ")
            parent = posixpath.dirname(gitdir)
            common = posixpath.dirname(parent)
            if (
                posixpath.basename(parent) != "worktrees"
                or posixpath.basename(common) != ".git"
                or not common.startswith(self.home + "/")
                or common.startswith(posixpath.dirname(base) + "/")
                or os.stat(gitdir).st_uid != os.getuid()
                or self.git_pointer(posixpath.join(gitdir, "commondir")) != common
                or self.git_pointer(posixpath.join(gitdir, "gitdir")) != dot
            ):
                return None
            return common, gitdir
        except (OSError, ValueError):
            return None

    def git_dir_config_paths(self, base: str) -> list[str] | None:
        """The configuration files of the work tree at `base`: the common git dir's `config` and the worktree one."""
        dirs = self.git_dirs(base)
        if dirs is None:
            return None
        return [posixpath.join(dirs[0], "config"), posixpath.join(dirs[1], "config.worktree")]

    def pull_remote_ok(self, base: str, rest: list[Word], skip: set[int]) -> bool:
        """`git pull` fetches from a remote: the first plain word must be a remote NAME (never a URL, a path or a
        helper),
        and the configuration must give every remote an HTTPS or GitHub SSH URL with nothing that rewrites it or runs
        a program. A configuration that cannot be read fails closed."""
        positional: list[str] = []
        for n, word in enumerate(rest):
            if word.text == "--":
                return False  # no real pull needs it, and git would read the next word as a remote or a URL
            if n not in skip and not word.text.startswith("-"):
                positional.append(word.text)
        name = positional[0] if positional else ""
        if name and not _REMOTE_NAME.match(name):
            return False
        paths = self.git_config_paths(base)
        if paths is None:
            return False
        remotes: dict[str, list[str]] = {}
        branch_remotes: list[str] = []
        for path, repo in paths:
            entries = self.git_config_file(path)
            if entries is None:
                return False
            for section, sub_section, key, value in entries:
                if self.git_entry_bad(section, sub_section, key, value, repo):
                    return False
                if section == "url":
                    if key not in ("insteadof", "pushinsteadof") or not sub_section.startswith(GIT_SAFE_URL_PREFIXES):
                        return False
                elif section == "remote" and key in ("url", "pushurl"):
                    if not value.startswith(GIT_SAFE_URL_PREFIXES) or any(c in value for c in '"\\#; \t\0'):
                        return False
                    remotes.setdefault(sub_section, []).append(value)
                elif section == "branch" and key == "remote":
                    branch_remotes.append(value)
                elif section == "remote":
                    remotes.setdefault(sub_section, [])
        if any(not urls for urls in remotes.values()):
            return False
        if name:
            return name in remotes
        if any(b != "." and b not in remotes for b in branch_remotes):
            return False
        return "origin" in remotes or bool(branch_remotes)

    @staticmethod
    def agent_bad_text(text: str) -> bool:
        return text.startswith(("/", "~", ":")) or "::" in text or "\0" in text or bool(_PARENT_SEGMENT.search(text))

    def agent_git_args(self, sub: str, rest: list[Word]) -> bool:
        """Every argument (a branch, a pathspec, an option value) must stay inside the work tree: no expansion, no
        absolute or home path, no `..` segment, no pathspec magic, no transport helper (`ext::`), and no option that
        runs a program (`rebase -x`/`--exec`, `--upload-pack`) or redirects git (`--work-tree`, `--git-dir`)."""
        stash_seen = False
        for a in rest:
            t = a.text
            if a.expands or a.redir:
                return False
            if t.startswith("--") and t != "--":
                name, _, value = t[2:].partition("=")
                if any(full.startswith(name) for full in GIT_AGENT_BAD_LONG) and name:
                    return False
                if self.agent_bad_text(value):
                    return False
                continue
            if t.startswith("-") and t != "-":
                if sub == "rebase" and "x" in t[1:]:
                    return False
                if self.agent_bad_text(t[2:]) and len(t) > 2:
                    return False
                continue
            if self.agent_bad_text(t):
                return False
            if sub == "stash" and not stash_seen:
                stash_seen = True
                if t not in GIT_STASH_OK:
                    return False
        return True

    def git_config_item(self, key: str, value: str | None, expands: bool = False) -> Finding | None:
        """One configuration pair that came from the environment. A value that names a program (or an alias that runs
        a shell) is read like a command line; a value that cannot be read (None) fails closed for such a key."""
        runs = bool(_GIT_EXEC_KEY.search(key) or key.lower().startswith("alias.") or not key)
        if value is None:
            return Finding("git configuration for a program setting that cannot be read here", "") if runs else None
        if _GIT_EXEC_KEY.search(key) or value.startswith("!") or expands:
            return self.nested_text(value.removeprefix("!"), self.depth)
        return None

    def git_env_config(self, env_configs: list[str]) -> Finding | None:
        """Configuration passed through the environment: `--config-env key=NAME` (NAME read from the assignments on
        this command line), GIT_CONFIG_COUNT with GIT_CONFIG_KEY_n and GIT_CONFIG_VALUE_n, and GIT_CONFIG_PARAMETERS."""
        known: dict[str, str] = {}
        for assign in self.assigns:
            name, _, value = assign.text.partition("=")
            known[name] = value
        for item in env_configs:
            key, _, var = item.partition("=")
            found = self.git_config_item(key, known.get(var))
            if found:
                return found
        if "GIT_CONFIG_COUNT" in known:
            try:
                count = int(known["GIT_CONFIG_COUNT"])
            except ValueError:
                return Finding("git configuration from the environment with a count that cannot be read", "")
            for n in range(min(max(count, 0), 64)):
                env_key = known.get(f"GIT_CONFIG_KEY_{n}")
                if env_key is None:
                    return Finding("git configuration from the environment that cannot be read here", "")
                found = self.git_config_item(env_key, known.get(f"GIT_CONFIG_VALUE_{n}"))
                if found:
                    return found
            if count > 64:
                return Finding("git configuration from the environment with too many entries to read", "")
        if "GIT_CONFIG_PARAMETERS" in known:
            try:
                pairs = shlex.split(known["GIT_CONFIG_PARAMETERS"])
            except ValueError:
                return Finding("git configuration parameters that cannot be read here", "")
            for pair in pairs:
                key, _, value = pair.partition("=")
                found = self.git_config_item(key, value)
                if found:
                    return found
        return None

    @staticmethod
    def abbreviates(name: str, full: str, minimum: int = 3) -> bool:
        return len(name) >= minimum and full.startswith(name)

    def git_safe(self, sub: str, rest: list[Word], base: str | None, lost: bool) -> Finding | None:
        """A subcommand that cannot change a work tree can still write the file an option names (`--output`, `-o`,
        `bundle create`, `config --file`) and run a program an option names (`--upload-pack`, `--exec`). A target that
        exists in a shared zone, or a program text that deletes, is a finding."""
        targets: list[Word] = []
        programs: list[Word] = []
        operands = 0
        k = 0
        while k < len(rest):
            a = rest[k]
            t = a.text
            if t == "--":
                break
            nxt = rest[k + 1] if k + 1 < len(rest) else None
            if t.startswith("--"):
                name, eq, value = t[2:].partition("=")
                word = Word(value, None, a.expands, a.quoted) if eq else nxt
                if self.abbreviates(name, "output") or self.abbreviates(name, "output-directory"):
                    if word:
                        targets.append(word)
                elif sub == "config" and name == "file" and word:
                    targets.append(word)
                elif (
                    self.abbreviates(name, "upload-pack")
                    or self.abbreviates(name, "receive-pack", 4)
                    or self.abbreviates(name, "exec")
                ) and word:
                    programs.append(word)
            elif t.startswith("-o") and sub in ("archive", "format-patch"):
                if len(t) > 2:
                    targets.append(Word(t[2:], shifted(a.glob), a.expands, a.quoted))
                elif nxt:
                    targets.append(nxt)
            elif t == "-f" and sub == "config" and nxt:
                targets.append(nxt)
            elif t == "-u" and sub == "clone" and nxt:
                programs.append(nxt)
            elif sub == "bundle" and not t.startswith("-"):
                operands += 1
                if operands == 2 and rest[0].text == "create":
                    targets.append(a)
            k += 1
        if not targets and not programs:
            return None
        saved = self.cwd
        self.cwd = base
        try:
            for program in programs:
                found = self.run_text(program, self.depth)
                if found:
                    return found
            if lost and targets:
                return Finding("`git -C` with a directory that could not be resolved", "")
            for target in targets:
                found = self.existing_shared(target)
                if found:
                    return Finding("`git " + sub + "` that writes " + found.reason, found.target, found.hint)
            return None
        finally:
            self.cwd = saved

    def clean_options(self, rest: list[Word]) -> tuple[bool, list[Word]]:
        """Parse `git clean` options the way git does: short options cluster, `-e` takes a value (the rest of its
        cluster, or the next word), `--exclude` takes one, `-n` and `--dry-run` are the only dry-run flags (an
        abbreviation is not trusted). Returns (dry run, the pathspec operands)."""
        dry = False
        operands: list[Word] = []
        skip = False
        after_dd = False
        for a in rest:
            t = a.text
            if skip:
                skip = False
            elif after_dd:
                operands.append(a)
            elif t == "--":
                after_dd = True
            elif t.startswith("--"):
                if t == "--dry-run":
                    dry = True
                elif t == "--exclude":
                    skip = True
            elif t.startswith("-") and len(t) > 1:
                for k, ch in enumerate(t[1:]):
                    if ch == "n":
                        dry = True
                    elif ch == "e":
                        skip = k == len(t) - 2  # the value is the next word unless it is the rest of the cluster
                        break
            else:
                operands.append(a)
        return dry, operands

    # the plain destructive programs --------------------------------------------------------------------------

    def truncate(self, args: list[Word]) -> Finding | None:
        targets, _ = self.operands(args, frozenset({"-s", "--size", "-r", "--reference"}))
        found = self.judge_all(targets)
        for t in targets:
            self.note_written(t)
        return found

    def long_options(self, args: list[Word], known: frozenset[str]) -> tuple[list[str], list[str]]:
        """(known long options, unknown ones), by name; an abbreviation of a known option (3+ letters) is known."""
        good: list[str] = []
        bad: list[str] = []
        for a in args:
            if not a.text.startswith("--") or a.text == "--" or a.quoted:
                continue
            name = a.text[2:].split("=", 1)[0]
            match = [k for k in known if k == name or (len(name) >= 3 and k.startswith(name))]
            (good if match else bad).extend(match or [name])
        return good, bad

    def rsync(self, args: list[Word]) -> Finding | None:
        good, bad = self.long_options(args, RSYNC_LONG)
        destructive = bool(bad) or any(g.startswith(("delete", "remove")) for g in good)
        if not destructive:
            return None
        takes = frozenset({"-e", "--rsh", "--exclude", "--include", "-f", "--filter", "--files-from", "--rsync-path"})
        operands, _ = self.operands(
            args, takes | {"--log-file", "--temp-dir", "-T", "--exclude-from", "--include-from"}
        )
        found = self.judge_all(operands)
        if operands:
            self.note_written(operands[-1])
        return found

    def tar(self, args: list[Word]) -> Finding | None:
        good, bad = self.long_options(args, TAR_LONG)
        destructive = bool(bad) or any(g in ("remove-files", "recursive-unlink", "unlink-first") for g in good)
        if not destructive:
            return None
        saved = self.cwd
        pending = ""  # what the previous word asked for: "" nothing, "file" an archive or list, "dir" a -C directory
        first = True
        try:
            for a in args:
                t = a.text
                if pending:
                    if pending == "dir":
                        self.cwd = self.chdir_of(a)[0]
                    pending = ""
                elif first and not t.startswith("-"):  # an old-style option cluster (`cf x.tar`)
                    pending = "dir" if "C" in t else ("file" if "f" in t else "")
                elif t in ("-C", "--directory") or (self.long_is(t, "directory") and "=" not in t):
                    pending = "dir"
                elif t.startswith("-C") and len(t) > 2:  # the attached form, `-C<dir>`
                    attached = Word(t[2:], shifted(a.glob), a.expands, a.quoted)
                    self.cwd = self.chdir_of(attached)[0]
                    if self.cwd is None:
                        return Finding("`tar -C` with a directory that could not be resolved", "")
                elif t.startswith("--dir") and "=" in t and self.long_is(t, "directory"):
                    self.cwd = self.chdir_of(Word(t.split("=", 1)[1], None, False, False))[0]
                elif t in ("-f", "--file", "-T", "--files-from", "-X", "--exclude-from") or (
                    "=" not in t and any(self.long_is(t, f) for f in ("file", "files-from", "exclude-from"))
                ):
                    pending = "file"
                elif t.startswith("--"):
                    pass
                elif t.startswith("-"):
                    pending = "file" if "f" in t[1:] else ("dir" if "C" in t[1:] else "")
                else:
                    found = self.judge_soft(a)
                    if found:
                        return found
                first = False
            return None
        finally:
            self.cwd = saved

    def target_directories(self, args: list[Word]) -> list[Word]:
        """The directory given to `-t` / `--target-directory` (or an abbreviation) of mv, cp, install and ln."""
        out: list[Word] = []
        for n, a in enumerate(args):
            t = a.text
            if t in ("-t", "--target-directory") or (
                t.startswith("--") and "=" not in t and self.long_is(t, "target-directory")
            ):
                if n + 1 < len(args):
                    out.append(args[n + 1])
            elif t.startswith("--") and "=" in t and self.long_is(t, "target-directory"):
                out.append(Word(t.split("=", 1)[1], None, a.expands, a.quoted))
            elif t.startswith("-t") and len(t) > 2 and not t.startswith("--"):
                out.append(Word(t[2:], None, a.expands, a.quoted))
        return out

    MV_TAKES = frozenset({"-t", "--target-directory", "-S", "--suffix"})

    def mv(self, args: list[Word]) -> Finding | None:
        operands, _ = self.operands(args, self.MV_TAKES)
        dests = self.target_directories(args)
        found = self.judge_all(operands + dests)
        for w in dests or operands[-1:]:
            self.note_written(w)
        return found

    def cp(self, args: list[Word]) -> Finding | None:
        operands, _ = self.operands(args, self.MV_TAKES)
        dests = self.target_directories(args)
        sources = [o for o in operands if o.text not in ("/dev/null", "/dev/zero")]
        found: Finding | None = None
        if len(sources) < len(operands):  # `cp /dev/null file`: a truncation, judged whether or not the file exists
            found = self.judge_all(sources + dests)
        else:  # any other copy overwrites an existing target only
            found = self.judge_existing_all(dests or operands[-1:])
        for w in dests or operands[-1:]:
            self.note_written(w)
        return found

    def install(self, args: list[Word]) -> Finding | None:
        operands, _ = self.operands(args, self.MV_TAKES | {"-m", "--mode", "-o", "--owner", "-g", "--group"})
        dests = self.target_directories(args) or (operands[-1:] if len(operands) > 1 else [])
        found = self.judge_existing_all(dests)
        for w in dests:
            self.note_written(w)
        return found

    def ln(self, args: list[Word]) -> Finding | None:
        forced = any(
            (a.text.startswith("-") and not a.text.startswith("--") and "f" in a.text)
            or self.long_is(a.text, "force", 3)
            for a in args
        )
        operands, _ = self.operands(args, self.MV_TAKES)
        dests = self.target_directories(args) or operands[-1:]
        found = self.judge_existing_all(dests) if forced else None
        for w in dests:
            self.note_written(w)
        return found

    def touch(self, args: list[Word]) -> Finding | None:
        operands, _ = self.operands(args, frozenset({"-d", "--date", "-r", "--reference", "-t"}))
        for w in operands:
            self.note_written(w)
        return None

    def dd(self, args: list[Word]) -> Finding | None:
        for a in args:
            if a.text.startswith("of="):
                glob = a.glob - 3 if a.glob is not None and a.glob >= 3 else None
                word = Word(a.text[3:], glob, a.expands, a.quoted)
                found = self.judge_soft(word)
                self.note_written(word)
                if found:
                    return found
        return None

    def tee(self, args: list[Word]) -> Finding | None:
        targets, _ = self.operands(args, frozenset())
        append = any(
            a.text in ("-a", "--append") or (a.text.startswith("-") and not a.text.startswith("--") and "a" in a.text)
            for a in args
        )
        found = None if append else self.judge_existing_all(targets)
        for t in targets:
            self.note_written(t)
        return found

    # in-place editors ----------------------------------------------------------------------------------------

    def sed(self, args: list[Word]) -> Finding | None:
        inplace = any(
            (a.text.startswith("-") and not a.text.startswith("--") and "i" in a.text.split("e")[0].split("f")[0])
            or self.long_is(a.text, "in-place", 3)
            for a in args
        )
        if not inplace:
            return None
        operands, _ = self.operands(args, frozenset({"-e", "--expression", "-f", "--file", "-l", "--line-length"}))
        found = self.judge_existing_all(operands)
        # Without an explicit script option, the first operand is the script itself.
        explicit = any(
            self.long_is(a.text, "expression", 1)
            or self.long_is(a.text, "file", 1)
            or re.match(r"^-[a-zA-Z]*[ef]", a.text)
            for a in args
        )
        for target in operands if explicit else operands[1:]:
            self.note_written(target)
        return found

    def perl(self, args: list[Word]) -> Finding | None:
        found = self.interpreter(args)
        if found:
            return found
        if not any(a.text.startswith("-") and not a.text.startswith("--") and "i" in a.text for a in args):
            return None
        operands, _ = self.operands(args, frozenset({"-e", "-E", "-I", "-M", "-m", "-x"}))
        return self.judge_existing_all(operands)

    def ed(self, args: list[Word]) -> Finding | None:
        operands, _ = self.operands(args, frozenset({"-p", "--prompt"}))
        return self.judge_existing_all(operands)

    def awk(self, args: list[Word]) -> Finding | None:
        for a in args:  # a program that runs commands (`system`, a pipe, `getline`) is read like an inline program
            in_zone = self.cwd is not None and self.zones.roots(self.cwd) is not None
            if not a.text.startswith("-") and _AWK_RUNS.search(a.text) and (in_zone or zone_text(a.text)):
                return Finding("an awk program that runs commands, aimed at a shared dev directory", "")
        inplace = any(
            (a.text == "-i" and n + 1 < len(args) and args[n + 1].text == "inplace")
            or a.text in ("-iinplace", "--include=inplace")
            for n, a in enumerate(args)
        )
        if not inplace:
            return None
        operands, _ = self.operands(args, frozenset({"-i", "-f", "-v", "-F", "--include", "--file", "--assign"}))
        return self.judge_existing_all(operands)

    def interpreter(self, args: list[Word]) -> Finding | None:
        """`python -c`, `perl -e`, `ruby -e`, `node -e`, `php -r`: code the hook cannot read. Fail closed when the cwd
        is in or above a zone, or the program text names one."""
        code: list[Word] = []
        for n, a in enumerate(args):
            t = a.text
            if t in ("-c", "-e", "-E", "-r", "--eval", "-p", "--print") and n + 1 < len(args):
                code.append(args[n + 1])
            elif t.startswith("-c") and len(t) > 2 and not t.startswith("--") and t[1] == "c":
                code.append(Word(t[2:], None, a.expands, a.quoted))
            elif re.fullmatch(r"-[a-zA-Z]*[ceEr]", t) and n + 1 < len(args):
                code.append(args[n + 1])
        if not code:
            reads, operand = self.interpreter_reads_stdin(args)
            if reads:
                return self.stdin_program(self.depth, program_runs_sh=False)
            return self.hidden_program(operand)
        if self.cwd is not None and self.zones.roots(self.cwd) is not None:
            return Finding("an inline program run from a shared dev directory", "")
        for c in code:
            if zone_text(c.text) or ("\0" in c.text and self.near_zone()):
                return Finding("an inline program that names a shared dev directory", "")
        return None

    def follow_cd(self, args: list[Word]) -> None:
        self.moved = True
        targets = [a for a in args if not a.text.startswith("-") or a.quoted]
        if len(targets) != 1 or targets[0].expands or targets[0].glob is not None or targets[0].text == "-":
            self.cwd = None
            return
        res = resolve(targets[0], self.cwd)
        self.cwd = res[0] if res else None
        self._record_cwd(self.cwd)

    @staticmethod
    def c_body(args: list[Word]) -> Word | None:
        """The command string given to `-c` (or `--command`), if any."""
        for n, a in enumerate(args):
            t = a.text
            if (re.fullmatch(r"-[a-zA-Z]*c[a-zA-Z]*", t) or t == "--command") and n + 1 < len(args):
                return args[n + 1]
            if t.startswith("--command="):
                return Word(t.split("=", 1)[1], None, a.expands, a.quoted)
        return None

    def run_text(self, body: Word, depth: int) -> Finding | None:
        """Scan a word a shell is going to run as a command line."""
        if body.expands and not body.text.replace("\0", "").strip():
            # the whole body is an expansion: nothing to read, so a zone in sight, the cwd in or above one,
            # or a delete word elsewhere in the line decides
            if self.near_zone() or self.plain:
                raise UnknownCommand
            return None
        return self.nested_text(body.text, depth)  # a body with unknown pieces is read with them unresolved

    def shell_c(self, args: list[Word], depth: int) -> Finding | None:
        body = self.c_body(args)
        return self.run_text(body, depth) if body is not None else None

    def shell(self, args: list[Word], depth: int) -> Finding | None:
        """A shell: its `-c` string is code; with no script operand (or `-s`, `-`, /dev/stdin) it reads its program from
        standard input, which a heredoc, a here-string or a pipeline can fill."""
        found = self.shell_option_text(args, depth)
        if found:
            return found
        if self.c_body(args) is not None:
            return self.shell_c(args, depth)
        reads, operand = self.shell_reads_stdin(args)
        if reads:
            return self.stdin_program(depth, program_runs_sh=True)
        return self.hidden_program(operand)

    def shell_option_text(self, args: list[Word], depth: int) -> Finding | None:
        """fish takes command strings from -C and --init-command. For any shell, an option this reader does not know
        fails closed: every argument is scanned as possible command text."""
        for n, a in enumerate(args):
            t = a.text
            if t in ("-C", "--init-command") and n + 1 < len(args):
                found = self.run_text(args[n + 1], depth)
            elif t.startswith("--init-command="):
                found = self.run_text(Word(t.split("=", 1)[1], None, a.expands, a.quoted), depth)
            else:
                continue
            if found:
                return found
        unknown = False
        for a in args:
            t = a.text
            if t in ("--", "-") or not t.startswith(("-", "+")):
                break  # the script operand ends the options
            if t.startswith("--"):
                unknown = unknown or t.split("=", 1)[0] not in SHELL_KNOWN_LONG
            elif any(ch not in SHELL_KNOWN_SHORT for ch in t[1:]):
                unknown = True
        if not unknown:
            return None
        for a in args:
            found = self.run_text(a, depth)
            if found:
                return found
        return None

    def hidden_program(self, operand: Word | None) -> Finding | None:
        """A program whose text cannot be read here: a process substitution (`bash <(cmd)`) or a script an earlier
        command of this line wrote. It fails closed when a zone is in sight or the line holds a delete word."""
        if operand is None or not (self.near_zone() or self.plain):
            return None
        if operand.text.startswith(PROCSUB):
            return Finding("a program read from a process substitution, aimed at or near a shared dev directory", "")
        resolved = resolve(operand, self.cwd)
        # the agent's own folder or scratchpad is where scripts are written and run: only a delete word in view counts
        own = resolved is not None and self.zones.judge(resolved[0], False) == "ok"
        if (
            operand.text not in STDIN_PATHS
            and not (own and not self.plain)
            and ((resolved is not None and resolved[0] in self.created) or (resolved is None and self.unknown_write))
        ):
            return Finding(
                "a script written earlier in the same command line, aimed at or near a shared dev directory", ""
            )
        return None

    @staticmethod
    def shell_reads_stdin(args: list[Word]) -> tuple[bool, Word | None]:
        operands: list[Word] = []
        dash = s_flag = skip = False
        for a in args:
            t = a.text
            if skip:
                skip = False
            elif t == "--":
                continue
            elif t == "-":
                dash = True
            elif t in SHELL_VALUE_OPTIONS:
                skip = True
            elif t.startswith("--") or not t.startswith(("-", "+")):
                if not t.startswith("--"):
                    operands.append(a)
                    break  # options end at the first operand (the script)
            else:
                s_flag = s_flag or (t[0] == "-" and "s" in t[1:])
                skip = any(ch in "oO" for ch in t[1:])  # `-o name`, `-eo name`, `+o name`: the next word is a value
        operand = operands[0] if operands else None
        return dash or s_flag or operand is None or operand.text in STDIN_PATHS, operand

    @staticmethod
    def interpreter_reads_stdin(args: list[Word]) -> tuple[bool, Word | None]:
        """(reads its program from standard input, the script operand): no script operand, `-` or /dev/stdin means
        standard input."""
        skip = False
        for a in args:
            t = a.text
            if skip:
                skip = False
            elif t == "-":
                return True, None
            elif t == "-m":
                return False, None  # runs a module
            elif t in INTERP_VALUE_OPTIONS:
                skip = True
            elif not t.startswith("-"):
                return t in STDIN_PATHS, a
        return True, None

    def source(self, args: list[Word], depth: int) -> Finding | None:
        """`source /dev/stdin` and `. /dev/stdin` run what the heredoc, here-string or pipeline supplies; a process
        substitution and a script written earlier in the line cannot be read."""
        if args and args[0].text in STDIN_PATHS:
            return self.stdin_program(depth, program_runs_sh=True)
        return self.hidden_program(args[0] if args else None)

    def stdin_program(self, depth: int, *, program_runs_sh: bool) -> Finding | None:
        """The program a shell or interpreter reads from standard input. A heredoc body (quoted or not) and a
        here-string are read as written, also when an earlier stage of a pipeline feeds it. A pipeline whose stages show
        nothing to read fails closed when a zone is in sight or a stage holds a delete word or names a zone."""
        fed = [Word(b, None, False, True) for b in self.bodies] + list(self.here)
        stages = ""
        unknown = False
        if self.upstream is not None:
            for c in self.upstream:
                fed.extend(Word(b, None, False, True) for b in c.stdin)
                stages += " " + " ".join(w.text.replace("\0", "") for w in c.words)
                unknown = unknown or any(w.expands for w in c.words)
        if not program_runs_sh:
            return self.interpreter_stdin(fed, stages)
        for word in fed:
            found = self.run_text(word, depth)
            if found:
                return found
        if self.fd_in and (self.near_zone() or self.plain):  # `bash <&3`: a descriptor an earlier command filled
            return Finding(
                "a shell that reads its program from a descriptor, aimed at or near a shared dev directory", ""
            )
        if self.upstream is not None and (
            self.near_zone() or plain_delete_word(stages) or zone_text(stages) or (unknown and self.plain)
        ):
            return Finding(
                "a shell that reads its program from a pipeline, aimed at or near a shared dev directory", ""
            )
        return None

    def interpreter_stdin(self, fed: list[Word], stages: str) -> Finding | None:
        """The program text (heredoc, here-string, pipeline) of an interpreter. Unlike an inline `-c` program, a whole
        script is routinely fed this way, so it counts only when it holds something that can remove or overwrite and
        names a zone (or runs from one, or from a place near one with a path it cannot read)."""
        texts = [w.text for w in fed] + ([stages] if stages.strip() else [])
        in_zone = self.cwd is not None and self.zones.roots(self.cwd) is not None
        for text in texts:
            if not _PROGRAM_DESTRUCTIVE.search(text):
                continue
            if in_zone:
                return Finding("an inline program run from a shared dev directory", "")
            if names_zone_outside_agents(text, self.zones.home) or ("\0" in text and self.near_zone()):
                return Finding("an inline program that names a shared dev directory", "")
        return None

    def watch(self, args: list[Word], depth: int) -> Finding | None:
        """`watch` hands its operands to `sh -c`."""
        rest: list[Word] = []
        skip = False
        for a in args:
            if skip:
                skip = False
            elif rest:
                rest.append(a)
            elif a.text in ("-n", "--interval"):
                skip = True
            elif not a.text.startswith("-"):
                rest.append(a)
        if not rest:
            return None
        return self.nested_text(" ".join(w.text for w in rest), depth)

    def nested_text(self, text: str, depth: int, *, unknown_cwd: bool = False) -> Finding | None:
        """Scan text a command runs in its own shell: a directory change inside it never reaches the caller."""
        if depth >= MAX_DEPTH:
            raise Unparseable
        saved, moved, pure = self.cwd, self.moved, self.pure_git_line
        if unknown_cwd:
            self.cwd = None
        try:
            return self.scan(text, depth + 1)
        finally:
            self.cwd, self.moved, self.pure_git_line = saved, moved, pure

    def delete(self, args: list[Word], extra_dynamic: bool) -> Finding | None:
        targets: list[Word] = []
        recursive = False
        after_dd = False
        for a in args:
            if not after_dd and not a.quoted and a.text == "--":
                after_dd = True
            elif not after_dd and a.text.startswith("-") and len(a.text) > 1:
                if a.text.startswith("--"):
                    recursive |= self.long_is(a.text, "recursive", 1) or self.long_is(a.text, "dir", 1)
                else:
                    recursive |= any(ch in a.text for ch in "rRd")
            else:
                targets.append(a)
        for t in targets:
            found = self.judge_word(t, recursive)
            if found:
                return found
        if extra_dynamic:
            if self.cwd is None:
                return Finding("input from xargs with a working directory that could not be followed", "")
            if self.zones.judge(self.cwd, False) == "shared" or self.mentions_zone:
                return Finding("input from xargs in or near a shared dev directory", "")
        return None

    def xargs(self, args: list[Word], depth: int) -> Finding | None:
        for n, a in enumerate(args):
            if posixpath.basename(a.text) in DELETERS and not a.text.startswith("-"):
                return self.delete(args[n + 1 :], extra_dynamic=True)
            if posixpath.basename(a.text) in SHELLS | {"find", "eval"} | set(WRAPS):
                if depth >= MAX_DEPTH:
                    raise Unparseable
                return self.command(args[n:], depth + 1)
        return None

    def exec_deletes(self, words: list[Word]) -> bool:
        """Does the command of a `find -exec` delete, or might it? Wrappers are skipped; unknown tools count."""
        words = self.drop_redirects(words)
        pre = self.prefix(words)
        if pre.split is not None or pre.at >= len(words):
            return True
        head = words[pre.at]
        if head.expands or head.glob is not None:
            return True
        return posixpath.basename(head.text) not in READ_ONLY

    def find(self, args: list[Word]) -> Finding | None:
        n = 0
        while n < len(args) and not args[n].quoted:  # GNU global options come before the start paths
            t = args[n].text
            if t in ("-H", "-L", "-P") or (t.startswith("-O") and t[2:].isdigit()):
                n += 1
            elif t == "-D":
                if n + 1 >= len(args):
                    raise Unparseable
                n += 2
            elif t.startswith("-D") and len(t) > 2:
                n += 1
            else:
                break
        starts: list[Word] = []
        while n < len(args) and not (args[n].text.startswith(("-", "(", "!")) and not args[n].quoted):
            starts.append(args[n])
            n += 1
        deleting = False
        m = n
        while m < len(args):
            t = args[m].text
            if t == "-delete":
                deleting = True
            elif t in ("-exec", "-execdir", "-ok", "-okdir"):
                end = m + 1
                while end < len(args) and args[end].text not in (";", "+"):
                    end += 1
                if self.exec_deletes(args[m + 1 : end]):
                    deleting = True
                m = end
            m += 1
        for k, a in enumerate(args):  # the output-file actions truncate an existing file
            if a.text in ("-fprint", "-fprint0", "-fls", "-fprintf") and not a.quoted and k + 1 < len(args):
                found = self.existing_shared(args[k + 1])
                if found:
                    return Finding("`find " + a.text + "` that writes " + found.reason, found.target, found.hint)
                self.note_written(args[k + 1])
        if not deleting:
            return None
        if any(a.text.startswith("-files0-from") for a in args):
            raise Unparseable  # the start paths come from a file this hook cannot read
        if any(a.text.startswith("--") and a.text not in ("--help", "--version") and not a.quoted for a in args):
            raise Unparseable  # a GNU-style long option find does not have: the layout is not understood
        if not starts:
            starts = [Word(".", None, False, False)]
        for s in starts:
            found = self.judge_word(s, True)
            if found:
                return Finding(
                    "`find` that deletes in or from a shared dev directory (" + found.reason + ")",
                    found.target,
                    found.hint,
                )
        return None

    @staticmethod
    def _redirections_safe_for_pure_git(words: list[Word]) -> bool:
        """Allow no file-targeting redirections; only harmless fd duplications such as `2>&1` or `2>&-`."""
        for n, w in enumerate(words):
            if not w.redir:
                continue
            if w.text != ">&" or n + 1 >= len(words):
                return False
            target = words[n + 1]
            if target.expands or target.glob is not None or not (target.text.isdigit() or target.text == "-"):
                return False
        return True

    def _is_pure_git_line(self, sc: Scanner, commands: list[Cmd]) -> bool:
        """True only when the top-level shell line is a single `git` command (optionally preceded by a single literal
        `cd <path>` joined by `&&` or `;`), with no other commands, no second `git` command, no backgrounding, no pipes,
        no subshells, no heredocs, no file-targeting redirections, no substitutions/expansions, and no
        eval/source/function definitions."""
        if sc.nested or sc.has_expansion or sc.no_bind or not commands or len(commands) > 2:
            return False
        for cmd in commands:
            if cmd.paren or cmd.stdin:
                return False
            if not cmd.words or not self._redirections_safe_for_pure_git(cmd.words):
                return False
        if len(commands) == 1:
            cmd = commands[0]
            if cmd.prev or cmd.nxt:
                return False
            git_words = self.drop_redirects(cmd.words)
        else:
            cd_cmd, git_cmd = commands
            if cd_cmd.prev or cd_cmd.nxt not in ("&&", ";") or git_cmd.prev not in ("&&", ";") or git_cmd.nxt:
                return False
            cd_words = self.drop_redirects(cd_cmd.words)
            if not cd_words or cd_words[0].text != "cd" or cd_words[0].expands or cd_words[0].glob is not None:
                return False
            if any(w.expands or w.glob is not None for w in cd_words[1:]):
                return False
            git_words = self.drop_redirects(git_cmd.words)
        if not git_words:
            return False
        head = git_words[0]
        if head.expands or head.glob is not None or _ASSIGN.match(head.text) or any(c.isspace() for c in head.text):
            return False
        return posixpath.basename(head.text) == "git"

    def scan(self, text: str, depth: int = 0) -> Finding | None:
        sc = Scanner(text, self.scan_home)
        commands = sc.run()
        # Substitutions can change saved rebase state before Git runs, even though we scan them last.
        self.standalone = depth == 0 and len(commands) == 1 and not sc.nested and not sc.has_expansion
        self.pure_git_line = depth == 0 and self._is_pure_git_line(sc, commands)
        for cmd in commands:
            for w in cmd.words:
                resolved = resolve(w, self.cwd)
                if resolved is None:
                    self.mentions_zone |= (
                        bool(_ZONE_WORDS.search(w.text)) and "/scratchpad/" not in w.text and "/agents/" not in w.text
                    )
                elif self.zones.judge(*resolved) == "shared":
                    self.mentions_zone = True
        moved_any = False
        stack: list[str | None] = []
        chain: list[Cmd] = []  # the stages of the pipeline so far
        for cmd in commands:
            if cmd.paren == "(":
                stack.append(self.cwd)
                continue
            if cmd.paren == ")":
                if stack:
                    self.cwd = stack.pop()
                continue
            self.moved = False
            piped = cmd.prev in ("|", "|&")
            chain = chain if piped else []
            self.bodies = cmd.stdin
            self.upstream = tuple(chain) if piped else None
            chain.append(cmd)
            found = self.command(cmd.words, depth)
            if found:
                return found
            if self.moved:
                moved_any = True
                cd_ok = self.cwd is not None and os.path.isdir(self.cwd) and os.access(self.cwd, os.X_OK)
                if cmd.nxt and (not cd_ok or cmd.nxt == "||"):
                    self.cd_failed_fallthrough = True
                stage = cmd.prev in ("|", "|&") or cmd.nxt in ("|", "|&", "&")
                if stage or cmd.nxt == "||" or cmd.prev == "||":
                    self.cwd = None  # it may or may not have happened in the shell that goes on: unknown
        for inner in sc.nested:
            if depth >= MAX_DEPTH:
                raise Unparseable
            found = self.nested_text(inner, depth, unknown_cwd=moved_any)
            if found:
                return found
        return None


def home_unknown(command: str) -> bool:
    """Could HOME have been changed by this command? Looked for in the text with quotes and backslashes removed (so
    `H""OME=x` counts) and, since nested bodies are part of that text, in every nested body too."""
    flat = _QUOTES.sub("", command.replace("\\\n", ""))
    return bool(_HOME_REDEFINED.search(flat) or _HOME_COMMANDS.search(flat))


def too_large(command: str, home: str, cwd: str | None) -> Finding | None:
    """A command longer than MAX_SCAN_CHARS is decided by its first MAX_SCAN_CHARS characters, deterministically: a
    delete word or a zone name there (or a cwd inside or above a zone, or inherited git path env vars pointing into a
    zone or paired with `git`) is a deny, anything else an allow (the caller logs it)."""
    head = command[:MAX_SCAN_CHARS]
    zones = Zones(home)
    inside = False
    if cwd and cwd.startswith("/"):
        for candidate in (norm(cwd), norm(os.path.realpath(cwd))):
            if zones.roots(candidate) is not None or zones.is_parent(candidate):
                inside = True
                break
    if not inside:
        for env_name in _GIT_PATH_ENV_VARS:
            env_val = os.environ.get(env_name)
            if not env_val:
                continue
            if _GIT_WORD.search(_QUOTES.sub("", head)):
                inside = True
                break
            if env_val.startswith("/"):
                for candidate in (norm(env_val), norm(os.path.realpath(env_val))):
                    if zones.roots(candidate) is not None or zones.is_parent(candidate):
                        inside = True
                        break
    if inside or plain_delete_word(head) or zone_text(head):
        return Finding("a command too large to check, with a delete word or a zone in its first 64 KB", "")
    return None


def check(command: str, home: str, cwd: str | None) -> Finding | None:
    """The finding that makes `command` a deny, or None to allow. A command that holds no delete word, no character
    that can build one, no zone and whose cwd is outside every zone is allowed at once, unparsed. Anything else is
    evaluated, and what cannot be read (a syntax error, nesting, a timeout, an internal error) is a deny. A command
    over MAX_SCAN_CHARS is decided by its head (see too_large)."""
    if not has_delete_word(command, cwd, home):
        return None
    if len(command) > MAX_SCAN_CHARS:
        return too_large(command, home, cwd)
    checker = Checker(home, cwd, None if home_unknown(command) else home)
    checker.zone_named = any(
        _ZONE_NAME.search(v) for v in (command, _QUOTES.sub("", command), _QUOTES.sub(" ", command))
    )
    checker.plain = plain_delete_word(command)
    checker.git_env = bool(_GIT_ENV.search(_QUOTES.sub("", command)))
    checker.exec_env = bool(_GIT_RISK_ENV.search(_QUOTES.sub("", command)) or _GIT_RISK_ENV.search(command))
    try:
        return checker.scan(command)
    except UnknownCommand:
        return Finding("a command word built from an expansion or a pattern, aimed at a shared dev directory", "")
    except (Unparseable, RecursionError):
        return Finding("a command too tangled to check (unterminated quote, nesting or a built command word)", "")


# -- the hook --------------------------------------------------------------------------------------------------------


def message(found: Finding) -> str:
    target = f" (target: {found.target})" if found.target else ""
    if found.hint == "agent-root":
        return (
            f"safo rmguard: blocked, {found.reason}{target}. Agent folder roots are removed by the owner in a batch, "
            "not by an agent: leave it. Inside your per-agent folder you may delete exact files and subfolders below "
            "the root, but not the root itself. To hand the folder over, print its exact name for the owner with: "
            f"ls -d -- {shlex.quote(found.target)}"
        )
    return (
        f"safo rmguard: blocked, {found.reason}{target}. Shared dev directories (~/.local/share/*-dev and the "
        "scratchpad parent /tmp/claude-*) hold other sessions' work, so nothing there is deleted, truncated or moved "
        "by pattern, by parent or by a path outside an agent folder. Instead: work in a per-agent folder (for example "
        "~/.local/share/<project>-dev/agents/<issue>-<role>/) and delete only the EXACT path of a file or subfolder "
        "strictly below its root, with no wildcard and no parent. The folder root itself is removed by the owner in a "
        "batch; to clear a pattern, list the files first and remove each by exact name."
    )


def _assignment_repl(match: re.Match[str]) -> str:
    return match.group().split("=", 1)[0] + "=<redacted>"


# Applied in order. The assignment rule redacts everything after `=` in NAME=value words (and `--password=value`).
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str | Callable[[re.Match[str]], str]], ...] = (
    (re.compile(r"(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{6,}"), r"\1 <redacted>"),
    (re.compile(r"://[^/\s:@]+:[^/\s@]+@"), "://<redacted>@"),
    (re.compile(r"\b(?:gh[pousr]_|github_pat_|sk-|xox[a-z]-|AKIA|AIza|glpat-)[A-Za-z0-9_-]{8,}"), "<redacted>"),
    (re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*=\S*"), _assignment_repl),
    (re.compile(r"(?i)(--?(?:password|passwd|secret|token|key|api-key) )\S+"), r"\1<redacted>"),
    (re.compile(r"\b[A-Za-z0-9+_-]{32,}={0,2}(?![A-Za-z0-9+_-])"), "<redacted>"),
)


def redact(command: str, home: str) -> str:
    """The command as a log may hold it: no secret-looking text, home paths shortened, one line, bounded."""
    text = command.replace(home, "~") if home else command
    for pattern, repl in _SECRET_PATTERNS:
        text = pattern.sub(repl, text)
    text = text.replace("\r", "\\r").replace("\n", "\\n").replace("\t", " ")
    return text[:MAX_LOGGED_CHARS] + ("...<cut>" if len(text) > MAX_LOGGED_CHARS else "")


def _lead_file(home: str, name: str, flags: int) -> int:
    """Open `name` in the lead-only folder through directory descriptors and return its descriptor. No symlink is
    followed, every component must belong to this user, the folder is repaired to 0700, and the file must be a regular
    file with one link, owned by this user, repaired to 0600."""
    uid = os.getuid()
    dflags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(home, dflags)  # the home itself must not be a link; a link in a parent of it is the system's own
    try:
        for n, part in enumerate(LEAD_FOLDER):
            try:
                nxt = os.open(part, dflags, dir_fd=fd)
            except FileNotFoundError:
                if flags & os.O_CREAT == 0:
                    raise
                os.mkdir(part, 0o700, dir_fd=fd)
                nxt = os.open(part, dflags, dir_fd=fd)
            os.close(fd)
            fd = nxt
            info = os.fstat(fd)
            if info.st_uid != uid:
                raise PermissionError(part)
            if n == len(LEAD_FOLDER) - 1 and stat.S_IMODE(info.st_mode) != 0o700:
                os.fchmod(fd, stat.S_IRWXU)  # owner-only; a directory needs the x bit
        opened = os.open(name, flags | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=fd)
        try:
            info = os.fstat(opened)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_nlink != 1:
                raise PermissionError(name)
            os.fchmod(opened, 0o600)
        except BaseException:
            os.close(opened)
            raise
        return opened
    finally:
        os.close(fd)


def _append_log(home: str, name: str, line: str) -> None:
    log = _lead_file(home, name, os.O_WRONLY | os.O_APPEND | os.O_CREAT)
    try:
        os.write(log, (line + "\n").encode("utf-8", "replace"))
    finally:
        os.close(log)


def append_log(home: str, name: str, line: str) -> None:
    """Append one line to a log in the lead-only folder. Never raises: a log must not block anything."""
    try:
        _append_log(home, name, line)
    except OSError:
        return


def read_small(home: str, name: str) -> str | None:
    """A small file of the lead-only folder, or None when it is missing or cannot be read safely."""
    try:
        fd = _lead_file(home, name, os.O_RDONLY)
    except OSError:
        return None
    try:
        return os.read(fd, 65536).decode("utf-8", "replace")
    except OSError:
        return None
    finally:
        os.close(fd)


def write_small(home: str, name: str, text: str) -> bool:
    try:
        fd = _lead_file(home, name, os.O_WRONLY | os.O_CREAT)
    except OSError:
        return False
    try:
        os.ftruncate(fd, 0)
        os.write(fd, text.encode("utf-8", "replace"))
        return True
    except OSError:
        return False
    finally:
        os.close(fd)


# -- integrity self-check (warn mode) --------------------------------------------------------------------------------
# A same-UID agent can edit the launcher or the settings entry; nothing here prevents that. This only makes a change
# visible: a hash of each is recorded on request, and warn mode logs once when either differs from the record.

LAUNCHER = (".config", "safo", "rmguard-hook")
SETTINGS = (".claude", "settings.json")
INTEGRITY_RECORD = "rmguard-integrity.json"
INTEGRITY_STATE = "rmguard-integrity.state"


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def integrity_now(home: str) -> dict[str, str]:
    """{"launcher": hash or "missing", "settings": hash of the rmguard hook entries or "absent"}."""
    out = {"launcher": "missing", "settings": "absent"}
    try:
        with open(os.path.join(home, *LAUNCHER), "rb") as handle:
            out["launcher"] = _digest(handle.read(1_000_000))
    except OSError:
        pass
    try:
        with open(os.path.join(home, *SETTINGS), "rb") as handle:
            data = loads(handle.read(4_000_000))
        entries = [
            entry
            for entry in data.get("hooks", {}).get("PreToolUse", [])
            if "rmguard" in json.dumps(entry, sort_keys=True)
        ]
        out["settings"] = _digest(json.dumps(entries, sort_keys=True).encode()) if entries else "absent"
    except (OSError, ValueError, AttributeError):
        out["settings"] = "unreadable"
    return out


def record_integrity(home: str) -> bool:
    return write_small(home, INTEGRITY_RECORD, json.dumps(integrity_now(home), sort_keys=True))


def integrity_check(home: str, when: dt.datetime) -> None:
    """Warn mode: log one line when the launcher or the settings entry differ from the recorded hash. A line is written
    once per change (the last logged difference is kept), and again if it changes back and then differs anew."""
    recorded = read_small(home, INTEGRITY_RECORD)
    if recorded is None:
        return
    try:
        was = loads(recorded)
    except ValueError:
        return
    now = integrity_now(home)
    differs = sorted(k for k in now if was.get(k) != now[k])
    signature = ",".join(f"{k}={now[k][:12]}" for k in differs)
    last = read_small(home, INTEGRITY_STATE) or ""
    if signature and signature != last:
        what = " and ".join("the launcher" if k == "launcher" else "the settings entry" for k in differs)
        append_log(
            home,
            "rmguard-error.log",
            f"{when.strftime('%Y-%m-%dT%H:%M:%SZ')}\twarn\tintegrity: {what} differ from the record\t",
        )
    if signature != last:
        write_small(home, INTEGRITY_STATE, signature)


def log_line(mode: str, reason: str, command: str, home: str, now: dt.datetime) -> str:
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    return f"{stamp}\t{mode}\t{reason}\t{redact(command, home)}"


def parse_mode(argv: Sequence[str]) -> str:
    """`--mode warn|enforce` or `--mode=...`; anything else, or nothing, is enforce."""
    mode = "enforce"
    words = list(argv)
    for n, word in enumerate(words):
        if word == "--mode" and n + 1 < len(words):
            mode = words[n + 1]
        elif word.startswith("--mode="):
            mode = word.split("=", 1)[1]
    return mode if mode == "warn" else "enforce"


def deny_json(reason: str) -> str:
    """The hook's deny answer. `::` is written as a JSON escape, so the output module's workflow-command escaping
    (which would corrupt the JSON) finds nothing to change."""
    text = json.dumps(
        {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            }
        }
    )
    return text.replace("::", ":\\u003a")


def _on_alarm(_signum: int, _frame: object) -> None:
    raise Timeout


def run_check(command: str, home: str, cwd: str | None) -> Finding | None:
    """check() under a wall-clock limit (a signal timer; where none can be set, no limit)."""
    try:
        old = signal.signal(signal.SIGALRM, _on_alarm)
    except (ValueError, AttributeError):  # not the main thread, or no SIGALRM
        return check(command, home, cwd)
    signal.setitimer(signal.ITIMER_REAL, TIMEOUT_SECONDS)
    try:
        return check(command, home, cwd)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


class Outcome(NamedTuple):
    reason: str  # "" to allow
    command: str  # the text to show in a log
    note: str  # a failure that was allowed (no delete word), for the error log


def gate(text: str, cwd: str | None = None, home: str | None = None) -> tuple[bool, bool, str]:
    """(evaluate it, it holds a delete word, note). If the gate itself crashes, a plain substring decides both and the
    note says so."""
    try:
        return has_delete_word(text, cwd, home), plain_delete_word(text), ""
    except Exception:
        held = any(word in text for word in ("rm", "unlink", "shred", "-delete", "-exec", "-ok"))
        return held, held, "internal error in the delete-word gate"


def evaluate(raw: str, home: str, default_cwd: str | None) -> Outcome:
    """Decide for one raw event."""
    try:
        event = loads(raw)
        if not isinstance(event, dict):
            raise ValueError
    except ValueError:
        _, held, note = gate(raw)
        if held:
            return Outcome("safo rmguard: blocked, the hook event could not be read. Retry the command.", raw, "")
        return Outcome("", raw, note or "unreadable event allowed (no delete word)")
    if event.get("tool_name") != "Bash":
        return Outcome("", "", "")
    tool_input = event.get("tool_input")
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if not isinstance(command, str):
        return Outcome("", "", "")
    cwd = event.get("cwd") if isinstance(event.get("cwd"), str) else default_cwd
    look, _, note = gate(command, cwd, home)
    if not look:
        return Outcome("", command, note)
    try:
        found = run_check(command, home, cwd)
    except Exception:  # fail closed: an evaluated command that crashes or times out is blocked
        reason = "safo rmguard: blocked, an internal error while checking the command (fail closed). Retry it."
        return Outcome(reason, command, "")
    if found is None and len(command) > MAX_SCAN_CHARS:
        return Outcome("", command, "command too large to check; allowed (no delete word or zone in its first 64 KB)")
    return Outcome(message(found) if found else "", command, "")


def main(
    argv: Sequence[str] | None = None,
    stdin: Iterable[str] | None = None,
    home: str | None = None,
    now: dt.datetime | None = None,
) -> int:
    """Read one event, print a deny when the rule bites (enforce) or log one line (warn). Never raises."""
    words = sys.argv[1:] if argv is None else list(argv)
    mode = parse_mode(words)
    home = home or os.path.expanduser("~")
    when = now or dt.datetime.now(dt.UTC)
    if "--record-integrity" in words:
        output.write(sys.stdout, "rmguard integrity record " + ("written" if record_integrity(home) else "NOT written"))
        return 0
    if mode == "warn":
        integrity_check(home, when)
    try:
        raw = "".join(stdin) if stdin is not None else sys.stdin.read()
    except (OSError, UnicodeError):
        raw = ""
    try:
        outcome = evaluate(raw, home, os.getcwd())
    except Exception:  # a bug outside the checked region: the command was never shown to hold a delete word
        outcome = Outcome("", "", "internal error while reading the event; allowed")
    if outcome.note:
        append_log(home, "rmguard-error.log", log_line(mode, outcome.note, outcome.command, home, when))
    if not outcome.reason:
        return 0
    if mode == "warn":
        short = outcome.reason.removeprefix("safo rmguard: blocked, ").split(". Shared dev", 1)[0]
        append_log(home, "rmguard-warn.log", log_line(mode, short, outcome.command, home, when))
        return 0
    output.write(sys.stdout, deny_json(outcome.reason))
    return 0


def run() -> None:
    raise SystemExit(main())


if __name__ == "__main__":
    run()
