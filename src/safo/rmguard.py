# SPDX-License-Identifier: Apache-2.0
"""Shared-directory guard: `safo-rmguard`, a PreToolUse hook for Bash (#422).

On 2026-11-23 a reviewer agent ran `rm -rf ... *.py *.log` inside `~/.local/share/reach-around-dev` and deleted another
session's logs and helper scripts. Brief text is instruction only, so this is a check on the command itself.

It is its own entry point and its own module on purpose: the dispatch guard (`safo.guard`, `safo.modes.hooks`,
`safo.geminibrief`) is frozen (owner decision 2026-10-30), so nothing here touches it. The installed hook list gets one
more PreToolUse entry for Bash (docs/rmguard.md); nothing installs it for you.

PROGRAM FAMILIES JUDGED (and only these; docs/rmguard.md has the table): `rm`, `rmdir`, `unlink`, `shred`; `find` with
`-delete` or an `-exec` of anything not read-only (after the GNU global options); `git` (a short list of read-mostly
subcommands passes, worktree add also checks the destination); `truncate`; `rsync` and `tar` with delete or
remove options or an unknown long option (abbreviations included); `mv`; `cp` onto /dev/null sources or an existing
file; `dd of=`; `tee`; `sed -i`, `perl -i`, `awk -i inplace`, `ed`, `install`, `ln -f` on existing files; an inline
`python -c`, `perl -e`, `ruby -e`, `node -e`, `php -r`; and truncating redirections. Not covered: any other program, a
script, a container bind mount, an alias or a function, a symlink into a zone.

WHAT IS EVALUATED: when the working directory is inside a shared zone or is the parent of one, every command.
Elsewhere, a command whose text
(backslash-newline pairs removed) holds a delete word (`rm`, `rmdir`, `unlink`, `shred`, a whole-word `-delete`, `find`
with `-exec`/`-execdir`/`-ok`/`-okdir`; quotes and backslashes removed first, so `r''m` counts), a character that can
build one (`$`, a backtick, `?`, `*`, `[`, `{`), or a shared zone name (`-dev`, `/tmp/claude`, `.local`; also with its
quotes or backslashes removed, so `reach-around-d''ev` counts). Every other command returns allow at once, unparsed. An
evaluated command over MAX_SCAN_CHARS is always denied.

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

Git agent folder and worktree destination checks inspect symlinks. Other checks compare paths as
text. Also outside this tokenizer's scope are hidden `xargs` input, a command word built from an
expansion whose own arguments name no zone, HOME changed by means the text scan does not see, and which agent is
running (the hook has no session identity).
"""

from __future__ import annotations

import ast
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
from collections import deque
from collections.abc import Callable, Iterable, Sequence
from typing import Any, Literal, NamedTuple

from safo import output, trust
from safo.bounded import MAX_BYTES, loads
from safo.leadwait import WRAPPERS, _ansi_c

# The shared scratch parent. Built, not written as a literal: this module only compares paths against it and never
# creates anything there, so the temp-file lint (S108) does not apply.
TMP = os.sep + "tmp"
MAX_DEPTH = 3
MAX_SCAN_CHARS = 64 * 1024
TIMEOUT_SECONDS = 3.0
LEAD_FOLDER = (".local", "share", "reach-around-lead")
MAX_LOGGED_CHARS = 500
_FIND_OUTPUT_ACTIONS = {
    action: f"`find {action}` that writes " for action in ("-fprint", "-fprint0", "-fls", "-fprintf")
}
# xargs and parallel run a command on input the line does not show, so they are handled apart, not skipped over.
WRAPS = {name: opts for name, opts in WRAPPERS.items() if name not in ("xargs", "parallel")}
WRAPS["builtin"] = frozenset()
POSITIONAL = frozenset({"flock", "taskset", "chrt"})  # one operand (lock file, CPU mask, priority) before the command


def _names(text: str) -> frozenset[str]:
    return frozenset(text.split())


# Git subcommands that cannot change a work tree: anything not here is judged by the tree it runs in (that covers
# `clean`, `reset`, `checkout`, `restore`, `rm`, `stash`, `switch`, `merge`, `rebase`, `pull`, `worktree`, mutating
# `branch`, an alias). Read-only `git branch` forms are routed to `git_safe` only after `_git_branch_readonly` passes.
GIT_SAFE = _names(
    """
    add archive blame bundle cat-file check-attr check-ignore check-ref-format cherry clone commit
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
_GIT_EXEC_KEY = re.compile(
    r"(?i)(?:pager|fsmonitor|command|editor|external|helper|program|textconv|askpass|cmd|exec"
    r"|^filter\..+\.(?:smudge|process|clean)\Z)"
)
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
# Ambient defaults commonly inherited from IDE/terminal environments that never run arbitrary user helpers.
# Inline command assignments/exports are still denied; only exact ambient os.environ matches pass.
_GIT_BENIGN_AMBIENT_ENV: dict[str, frozenset[str]] = {
    "GIT_PAGER": frozenset({"", "cat"}),
    "PAGER": frozenset({"", "cat"}),
    "GIT_EDITOR": frozenset({"false"}),
}
_LESS_BLOCKED_ENV = frozenset({"LESSOPEN", "LESSCLOSE", "LESSKEY", "LESSKEYIN", "LESSKEY_SYSTEM", "LESSKEYIN_SYSTEM"})
_LESS_SAFE_FLAGS = re.compile(r"^-[FRXimqSMNcegsw]+$")
_MORE_SAFE_FLAGS = re.compile(r"^-[dfpclsu]+$")
_PY_SAFE_BOOL_FLAGS = frozenset("IPBEOqSsu")
_PY_RISK_ENV = re.compile(r"(?<![A-Za-z0-9_])PYTHON[A-Za-z0-9_]*(?![A-Za-z0-9_])")
_LD_RISK_ENV = re.compile(r"(?<![A-Za-z0-9_])LD_[A-Za-z0-9_]*(?![A-Za-z0-9_])")
_PATH_RISK_ENV = re.compile(r"(?<![A-Za-z0-9_])PATH=")
_BARE_PYTHON_CMD = re.compile(r"^(?:python|pypy)[0-9.]*$")
_STDLIB_SHADOW_NAMES = sys.stdlib_module_names | frozenset({"sitecustomize", "usercustomize"})
_UNTRUSTED_PATH_TMP_ROOTS = (TMP, "/var/tmp")  # noqa: S108 - static denylist for PATH verification only
_UNTRUSTED_PATH_TMP_PREFIXES = tuple(root + "/" for root in _UNTRUSTED_PATH_TMP_ROOTS)
# Strictly value-validated non-executing ambient PYTHON* vars (CI/container defaults and image metadata).
_AMBIENT_PYTHON_SAFE_ENV: dict[str, re.Pattern[str]] = {
    "PYTHONDONTWRITEBYTECODE": re.compile(r"^[01]$"),
    "PYTHONUNBUFFERED": re.compile(r"^[01]$"),
    "PYTHONUTF8": re.compile(r"^[01]$"),
    "PYTHON_VERSION": re.compile(r"^[0-9]+(?:\.[0-9]+){1,3}(?:[a-z0-9.-]{0,16})?$"),
    "PYTHON_SHA256": re.compile(r"^[0-9a-f]{64}$"),
}
_PY_RO_SAFE_DATA_ATTRS = frozenset(
    {
        "day",
        "fragment",
        "hour",
        "microsecond",
        "minute",
        "month",
        "name",
        "netloc",
        "parent",
        "parents",
        "parts",
        "path",
        "query",
        "scheme",
        "second",
        "st_atime",
        "st_ctime",
        "st_gid",
        "st_mode",
        "st_mtime",
        "st_nlink",
        "st_size",
        "st_uid",
        "stem",
        "suffix",
        "suffixes",
        "utc",
        "year",
    }
)
_PY_RO_STDLIB_ALLOW = frozenset(
    {
        "base64",
        "collections",
        "csv",
        "datetime",
        "difflib",
        "fnmatch",
        "hashlib",
        "itertools",
        "json",
        "math",
        "pathlib",
        "posixpath",
        "pprint",
        "re",
        "statistics",
        "string",
        "textwrap",
        "tomllib",
        "unicodedata",
        "urllib.parse",
    }
)
_PY_RO_OPEN_MODES = frozenset({"r", "rb", "rt", "rU", "U"})
_PY_RO_OPEN_KWARGS = frozenset({"mode", "encoding", "errors", "newline"})
_PY_RO_BUILTINS_ALLOW = frozenset(
    {
        "abs",
        "all",
        "any",
        "ascii",
        "bin",
        "bool",
        "chr",
        "dict",
        "divmod",
        "enumerate",
        "float",
        "frozenset",
        "hex",
        "int",
        "isinstance",
        "len",
        "list",
        "max",
        "min",
        "oct",
        "ord",
        "pow",
        "print",
        "range",
        "repr",
        "reversed",
        "round",
        "set",
        "sorted",
        "str",
        "sum",
        "tuple",
        "zip",
    }
)
_PY_RO_MOD_CALLS: dict[str, frozenset[str]] = {
    "base64": frozenset({"b16decode", "b16encode", "b64decode", "b64encode", "urlsafe_b64decode", "urlsafe_b64encode"}),
    "collections": frozenset({"Counter", "OrderedDict", "defaultdict", "deque"}),
    "csv": frozenset({"DictReader", "reader"}),
    "datetime": frozenset({"date", "datetime", "time", "timedelta"}),
    "difflib": frozenset({"SequenceMatcher", "get_close_matches", "ndiff", "unified_diff"}),
    "fnmatch": frozenset({"filter", "fnmatch", "fnmatchcase"}),
    "hashlib": frozenset({"blake2b", "blake2s", "md5", "sha1", "sha256", "sha512"}),
    "itertools": frozenset(
        {
            "accumulate",
            "chain",
            "combinations",
            "dropwhile",
            "groupby",
            "islice",
            "permutations",
            "product",
            "takewhile",
        }
    ),
    "json": frozenset({"dumps", "load", "loads"}),
    "math": frozenset(
        {
            "ceil",
            "fabs",
            "floor",
            "gcd",
            "isfinite",
            "isinf",
            "isnan",
            "isqrt",
            "lcm",
            "log",
            "log10",
            "log2",
            "sqrt",
            "trunc",
        }
    ),
    "pathlib": frozenset({"Path", "PurePath", "PurePosixPath"}),
    "posixpath": frozenset(
        {"basename", "commonpath", "dirname", "isabs", "join", "normpath", "relpath", "split", "splitext"}
    ),
    "pprint": frozenset({"pformat", "pprint"}),
    "re": frozenset({"compile", "escape", "findall", "finditer", "fullmatch", "match", "search", "split", "sub"}),
    "statistics": frozenset({"mean", "median", "mode", "quantiles", "stdev", "variance"}),
    "textwrap": frozenset({"dedent", "fill", "indent", "shorten", "wrap"}),
    "tomllib": frozenset({"load", "loads"}),
    "unicodedata": frozenset({"category", "name", "normalize"}),
    "urllib.parse": frozenset({"parse_qs", "parse_qsl", "quote", "unquote", "urljoin", "urlparse", "urlsplit"}),
}
_PY_RO_MOD_CONSTS: dict[str, frozenset[str]] = {
    "datetime": frozenset({"timezone"}),
    "math": frozenset({"e", "inf", "pi"}),
    "re": frozenset({"ASCII", "DOTALL", "I", "IGNORECASE", "M", "MULTILINE", "S", "VERBOSE"}),
    "string": frozenset({"ascii_letters", "ascii_lowercase", "ascii_uppercase", "digits", "hexdigits"}),
}
_PY_RO_VALUE_METHODS = frozenset(
    {
        "append",
        "as_posix",
        "casefold",
        "close",
        "copy",
        "count",
        "decode",
        "digest",
        "encode",
        "end",
        "endswith",
        "exists",
        "extend",
        "find",
        "findall",
        "fullmatch",
        "get",
        "glob",
        "group",
        "groupdict",
        "groups",
        "hexdigest",
        "index",
        "is_dir",
        "is_file",
        "is_symlink",
        "isalnum",
        "isalpha",
        "isascii",
        "isdigit",
        "islower",
        "isoformat",
        "isspace",
        "isupper",
        "items",
        "iterdir",
        "join",
        "keys",
        "lower",
        "lstat",
        "lstrip",
        "match",
        "most_common",
        "partition",
        "read",
        "read_bytes",
        "read_text",
        "readline",
        "readlines",
        "relative_to",
        "removeprefix",
        "removesuffix",
        "replace",
        "resolve",
        "rfind",
        "rglob",
        "rpartition",
        "rsplit",
        "rstrip",
        "search",
        "sort",
        "span",
        "split",
        "splitlines",
        "start",
        "startswith",
        "stat",
        "strftime",
        "strip",
        "sub",
        "timestamp",
        "title",
        "upper",
        "values",
        "with_name",
        "with_suffix",
        "zfill",
    }
)
GIT_HOOK_SKIP_SUBCOMMANDS = _names("status diff rev-parse log branch")
GIT_BRANCH_READONLY_SHORT = frozenset("avrqil")
GIT_BRANCH_READONLY_NOARG = _names(
    """
    all remotes verbose no-verbose quiet no-quiet ignore-case no-ignore-case omit-empty no-omit-empty
    show-current no-color no-abbrev no-column
    """
)
GIT_BRANCH_READONLY_OPT_EQ = _names("color abbrev column")
GIT_BRANCH_READONLY_REQVAL = _names("sort format")
GIT_BRANCH_READONLY_QUERY = _names("contains no-contains merged no-merged points-at")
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
    r"|EXEC_PATH|TEMPLATE_DIR)|SSH_ASKPASS|PAGER|EDITOR|VISUAL|HOME|XDG_CONFIG_HOME|PATH(?=\+?=))(?![A-Za-z0-9_])"
)
_CONFIG_SECTION = re.compile(r'\[([A-Za-z0-9.-]+)(?:[ \t]+"((?:[^"\\]|\\.)*)")?\][ \t]*(.*)\Z')
_CONFIG_KEY = re.compile(r"([A-Za-z][A-Za-z0-9-]*)[ \t]*(?:=[ \t]*(.*))?\Z")
# Text that makes a shared zone worth a look even when no delete word shows: a dev folder, the scratchpad parent, or a
# zone parent (`.local/share`, `.local`).
_ZONE_TEXT = re.compile(r"-dev(?![A-Za-z0-9_.])|/tmp/claude|\.local(?![A-Za-z0-9_.-])")
_GIT_WORKTREE = re.compile(r"(?<![A-Za-z0-9_-])worktree(?![A-Za-z0-9_-])")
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
    hint: str = ""  # fixed diagnostic category, including "agent-root" for agent folder roots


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


def _resolve_trusted_symlink(base_dir: str, target: str) -> str | None:
    """Resolve a root-owned symlink `target` relative to symlink-free `base_dir` without collapsing unverified `..`."""
    if not target or "\0" in target or target.startswith("//"):
        return None
    trimmed = target[:-1] if len(target) > 1 and target.endswith("/") else target
    if trimmed.startswith("/"):
        parts = [] if trimmed == "/" else trimmed[1:].split("/")
        if any(part in ("", ".", "..") for part in parts):
            return None
        return trimmed
    cur_parts = [] if base_dir == "/" else base_dir[1:].split("/")
    seen_real = False
    for part in trimmed.split("/"):
        if part == "":
            return None
        if part == ".":
            if seen_real:
                return None
            continue
        if part == "..":
            if seen_real:
                return None
            if cur_parts:
                cur_parts.pop()
            continue
        seen_real = True
        cur_parts.append(part)
    return "/" + "/".join(cur_parts)


def _trusted_root_node(path: str, *, expect_dir: bool, _hops: int = 8) -> str | None:
    """Verify `path` and every ancestor are root-owned and not group/world-writable.

    Root-owned symlinks inside verified root-owned directories (such as usrmerge `/bin -> usr/bin`
    or packaged binary symlinks) are followed up to `_hops` times with every target component verified
    by the same rule. Any other symlink, relative/malformed path, non-root owner, writable directory,
    or missing/unreadable node fails closed (returns None).
    """
    if _hops < 0 or not path or "\0" in path or not path.startswith("/") or path.startswith("//"):
        return None
    trimmed = path[:-1] if len(path) > 1 and path.endswith("/") else path
    if trimmed == "/":
        parts: list[str] = []
    else:
        parts = trimmed[1:].split("/")
        if any(part in ("", ".", "..") for part in parts):
            return None
    try:
        root_st = os.lstat("/")
    except OSError:
        return None
    if not stat.S_ISDIR(root_st.st_mode) or root_st.st_uid != 0 or (root_st.st_mode & 0o022):
        return None
    cur = "/"
    for idx, part in enumerate(parts):
        is_last = idx == len(parts) - 1
        nxt = posixpath.join(cur, part)
        try:
            st = os.lstat(nxt)
        except OSError:
            return None
        if st.st_uid != 0:
            return None
        if stat.S_ISLNK(st.st_mode):
            if _hops <= 0:
                return None
            try:
                target = os.readlink(nxt)
            except OSError:
                return None
            resolved_target = _resolve_trusted_symlink(cur, target)
            if resolved_target is None:
                return None
            remaining = parts[idx + 1 :]
            if remaining:
                resolved_target = posixpath.join(resolved_target, *remaining)
            return _trusted_root_node(resolved_target, expect_dir=expect_dir, _hops=_hops - 1)
        if st.st_mode & 0o022:
            return None
        if is_last and not expect_dir:
            if not stat.S_ISREG(st.st_mode) or not (st.st_mode & 0o111):
                return None
            return nxt
        if not stat.S_ISDIR(st.st_mode):
            return None
        cur = nxt
    return cur if expect_dir else None


def _path_in_blocked_zone(path: str, *, zones: Zones | None = None, blocked_base: str | None = None) -> bool:
    """Return True if `path` lies inside an agent folder, a dev work zone, or `blocked_base`."""
    normalized = norm(path)
    if zones is not None and zones.roots(normalized) is not None:
        return True
    if blocked_base is not None:
        base_norm = norm(blocked_base)
        if normalized == base_norm or normalized.startswith(base_norm + "/"):
            return True
        real_base = os.path.realpath(blocked_base)
        if normalized == real_base or normalized.startswith(real_base + "/"):
            return True
    return False


def _inspect_path_dir(
    path: str,
    *,
    allowed_uids: frozenset[int],
    zones: Zones | None = None,
    blocked_base: str | None = None,
    _hops: int = 8,
) -> tuple[str, bool] | None:
    """Verify a PATH directory entry before resolving a binary in it.

    Returns `(resolved_dir, exists)` when `path` is absolute, free of `..`/empty segments, outside
    `blocked_base` and any dev/agent zone, and every existing ancestor (plus the directory itself
    if present) is owned by `allowed_uids`, not writable by others, and free of untrusted
    symlinks. Missing PATH directories (such as `~/.local/bin` on a fresh runner) return
    `(resolved_path, False)` only after every existing ancestor passes the same checks and the
    target lies outside blocked zones. Any failure returns None (fail closed).
    """
    if _hops < 0 or not path or "\0" in path or not path.startswith("/") or path.startswith("//"):
        return None
    trimmed = path[:-1] if len(path) > 1 and path.endswith("/") else path
    if trimmed == "/":
        parts: list[str] = []
    else:
        parts = trimmed[1:].split("/")
        if any(part in ("", ".", "..") for part in parts):
            return None
    if _path_in_blocked_zone(trimmed, zones=zones, blocked_base=blocked_base):
        return None
    try:
        root_st = os.lstat("/")
    except OSError:
        return None
    if not stat.S_ISDIR(root_st.st_mode) or root_st.st_uid not in allowed_uids or (root_st.st_mode & 0o022):
        return None
    cur = "/"
    for idx, part in enumerate(parts):
        nxt = posixpath.join(cur, part)
        if _path_in_blocked_zone(nxt, zones=zones, blocked_base=blocked_base):
            return None
        try:
            st = os.lstat(nxt)
        except FileNotFoundError:
            return trimmed, False
        except OSError:
            return None
        if st.st_uid not in allowed_uids:
            return None
        if stat.S_ISLNK(st.st_mode):
            if st.st_uid != 0 or _hops <= 0:
                return None
            try:
                target = os.readlink(nxt)
            except OSError:
                return None
            resolved_target = _resolve_trusted_symlink(cur, target)
            if resolved_target is None:
                return None
            remaining = parts[idx + 1 :]
            if remaining:
                resolved_target = posixpath.join(resolved_target, *remaining)
            return _inspect_path_dir(
                resolved_target,
                allowed_uids=allowed_uids,
                zones=zones,
                blocked_base=blocked_base,
                _hops=_hops - 1,
            )
        if not trust.trusted_directory(st, allow_sticky_root=False):
            return None
        cur = nxt
    return cur, True


def _less_env_safe(assigns: Sequence[Word] = ()) -> bool:
    """True when no `less` preprocessor/keyfile environment variables are active and any `LESS` flags are safe."""
    for name in _LESS_BLOCKED_ENV:
        if os.environ.get(name):
            return False
    for assign in assigns:
        aname = assign.text.partition("=")[0]
        if aname in _LESS_BLOCKED_ENV or aname == "LESS":
            return False
    less_opts = os.environ.get("LESS", "")
    if less_opts:
        try:
            parts = shlex.split(less_opts)
        except ValueError:
            return False
        if not all(_LESS_SAFE_FLAGS.fullmatch(part) for part in parts):
            return False
    return True


def _safe_pager_value(
    value: str,
    *,
    zones: Zones | None,
    blocked_base: str | None,
    created: set[str] | None,
    assigns: Sequence[Word] = (),
    allow_quotes: bool = False,
) -> bool:
    """Allow empty, `cat`, `less` (with safe display flags), or `more` (with safe flags), verifying the resolved
    binary via `_trusted_path_executable` and rejecting unsafe `less` preprocessor environment variables."""
    if value == "":
        return True
    if not allow_quotes and value != value.strip():
        return False
    raw = value
    if allow_quotes and len(raw) >= 2 and raw[0] in ("'", '"') and raw[-1] == raw[0]:
        raw = raw[1:-1]
    if raw == "":
        return True
    if "\0" in raw or any(ch in raw for ch in ";|&<>`$\n\r"):
        return False
    try:
        parts = shlex.split(raw)
    except ValueError:
        return False
    if not parts:
        return False
    cmd, flags = parts[0], parts[1:]
    if cmd == "cat":
        if flags:
            return False
    elif cmd == "less":
        if not _less_env_safe(assigns) or not all(_LESS_SAFE_FLAGS.fullmatch(f) for f in flags):
            return False
    elif cmd == "more":
        if not allow_quotes or not all(_MORE_SAFE_FLAGS.fullmatch(f) for f in flags):
            return False
    else:
        return False
    return _trusted_path_executable(cmd, zones=zones, blocked_base=blocked_base, created=created)


def _stat_user_gitconfig_safe(st: os.stat_result, path: str, zones: Zones | None, blocked_base: str | None) -> bool:
    """Verify an already-opened (`fstat`) non-repo gitconfig descriptor is owned by root or effective UID,
    not world-writable or shared-group-writable, and outside all dev zones and agent folders."""
    if not stat.S_ISREG(st.st_mode):
        return False
    if st.st_uid not in (0, os.geteuid()):
        return False
    if st.st_mode & 0o002:
        return False
    if (st.st_mode & 0o020) and not trust.private_group(st.st_gid):
        return False
    try:
        real = os.path.realpath(path)
    except OSError:
        return False
    if zones is not None and zones.roots(real) is not None:
        return False
    return not (blocked_base and (real == blocked_base or real.startswith(blocked_base.rstrip("/") + "/")))


def _user_gitconfig_safe(path: str, zones: Zones | None, blocked_base: str | None) -> bool:
    """Verify a non-repo gitconfig path (when present) via `lstat` before recursing into an include target."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return _stat_user_gitconfig_safe(st, path, zones, blocked_base)


def _ambient_python_env_unsafe() -> bool:
    """True when any non-empty `PYTHON*` env var (other than strictly formatted non-executing runtime/image vars)
    is set."""
    for k, v in os.environ.items():
        if not v or not k.startswith("PYTHON"):
            continue
        meta_re = _AMBIENT_PYTHON_SAFE_ENV.get(k)
        if meta_re is not None and meta_re.fullmatch(v) is not None:
            continue
        return True
    return False


def _py_path_untrusted(path: str, zones: Zones, cwd_real: str | None) -> bool:
    return (
        path in _UNTRUSTED_PATH_TMP_ROOTS
        or path.startswith(_UNTRUSTED_PATH_TMP_PREFIXES)
        or zones.roots(path) is not None
        or (cwd_real is not None and (path == cwd_real or path.startswith(cwd_real.rstrip("/") + "/")))
    )


def _verify_trusted_python_node(
    path: str,
    *,
    expect_dir: bool,
    allowed_uids: frozenset[int],
    zones: Zones,
    cwd_real: str | None = None,
    allow_missing_dir: bool = False,
    max_hops: int = 8,
) -> tuple[str, bool] | None:
    """Iteratively walk every component from `/` down to `path` via `lstat`, matching kernel symlink resolution
    without `normpath`. Rejects `/tmp`/`/var/tmp`, shared/agent zones, `cwd_real`, untrusted owners, and any
    directory writable outside the private group (including sticky directories) or group/world-writable binary."""
    if not path or "\0" in path or not path.startswith("/") or path.startswith("//"):
        return None
    trimmed = path[:-1] if len(path) > 1 and path.endswith("/") else path
    initial_parts = [] if trimmed == "/" else trimmed[1:].split("/")
    if any(part in ("", ".", "..") for part in initial_parts) or _py_path_untrusted(trimmed, zones, cwd_real):
        return None
    try:
        root_st = os.lstat("/")
    except OSError:
        return None
    if not stat.S_ISDIR(root_st.st_mode) or root_st.st_uid not in allowed_uids or (root_st.st_mode & 0o022):
        return None
    cur = "/"
    pending: deque[str] = deque(initial_parts)
    hops = max_hops
    steps = 0
    while pending:
        steps += 1
        if steps > 256:
            return None
        part = pending.popleft()
        if part in ("", "."):
            continue
        if part == "..":
            cur = posixpath.dirname(cur)
            if _py_path_untrusted(cur, zones, cwd_real):
                return None
            continue
        nxt = "/" + part if cur == "/" else f"{cur}/{part}"
        if _py_path_untrusted(nxt, zones, cwd_real):
            return None
        try:
            st = os.lstat(nxt)
        except FileNotFoundError:
            if not (expect_dir and allow_missing_dir) or any(rem in ("", ".", "..") for rem in pending):
                return None
            missing = nxt if not pending else posixpath.join(nxt, *pending)
            return None if _py_path_untrusted(missing, zones, cwd_real) else (missing, False)
        except OSError:
            return None
        if st.st_uid not in allowed_uids:
            return None
        if stat.S_ISLNK(st.st_mode):
            if st.st_uid != 0 or hops <= 0:
                return None
            hops -= 1
            try:
                target = os.readlink(nxt)
            except OSError:
                return None
            if not target or "\0" in target:
                return None
            if target.startswith("/"):
                cur = "/"
            for tp in reversed([p for p in target.split("/") if p]):
                pending.appendleft(tp)
            continue
        if not pending and not expect_dir:
            if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o022) or not (st.st_mode & 0o111):
                return None
            return nxt, True
        if not trust.trusted_directory(st, allow_sticky_root=False):
            return None
        cur = nxt
    return (cur, True) if expect_dir else None


def _safe_python_path_env(zones: Zones, cwd: str | None, cmd: str) -> bool:
    """True only when `cmd` is a bare Python command name, every ambient `PATH` directory and ancestor up to the
    resolved binary is owned by root or current user without write access by others, outside `/tmp`/`/var/tmp`/
    zones/`cwd`, and `cmd` actually resolves to a trusted regular executable in `PATH`."""
    if not cmd or _BARE_PYTHON_CMD.fullmatch(cmd) is None:
        return False
    raw_path = os.environ.get("PATH")
    if not raw_path:
        return False
    allowed_uids = frozenset({0, os.geteuid()})
    cwd_real: str | None = None
    if isinstance(cwd, str) and cwd and "\0" not in cwd and os.path.isabs(cwd):
        try:
            cwd_real = os.path.realpath(cwd)
        except OSError:
            return False
    for entry in raw_path.split(os.pathsep):
        inspected = _verify_trusted_python_node(
            entry,
            expect_dir=True,
            allowed_uids=allowed_uids,
            zones=zones,
            cwd_real=cwd_real,
            allow_missing_dir=True,
        )
        if inspected is None:
            return False
        resolved_dir, exists = inspected
        if not exists:
            continue
        candidate = posixpath.join(resolved_dir, cmd)
        try:
            os.lstat(candidate)
        except FileNotFoundError:
            continue
        except OSError:
            return False
        return (
            _verify_trusted_python_node(
                candidate, expect_dir=False, allowed_uids=allowed_uids, zones=zones, cwd_real=cwd_real
            )
            is not None
        )
    return False


def _has_cwd_module_shadow(cwd: str | None, top_modules: set[str]) -> bool:
    """True (fail closed) when `cwd` is missing/unreadable or contains a file/dir/extension shadowing any stdlib
    module (direct or transitive), `sitecustomize`/`usercustomize`, or any name in `top_modules`."""
    if not isinstance(cwd, str) or not cwd or "\x00" in cwd or not os.path.isabs(cwd):
        return True
    targets = _STDLIB_SHADOW_NAMES | top_modules
    try:
        with os.scandir(cwd) as entries:
            for entry in entries:
                name = entry.name
                if name in targets:
                    return True
                if name.endswith((".py", ".pyc", ".pyo")) and name.rsplit(".", 1)[0] in targets:
                    return True
                if name.endswith(".so") and name.split(".", 1)[0] in targets:
                    return True
    except OSError:
        return True
    return False


def _python_code_readonly(source: str) -> set[str] | None:
    """Closed read-only Python AST allowlist for RM-01 (`python3 -c` in agent worktrees / outside zones).
    Returns the set of imported top-level stdlib module names on allow, or None to fail closed."""
    if not source or len(source) > 8192 or "\0" in source:
        return None
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    nodes = list(ast.walk(tree))
    if len(nodes) > 500:
        return None

    callees = {call.func for call in nodes if isinstance(call, ast.Call)}
    attr_bases = {node.value for node in nodes if isinstance(node, ast.Attribute)}
    imported_modules: dict[str, str] = {}
    imported_callables: dict[str, tuple[str, str]] = {}
    imported_consts: dict[str, tuple[str, str]] = {}
    top_modules: set[str] = set()
    imports_pathlib = False

    for node in nodes:
        if isinstance(node, ast.stmt) and not isinstance(
            node,
            (
                ast.Expr,
                ast.Assign,
                ast.AugAssign,
                ast.If,
                ast.For,
                ast.Pass,
                ast.Break,
                ast.Continue,
                ast.Import,
                ast.ImportFrom,
                ast.With,
                ast.Assert,
            ),
        ):
            return None
        if isinstance(node, (ast.Lambda, ast.NamedExpr, ast.Await, ast.Yield, ast.YieldFrom)):
            return None
        if isinstance(node, ast.Import):
            for alias in node.names:
                mod = alias.name
                top_mod = mod.split(".")[0]
                if mod not in _PY_RO_STDLIB_ALLOW or top_mod not in sys.stdlib_module_names:
                    return None
                if "." in mod and not alias.asname:
                    return None
                bound = alias.asname or mod
                if bound.startswith("__") or bound in _PY_RO_BUILTINS_ALLOW or bound == "open":
                    return None
                imported_modules[bound] = mod
                top_modules.add(top_mod)
                if mod == "pathlib":
                    imports_pathlib = True
        elif isinstance(node, ast.ImportFrom):
            if node.level != 0 or not node.module:
                return None
            mod = node.module
            top_mod = mod.split(".")[0]
            if mod not in _PY_RO_STDLIB_ALLOW or top_mod not in sys.stdlib_module_names:
                return None
            top_modules.add(top_mod)
            if mod == "pathlib":
                imports_pathlib = True
            for alias in node.names:
                if alias.name == "*":
                    return None
                bound = alias.asname or alias.name
                if bound.startswith("__") or bound in _PY_RO_BUILTINS_ALLOW or bound == "open":
                    return None
                if alias.name in _PY_RO_MOD_CALLS.get(mod, frozenset()):
                    imported_callables[bound] = (mod, alias.name)
                elif alias.name in _PY_RO_MOD_CONSTS.get(mod, frozenset()):
                    imported_consts[bound] = (mod, alias.name)
                else:
                    return None

    reserved_targets = (
        _PY_RO_BUILTINS_ALLOW | {"open"} | set(imported_modules) | set(imported_callables) | set(imported_consts)
    )

    def _valid_bind(target: ast.expr) -> bool:
        if isinstance(target, (ast.Tuple, ast.List)):
            return all(_valid_bind(el) for el in target.elts)
        return isinstance(target, ast.Name) and not target.id.startswith("__") and target.id not in reserved_targets

    for node in nodes:
        if isinstance(node, (ast.Name, ast.Attribute)):
            ident = node.id if isinstance(node, ast.Name) else node.attr
            if ident.startswith("__"):
                return None
            if ident == "open" and node not in callees:
                return None
        if isinstance(node, ast.Name):
            if node.id in imported_modules and node not in attr_bases:
                return None
            if node.id in imported_callables and node not in callees:
                return None
        if isinstance(node, (ast.Assign, ast.For)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if not all(_valid_bind(t) for t in targets):
                return None
        if isinstance(node, ast.AugAssign) and not _valid_bind(node.target):
            return None
        if isinstance(node, ast.With):
            for item in node.items:
                if item.optional_vars is not None and not _valid_bind(item.optional_vars):
                    return None
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            for comp in node.generators:
                if comp.is_async or not _valid_bind(comp.target):
                    return None
        if isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name) and node.value.id in imported_modules:
                mod = imported_modules[node.value.id]
                if node in callees:
                    if node.attr not in _PY_RO_MOD_CALLS.get(mod, frozenset()):
                        return None
                elif node.attr not in _PY_RO_MOD_CONSTS.get(mod, frozenset()):
                    return None
            elif node not in callees and node.attr not in _PY_RO_SAFE_DATA_ATTRS:
                return None
        if isinstance(node, ast.Call):
            if any(isinstance(arg, ast.Starred) for arg in node.args):
                return None
            if any(kw.arg is None for kw in node.keywords):
                return None
            is_builtin_open = isinstance(node.func, ast.Name) and node.func.id == "open"
            is_method_open = isinstance(node.func, ast.Attribute) and node.func.attr == "open"
            if is_builtin_open or is_method_open:
                max_pos = 2 if is_builtin_open else 1
                if len(node.args) > max_pos or (is_builtin_open and len(node.args) < 1):
                    return None
                mode_expr: ast.expr | None = node.args[max_pos - 1] if len(node.args) == max_pos else None
                for kw in node.keywords:
                    if kw.arg not in _PY_RO_OPEN_KWARGS:
                        return None
                    if kw.arg == "mode":
                        if mode_expr is not None:
                            return None
                        mode_expr = kw.value
                if mode_expr is not None and not (
                    isinstance(mode_expr, ast.Constant)
                    and isinstance(mode_expr.value, str)
                    and mode_expr.value in _PY_RO_OPEN_MODES
                ):
                    return None
            elif isinstance(node.func, ast.Name):
                fname = node.func.id
                if fname in _PY_RO_BUILTINS_ALLOW:
                    if fname in ("sorted", "min", "max") and any(kw.arg == "key" for kw in node.keywords):
                        return None
                elif fname in imported_callables:
                    if imported_callables[fname] == ("re", "sub"):
                        repl_expr = node.args[1] if len(node.args) >= 2 else None
                        for kw in node.keywords:
                            if kw.arg == "repl":
                                repl_expr = kw.value
                        if not (isinstance(repl_expr, ast.Constant) and isinstance(repl_expr.value, (str, bytes))):
                            return None
                else:
                    return None
            elif isinstance(node.func, ast.Attribute):
                val = node.func.value
                attr = node.func.attr
                if isinstance(val, ast.Name) and val.id in imported_modules:
                    mod = imported_modules[val.id]
                    if attr not in _PY_RO_MOD_CALLS.get(mod, frozenset()):
                        return None
                    if mod == "re" and attr == "sub":
                        repl_expr = node.args[1] if len(node.args) >= 2 else None
                        for kw in node.keywords:
                            if kw.arg == "repl":
                                repl_expr = kw.value
                        if not (isinstance(repl_expr, ast.Constant) and isinstance(repl_expr.value, (str, bytes))):
                            return None
                elif (
                    attr not in _PY_RO_VALUE_METHODS
                    or (imports_pathlib and attr == "replace")
                    or (attr == "sort" and any(kw.arg == "key" for kw in node.keywords))
                ):
                    return None
                elif attr == "sub":
                    repl_expr = node.args[0] if len(node.args) >= 1 else None
                    for kw in node.keywords:
                        if kw.arg == "repl":
                            repl_expr = kw.value
                    if not (isinstance(repl_expr, ast.Constant) and isinstance(repl_expr.value, (str, bytes))):
                        return None
            else:
                return None
    return top_modules


_AWK_PIPE_OR_EXEC = re.compile(r"(?<!\|)\|(?!\|)|\bsystem\b|\bgetline\b")
_AWK_REGEX_PRECEDERS = frozenset("(~,;{}=!&|?:+*-/%^<>")
_AWK_REGEX_KEYWORDS = frozenset({"if", "while", "for", "return", "print", "printf", "do", "else", "in"})


def _awk_program_runs_commands(program: str) -> bool:
    """True when an awk program invokes `system`, `getline`, or a pipe (`|` / `|&`) outside `#` comments,
    quoted string literals, and `/.../` regex literals. Fails closed on unclosed strings or regexes."""
    out: list[str] = []
    i = 0
    n = len(program)
    last_tok = ""
    while i < n:
        ch = program[i]
        if ch == "#":
            nl = program.find("\n", i)
            if nl < 0:
                break
            out.append("\n")
            last_tok = "\n"
            i = nl + 1
            continue
        if ch == '"':
            i += 1
            closed = False
            while i < n:
                c = program[i]
                if c == "\\":
                    i += 2
                    continue
                if c == '"':
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed:
                return True
            out.append('""')
            last_tok = '""'
            continue
        if ch == "/" and (
            not last_tok or last_tok in _AWK_REGEX_PRECEDERS or last_tok in _AWK_REGEX_KEYWORDS or last_tok == "\n"
        ):
            i += 1
            in_class = False
            closed = False
            while i < n:
                c = program[i]
                if c == "\\" and not in_class:
                    i += 2
                    continue
                if c == "[" and not in_class:
                    in_class = True
                    i += 1
                    if i < n and program[i] == "^":
                        i += 1
                    if i < n and program[i] == "]":
                        i += 1
                    continue
                if c == "]" and in_class:
                    in_class = False
                    i += 1
                    continue
                if c == "/" and not in_class:
                    i += 1
                    closed = True
                    break
                if c == "\n":
                    return True
                i += 1
            if not closed:
                return True
            out.append("//")
            last_tok = "//"
            continue
        if ch.isspace():
            out.append(ch)
            if ch == "\n":
                last_tok = "\n"
            i += 1
            continue
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (program[j].isalnum() or program[j] == "_"):
                j += 1
            word = program[i:j]
            out.append(word)
            last_tok = word
            i = j
            continue
        out.append(ch)
        last_tok = ch
        i += 1
    stripped = "".join(out)
    return _AWK_PIPE_OR_EXEC.search(stripped) is not None


def _sed_script_dangerous(script: str) -> bool:
    """True when a sed script uses GNU sed execute (`e`, `s///e`) or file-write (`w`, `W`, `s///w`) commands."""
    i = 0
    n = len(script)

    def skip_delimited(start: int, delim: str) -> int:
        pos = start
        while pos < n:
            c = script[pos]
            if c == "\\":
                pos += 2
                continue
            if c == delim:
                return pos + 1
            pos += 1
        return -1

    while i < n:
        while i < n and script[i] in " \t\n;{}!":
            i += 1
        if i >= n:
            break
        if script[i] == "#":
            nl = script.find("\n", i)
            if nl < 0:
                break
            i = nl + 1
            continue
        # Skip optional sed address(es): numbers, $, /regex/, \XregexX, separated by `,`.
        while i < n:
            if script[i].isdigit() or script[i] in "$+,~":
                i += 1
                continue
            if script[i] == "/":
                nxt = skip_delimited(i + 1, "/")
                if nxt < 0:
                    return True
                i = nxt
                continue
            if script[i] == "\\" and i + 1 < n:
                nxt = skip_delimited(i + 2, script[i + 1])
                if nxt < 0:
                    return True
                i = nxt
                continue
            if script[i] in " \t!":
                i += 1
                continue
            break
        if i >= n or script[i] in ";\n{}":
            continue
        cmd = script[i]
        i += 1
        if cmd in ("e", "w", "W"):
            return True
        if cmd in ("s", "y"):
            if i >= n:
                return True
            delim = script[i]
            first = skip_delimited(i + 1, delim)
            if first < 0:
                return True
            second = skip_delimited(first, delim)
            if second < 0:
                return True
            i = second
            if cmd == "s":
                while i < n and script[i] not in ";\n}":
                    if script[i] in ("e", "w", "W"):
                        return True
                    i += 1
            continue
        if cmd in ("a", "i", "c"):
            # Insert/append/change text extends to the end of the line (with `\` line continuations).
            while i < n:
                nl = script.find("\n", i)
                if nl < 0:
                    i = n
                    break
                if nl > i and script[nl - 1] == "\\":
                    i = nl + 1
                    continue
                i = nl + 1
                break
            continue
        if cmd in ("b", "t", "T", ":", "r", "R", "q", "Q"):
            while i < n and script[i] not in ";\n}":
                i += 1
            continue
    return False


def _trusted_path_executable(
    command: str,
    *,
    allow_missing: bool = False,
    zones: Zones | None = None,
    blocked_base: str | None = None,
    created: set[str] | None = None,
    search_path: str | None = None,
) -> bool:
    """Resolve bare `command` along PATH, rejecting any untrusted directory before or at the binary.

    A preceding PATH directory where `command` does not exist (or a missing PATH directory) may be
    skipped only when it lies outside any agent/dev work zone and every existing ancestor (and the
    directory itself, if present) is owned by root or the effective UID, not writable by others,
    and free of untrusted symlinks. Once `command` is found in a PATH directory, that binary and
    every ancestor leading to it must be strictly root-owned, non-group/world-writable, and
    executable. When `allow_missing` is True, a command absent from every PATH directory is
    accepted only if every PATH directory passes the skip check.
    """
    if not command or "/" in command or "\0" in command or command in (".", ".."):
        return False
    raw_path = os.environ.get("PATH") if search_path is None else search_path
    if not raw_path:
        return False
    if zones is None:
        env_home = os.environ.get("HOME")
        if env_home and env_home.startswith("/"):
            zones = Zones(env_home)
    allowed_uids = frozenset({0, os.geteuid()})
    created_targets = {t for p in created for t in (norm(p), os.path.realpath(p))} if created else set()
    for entry in raw_path.split(os.pathsep):
        inspected = _inspect_path_dir(entry, allowed_uids=allowed_uids, zones=zones, blocked_base=blocked_base)
        if inspected is None:
            return False
        resolved_dir, exists = inspected
        entry_trimmed = entry[:-1] if len(entry) > 1 and entry.endswith("/") else entry
        if not exists:
            if created_targets and any(
                t == path or path.startswith(t + "/") or t.startswith(path + "/")
                for path in (entry_trimmed, resolved_dir)
                for t in created_targets
            ):
                return False
            continue
        candidate = posixpath.join(resolved_dir, command)
        lexical_candidate = posixpath.join(entry_trimmed, command)
        if created_targets and (candidate in created_targets or lexical_candidate in created_targets):
            return False
        try:
            os.lstat(candidate)
        except FileNotFoundError:
            continue
        except OSError:
            return False
        resolved_bin = _trusted_root_node(lexical_candidate, expect_dir=False)
        if resolved_bin is None:
            return False
        return os.access(resolved_bin, os.X_OK)
    return allow_missing


def _trusted_absolute_executable(path: str, *, allow_missing: bool = False) -> bool:
    """Verify an absolute helper binary path and all ancestors are root-owned and non-writable."""
    if (
        not path
        or "\0" in path
        or not path.startswith("/")
        or path.startswith("//")
        or path == "/"
        or path.endswith("/")
    ):
        return False
    resolved_parent = _trusted_root_node(posixpath.dirname(path), expect_dir=True)
    if resolved_parent is None:
        return False
    candidate = posixpath.join(resolved_parent, posixpath.basename(path))
    try:
        os.lstat(candidate)
    except FileNotFoundError:
        return allow_missing
    except OSError:
        return False
    resolved_bin = _trusted_root_node(candidate, expect_dir=False)
    if resolved_bin is None:
        return False
    return os.access(resolved_bin, os.X_OK)


def credential_helper_ok(
    value: str,
    *,
    zones: Zones | None = None,
    blocked_base: str | None = None,
    created: set[str] | None = None,
    search_path: str | None = None,
) -> bool:
    """Check a non-repository helper against the same policy in the hook and doctor."""
    if value not in GIT_CREDENTIAL_HELPERS:
        return False
    if value in ("", '""'):
        return True
    if value.startswith("!"):
        return _trusted_absolute_executable(value[1:].split(None, 1)[0], allow_missing=True)
    return _trusted_path_executable(
        f"git-credential-{value}",
        allow_missing=True,
        zones=zones,
        blocked_base=blocked_base,
        created=created,
        search_path=search_path,
    )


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
    pairs are removed first. Git's --config-env can hide a program entirely in the environment."""
    if cwd and home and cwd.startswith("/"):
        zones = Zones(home)
        here = norm(cwd)
        # inside a zone, or in the parent of one (a relative path from there reaches a zone without naming it)
        if zones.roots(here) is not None or zones.is_parent(here):
            return True
    text = text.replace("\\\n", "")
    return (
        plain_delete_word(text)
        or bool(_SUSPECT.search(text))
        or zone_text(text)
        or "--config-env" in _QUOTES.sub("", text)
        or bool(_GIT_WORKTREE.search(_QUOTES.sub("", text)))
    )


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
        self.mentions_zone = False
        self.zone_named = False  # the text names a zone (as written, or with quotes and backslashes removed)
        self.plain = False  # the text holds a delete word as written
        self.git_reason = ""
        self.git_env = False  # the text sets GIT_DIR, GIT_WORK_TREE or GIT_CONFIG*
        self.exec_env = False  # the text names a program-running git variable (GIT_SSH_COMMAND, GIT_EXEC_PATH, ...)
        self.py_env = False  # the text names a PYTHON* variable
        self.ld_env = False  # the text names a LD_* variable
        self.path_env = False  # the text sets PATH=
        self.current_head = ""  # raw command word currently being dispatched by simple()
        self.created: set[str] = set()  # targets an earlier command of this line wrote (so they exist by now)
        self.unknown_write = False  # an earlier command wrote somewhere that could not be resolved
        self.moved = False  # the command being checked changed the shell's directory
        self.cwd_shifted = False  # any earlier cd/pushd/popd or wrapper chdir shifted the working directory
        self.assigns: tuple[Word, ...] = ()
        self.bodies: tuple[str, ...] = ()  # heredoc bodies fed to the command being checked
        self.here: tuple[Word, ...] = ()  # here-string words fed to it
        self.fd_in = False  # its standard input is a descriptor (`<&3`)
        self.upstream: tuple[Cmd, ...] | None = None  # the earlier stages of the pipeline it reads from (None: none)
        self.standalone = False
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

    def chdir_of(self, word: Word) -> tuple[str | None]:
        if word.expands or word.glob is not None:
            return (None,)
        res = resolve(word, self.cwd)
        return (res[0] if res else None,)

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

    def in_cwd(self, chdir: tuple[str | None] | None, fn: Callable[[], Finding | None]) -> Finding | None:
        """Run fn with the working directory a wrapper such as `env -C` sets for the command it runs."""
        if chdir is None:
            return fn()
        saved, saved_moved, saved_shifted = self.cwd, self.moved, self.cwd_shifted
        self.cwd = chdir[0]
        self.moved = True
        self.cwd_shifted = True
        try:
            return fn()
        finally:
            self.cwd, self.moved, self.cwd_shifted = saved, saved_moved, saved_shifted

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
            # not make every unknown command word suspect.
            if self.args_touch_zone(self.drop_redirects(words[1:])):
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
            self.cwd_shifted = True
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
        self.current_head = head.text
        base = name.rstrip("0123456789.")
        if base in ("python", "pypy", "python-config"):
            base = "python"
        handler = {
            "git": self.git,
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
            "python": self.python,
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

    def _git_failed(self, reason: str) -> Literal[False]:
        """Record a fixed category only. Git input, paths and environment values are private."""
        self.git_reason = reason
        return False

    def git(self, args: list[Word]) -> Finding | None:
        """Only a short list of subcommands that cannot change a work tree is passed. Anything else (clean, reset,
        checkout, rm, stash, an alias, an unknown option) is judged by the tree it would run in."""
        base = self.cwd
        unknown = False
        lost = False  # a `-C` directory that could not be resolved
        real_base: str | None = os.path.realpath(self.cwd) if self.cwd else None  # where git really stands (symlinks)
        c_parent = False  # a `-C` directory with a `..` segment
        redirected = False  # --work-tree, --git-dir, --namespace, --super-prefix, --bare
        configs: list[Word] = []  # the values of `-c key=value` and `-ckey=value`
        moved_git = False  # a global option that moves the work tree, the repository or the configuration
        env_configs: list[str] = []  # the values of `--config-env key=ENVVAR`
        i = 0
        while i < len(args):
            t = args[i].text
            if t == "-C" and i + 1 < len(args):
                base = self.chdir_of(args[i + 1])[0]
                lost = lost or base is None
                real_base = self.real_join(real_base, args[i + 1].text, base)
                c_parent = c_parent or bool(_PARENT_SEGMENT.search(args[i + 1].text))
                i += 2
            elif t.startswith("-C") and len(t) > 2:  # the attached form, `-C<dir>`
                attached = Word(t[2:], shifted(args[i].glob), args[i].expands, args[i].quoted)
                base = self.chdir_of(attached)[0]
                lost = lost or base is None
                real_base = self.real_join(real_base, t[2:], base)
                c_parent = c_parent or bool(_PARENT_SEGMENT.search(t[2:]))
                i += 1
            elif t.startswith("-c") and len(t) > 2:
                moved_git = True
                configs.append(args[i]._replace(text=t[2:], glob=shifted(args[i].glob)))
                i += 1
            elif t in ("-c", "--exec-path", "--namespace", "--super-prefix", "--config-env") and i + 1 < len(args):
                moved_git = True
                redirected = redirected or t in ("--namespace", "--super-prefix")
                if t == "-c":
                    configs.append(args[i + 1])
                elif t == "--config-env":
                    env_configs.append(args[i + 1].text)
                i += 2
            elif t.startswith("--config-env="):
                env_configs.append(t.split("=", 1)[1])
                moved_git = True
                i += 1
            elif t.startswith(("--work-tree=", "--git-dir=")):
                moved_git = True
                redirected = True
                if t.startswith("--work-tree="):
                    base = self.chdir_of(Word(t.split("=", 1)[1], None, False, False))[0]
                i += 1
            elif t in ("--work-tree", "--git-dir") and i + 1 < len(args):
                moved_git = True
                redirected = True
                if t == "--work-tree":
                    base = self.chdir_of(args[i + 1])[0]
                i += 2
            elif t.startswith("--"):
                if t.split("=", 1)[0] not in GIT_GLOBAL_LONG:
                    unknown = True
                if t.split("=", 1)[0] not in ("--no-pager", "--paginate", "--no-optional-locks", "--no-advice"):
                    moved_git = True  # fail closed: only the plain presentation options keep the root fast path
                    redirected = redirected or t.split("=", 1)[0] in ("--bare", "--namespace", "--super-prefix")
                i += 1
            elif t.startswith("-") and t not in ("-p", "-P", "-h", "-v"):
                unknown = True
                i += 1
            elif t.startswith("-"):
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
        folder = self.agent_folder(base)
        repo_root: str | None = None
        if folder:
            if lost or base is None:
                return Finding("git -C directory could not be resolved", "", "git-cwd-unresolved")
            if moved_git:
                return Finding("git global option changes repository or configuration", "", "git-global-override")
            if c_parent:
                return Finding("git -C contains a parent directory segment", "", "git-cwd-parent")
            if real_base != base:
                return Finding("git working directory differs from its real path", "", "git-cwd-indirect")
            self.git_reason = ""
            repo_root = self.agent_repo_root(base, folder)
            skip_hooks = self.git_readonly_skip_hooks_ok(
                sub,
                rest,
                unknown=unknown,
                configs=configs,
                env_configs=env_configs,
                moved_git=moved_git,
                redirected=redirected,
            )
            if repo_root is None or not self.agent_git_context_ok(repo_root, folder=folder, skip_hooks=skip_hooks):
                category = (
                    "git-credential-helper" if self.git_reason.startswith("credential.helper ") else "git-context"
                )
                return Finding(self.git_reason or "git repository or environment unverified", "", category)
        if not unknown and (sub in GIT_SAFE or (sub == "branch" and self._git_branch_readonly(rest))):
            return self.git_safe(sub, rest, base, lost)
        if not unknown and not lost and not moved_git and self.agent_git_ok(sub, rest, base, real_base, c_parent):
            return None
        if (
            folder
            and repo_root is not None
            and (unknown or (sub not in ("clean", "worktree") and not self._agent_git_sub_ok(sub, rest, repo_root)))
        ):
            detail = "git global option not recognized" if unknown else self.git_reason
            return Finding(detail or "git subcommand or arguments unverified", "", "git-arguments")
        creating = sub == "worktree" and rest and rest[0].text == "add" and self.agent_folder(self.cwd) is None
        if not creating and self.escapes_agent_folder(
            lost or redirected or base != self.cwd, redirected or lost, real_base
        ):
            if lost:
                return Finding("git -C directory could not be resolved", "", "git-cwd-unresolved")
            if redirected:
                return Finding("git repository redirect from a shared folder", "", "git-redirect")
            return Finding(
                "git -C from a shared directory requires staying within the same agent folder",
                "",
                "git-cwd-cross-folder",
            )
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
            # A worktree destination is independent of the repository selected by -C.
            if (
                sub == "worktree"
                and not (rest and rest[0].text == "list")
                and (
                    self.near_zone()
                    or (saved and self.zones.roots(saved))
                    or self.worktree_operand_in_zone(rest, saved)
                )
            ):
                if self.new_agent_worktree(args[:i], rest):
                    return None
                return Finding("a git worktree command outside the permitted new agent directory form", "")
            if pathspecs:
                return self.judge_all(pathspecs)
            if base is None:
                if self.near_zone():
                    return Finding("git command in a working directory that could not be followed", "")
                return None
            found = self.judge_soft(Word(".", None, False, False))
            return Finding("git command in " + found.reason, found.target, found.hint) if found else None
        finally:
            self.cwd = saved

    def worktree_operand_in_zone(self, rest: list[Word], saved: str | None) -> bool:
        """True when any worktree operand resolves (lexically or through symlinks) into or above a shared zone."""
        after_dd = False
        bases = tuple(dict.fromkeys(b for b in (self.cwd, saved) if b))
        for w in rest[1:]:
            t = w.text
            if not after_dd and not w.quoted and t == "--":
                after_dd = True
                continue
            if not after_dd and t.startswith("-"):
                if t.startswith("--") and "=" in t:
                    cand = w._replace(text=t.split("=", 1)[1], glob=None)
                else:
                    continue
            else:
                cand = w
            raw = cand.text
            if "\0" in raw:
                return True
            if raw == "~" or raw.startswith("~/"):
                raw = self.home + raw[1:]
            # Resolve raw operands through symlinks before any lexical `..` collapse.
            raw_candidates = (raw,) if raw.startswith("/") else tuple(posixpath.join(base, raw) for base in bases)
            for joined in raw_candidates:
                try:
                    real_raw = os.path.realpath(joined)
                except OSError:
                    return True
                if self.zones.roots(real_raw) is not None or self.zones.is_parent(real_raw):
                    return True
            for base in bases:
                resolved = resolve(cand, base)
                if resolved is None:
                    continue
                path = resolved[0]
                if self.zones.roots(path) is not None or self.zones.is_parent(path):
                    return True
                try:
                    real = os.path.realpath(path)
                except OSError:
                    return True
                if self.zones.roots(real) is not None or self.zones.is_parent(real):
                    return True
        return False

    def new_agent_worktree(self, options: list[Word], args: list[Word]) -> bool:
        """Accept only [-C repo] worktree add [-b branch] new-agent-root [commit].

        One --no-track may immediately precede or follow the -b branch pair.

        PreToolUse cannot prevent a same-user symlink swap between inspection and Git execution (TOCTOU).
        """
        if options and (len(options) != 2 or options[0].text != "-C" or ".." in options[1].text.split("/")):
            return False
        if not args or args[0].text != "add" or self.unknown_write:
            return False
        if any(w.expands or w.glob is not None or "\0" in w.text for w in (*options, *args)):
            return False
        operands = args[1:]
        leading_no_track = bool(operands and operands[0].text == "--no-track")
        if leading_no_track:
            operands = operands[1:]
        if operands and operands[0].text == "-b":
            if len(operands) < 3 or not operands[1].text or operands[1].text.startswith("-"):
                return False
            operands = operands[2:]
            if not leading_no_track and operands[0].text == "--no-track":
                operands = operands[1:]
        elif leading_no_track:
            return False
        if len(operands) not in (1, 2) or any(not w.text or w.text.startswith("-") for w in operands):
            return False
        dest = operands[0]
        resolved = resolve(dest, self.cwd)
        if resolved is None or ".." in dest.text.split("/") or posixpath.basename(dest.text.rstrip("/")) == ".":
            return False
        path = resolved[0]
        root = self.zones.roots(path)
        if not root or not self.zones.is_agent_root(path, root):
            return False
        # Check every component without following links, including dangling ones. An earlier
        # write in the same shell command may have installed a link the filesystem cannot show yet.
        current = "/"
        for part in path.lstrip("/").split("/"):
            current = posixpath.join(current, part)
            if current in self.created:
                return False
            try:
                mode = os.lstat(current).st_mode
            except FileNotFoundError:
                continue
            except OSError:
                return False
            if current == path or not stat.S_ISDIR(mode):
                return False
        self.created.add(path)
        return True

    @staticmethod
    def real_join(real: str | None, text: str, base: str | None) -> str | None:
        """Where a `-C <text>` really leads from `real`: git follows each symlink before it resolves a `..`, so the
        answer comes from the real file system and not from the lexical path."""
        if real is None or base is None or "\0" in text or text.startswith("~"):
            return None
        return os.path.realpath(posixpath.join(real, text))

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

    def agent_repo_root(self, base: str, folder: str) -> str | None:
        """Walk upward from `base` to `folder` (inclusive) without following symlinks to find the nearest enclosing
        `.git` directory or file. Returns None (fail closed) on symlinks, escapes, pending writes, or missing `.git`."""
        if self.unknown_write:
            self.git_reason = "earlier write has an unresolved target"
            return None
        try:
            folder_st = os.lstat(folder)
        except OSError:
            self.git_reason = "agent folder unavailable"
            return None
        if not stat.S_ISDIR(folder_st.st_mode):
            self.git_reason = "agent folder is not a real directory"
            return None
        real_folder = os.path.realpath(folder)
        if real_folder != folder:
            self.git_reason = "agent folder path is indirect"
            return None
        if base == folder:
            parts: list[str] = []
        elif base.startswith(folder + "/"):
            parts = base[len(folder) + 1 :].split("/")
        else:
            self.git_reason = "git directory outside agent folder"
            return None
        cur = folder
        for part in parts:
            if part in ("", ".", ".."):
                self.git_reason = "invalid git directory component"
                return None
            cur = posixpath.join(cur, part)
            try:
                st = os.lstat(cur)
            except OSError:
                self.git_reason = "git working directory unavailable"
                return None
            if not stat.S_ISDIR(st.st_mode):
                self.git_reason = "git working directory is not a real directory"
                return None
            resolved = os.path.realpath(cur)
            if resolved != cur or not resolved.startswith(real_folder + "/"):
                self.git_reason = "git working directory path is indirect"
                return None
        cur = base
        while True:
            if cur != folder and not cur.startswith(folder + "/"):
                self.git_reason = "git directory outside agent folder"
                return None
            dot = posixpath.join(cur, ".git")
            if any(
                target == dot or target.startswith(dot + "/")
                for path in self.created
                for target in (path, os.path.realpath(path))
            ):
                self.git_reason = "earlier write touches git metadata"
                return None
            try:
                dot_st = os.lstat(dot)
            except FileNotFoundError:
                if cur == folder:
                    self.git_reason = "no .git directory or file within agent folder"
                    return None
                cur = posixpath.dirname(cur)
                continue
            except OSError:
                self.git_reason = "git metadata unavailable"
                return None
            if stat.S_ISLNK(dot_st.st_mode) or not (stat.S_ISDIR(dot_st.st_mode) or stat.S_ISREG(dot_st.st_mode)):
                self.git_reason = "git metadata is indirect or unsupported"
                return None
            resolved = os.path.realpath(cur)
            if resolved != cur or not (resolved == real_folder or resolved.startswith(real_folder + "/")):
                self.git_reason = "git repository path is indirect"
                return None
            return cur

    @staticmethod
    def _git_branch_readonly(rest: list[Word]) -> bool:
        """Allow only pure listing/query forms of `git branch`; fail closed on unknown or mutating flags."""
        list_mode = False
        positionals = 0
        after_dd = False
        k = 0
        while k < len(rest):
            a = rest[k]
            t = a.text
            if a.expands or a.redir or "\0" in t:
                return False
            if not after_dd and not a.quoted and t == "--":
                after_dd = True
                k += 1
                continue
            if not after_dd and a.glob is not None:
                return False
            if not after_dd and t.startswith("--"):
                name, eq, val = t[2:].partition("=")
                if not name:
                    return False
                if name == "list":
                    if eq:
                        return False
                    list_mode = True
                elif name in GIT_BRANCH_READONLY_QUERY:
                    if eq and not val:
                        return False
                    list_mode = True
                elif name in GIT_BRANCH_READONLY_NOARG:
                    if eq:
                        return False
                elif name in GIT_BRANCH_READONLY_OPT_EQ:
                    if eq and not val:
                        return False
                elif name in GIT_BRANCH_READONLY_REQVAL:
                    if eq:
                        if not val:
                            return False
                    else:
                        if k + 1 >= len(rest):
                            return False
                        nxt = rest[k + 1]
                        if nxt.expands or nxt.redir or nxt.glob is not None or "\0" in nxt.text:
                            return False
                        k += 1
                else:
                    return False
            elif not after_dd and t.startswith("-") and len(t) > 1:
                if any(ch not in GIT_BRANCH_READONLY_SHORT for ch in t[1:]):
                    return False
                if "l" in t[1:]:
                    list_mode = True
            else:
                positionals += 1
            k += 1
        return positionals == 0 or list_mode

    @staticmethod
    def _opt_without_eq(word: Word | None) -> bool:
        """True when `word` is an option without `=` that may consume a following `--` as its value."""
        if word is None:
            return False
        t = word.text
        return t.startswith("-") and t != "--" and "=" not in t

    @classmethod
    def git_readonly_skip_hooks_ok(
        cls,
        sub: str,
        rest: list[Word],
        *,
        unknown: bool,
        configs: list[Word],
        env_configs: list[str],
        moved_git: bool,
        redirected: bool,
    ) -> bool:
        """Return True only when `git_hooks_ok` may be skipped for a strictly read-only inspection command.
        All repository config, environment, PATH and symlink checks still run."""
        if unknown or configs or env_configs or moved_git or redirected:
            return False
        if sub not in GIT_HOOK_SKIP_SUBCOMMANDS:
            return False
        if sub == "branch":
            return cls._git_branch_readonly(rest)
        for idx, a in enumerate(rest):
            t = a.text
            if not a.quoted and t == "--":
                if not cls._opt_without_eq(rest[idx - 1] if idx > 0 else None):
                    break
                continue
            if a.expands or a.redir or "\0" in t:
                return False
            if a.glob is not None and (a.glob == 0 or t.startswith("-")):
                return False
            if t.startswith("--"):
                name = t[2:].split("=", 1)[0]
                if not name:
                    return False
                if (len(name) >= 2 and ("ext-diff".startswith(name) or "output".startswith(name))) or name.startswith(
                    ("ext-diff", "output")
                ):
                    return False
        return True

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

    def _agent_git_sub_ok(self, sub: str, rest: list[Word], repo_root: str) -> bool:
        """Vet a mutating git subcommand (args, strategy, rebase state, pull remotes) against `repo_root`."""
        self.git_reason = ""
        if sub not in GIT_AGENT_ROOT_OK:
            return self._git_failed("git subcommand not allowlisted")
        skip = self.git_strategy_skip(sub, rest)
        if skip is None or not self.agent_git_args(sub, rest):
            return self._git_failed("git strategy or arguments not allowlisted")
        if sub == "rebase":
            if (self.assigns or not self.standalone) and any(
                self.long_is(a.text, action, 1) for a in rest for action in GIT_REBASE_RESUME
            ):
                return self._git_failed("git rebase resume requires a standalone command")
            return self.git_rebase_ok(repo_root) or self._git_failed("git rebase state unverified")
        if sub == "pull":
            return self.pull_remote_ok(repo_root, rest, skip)
        return True

    def agent_git_ok(
        self, sub: str, rest: list[Word], base: str | None, real_base: str | None = None, c_parent: bool = False
    ) -> bool:
        """A per-worktree git command run at an agent folder root (or via `git -C <agent-root>` from outside shared
        zones or from within the same agent folder), with nothing that could aim it elsewhere or make it run a program.
        Anything doubtful returns False, and the caller then judges it as before."""
        if sub not in GIT_AGENT_ROOT_OK or base is None or self.cwd is None:
            return False
        if base != self.cwd and self.zones.roots(self.cwd) is not None and self.agent_folder(self.cwd) != base:
            return False
        if c_parent or real_base != os.path.realpath(base) or os.path.realpath(base) != base:
            return False  # a `..` in `-C`, or a symlink between the lexical and the real directory
        root = self.zones.roots(base)
        if root is None or not self.zones.is_agent_root(base, root):
            return False
        return self._agent_git_sub_ok(sub, rest, base)

    def agent_git_context_ok(self, base: str, *, folder: str | None = None, skip_hooks: bool = False) -> bool:
        """Even read-only commands can invoke helpers or fetch missing objects at an agent root."""
        self.git_reason = ""
        if self.git_env or self.exec_env:
            return self._git_failed("git environment override in command")
        for assign in self.assigns:
            name = assign.text.partition("=")[0]
            if (
                name == "PATH"
                or name == "LESS"
                or name in _LESS_BLOCKED_ENV
                or _GIT_ENV.match(name)
                or name in _GIT_EXEC_ENV
                or _GIT_RISK_ENV.fullmatch(name)
            ):
                return self._git_failed("git environment assignment not allowed")
        blocked_base = folder or base
        for name, value in os.environ.items():
            if name in _GIT_EXEC_ENV or name in ("GIT_EXEC_PATH", "GIT_TEMPLATE_DIR") or _GIT_ENV.fullmatch(name):
                if name in ("EDITOR", "VISUAL") and skip_hooks:
                    continue
                if name in ("GIT_PAGER", "PAGER"):
                    if not _safe_pager_value(
                        value,
                        zones=self.zones,
                        blocked_base=blocked_base,
                        created=self.created,
                        assigns=self.assigns,
                        allow_quotes=False,
                    ):
                        return self._git_failed("git pager environment not allowlisted")
                    continue
                allowed = _GIT_BENIGN_AMBIENT_ENV.get(name)
                if allowed is None or value not in allowed:
                    return self._git_failed("git environment value not allowlisted")
                if value and not _trusted_path_executable(
                    value, zones=self.zones, blocked_base=blocked_base, created=self.created
                ):
                    return self._git_failed("git environment executable untrusted")
        if not _safe_path_env(blocked_base):
            return self._git_failed("PATH unsafe for git")
        if not self.git_home_ok():
            return self._git_failed("git HOME or XDG_CONFIG_HOME unverified")
        return self.git_repo_ok(base, skip_hooks=skip_hooks, folder=folder)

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
        paths = [(path, True) for path in local]
        paths.append((posixpath.join(self.home, ".gitconfig"), False))
        paths.append((posixpath.join(self.home, ".config", "git", "config"), False))
        xdg = os.environ.get("XDG_CONFIG_HOME")
        if xdg:
            paths.append((posixpath.join(xdg, "git", "config"), False))
        paths.append((SYSTEM_GITCONFIG, False))
        return paths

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
    def git_entry_bad(
        section: str,
        sub_section: str,
        key: str,
        value: str,
        repo: bool,
        *,
        zones: Zones | None = None,
        blocked_base: str | None = None,
        created: set[str] | None = None,
        skip_hooks: bool = False,
        user_config_safe: bool = False,
        assigns: Sequence[Word] = (),
    ) -> bool:
        """The parser folds dotted and quoted subsections into the same base section."""
        if not repo and user_config_safe and section == "core" and key == "pager":
            return not _safe_pager_value(
                value,
                zones=zones,
                blocked_base=blocked_base,
                created=created,
                assigns=assigns,
                allow_quotes=True,
            )
        if not repo and user_config_safe and section == "core" and key == "editor" and skip_hooks:
            return False
        if section in ("include", "includeif") or key in GIT_CONFIG_BAD_KEYS or key.startswith("recurse"):
            return True
        if section == "filter":
            if repo or sub_section.lower() != "lfs":
                return True
            if key == "required":
                return value != "true"
            if value.startswith('"') and value.endswith('"'):
                value = value[1:-1]
            if (key, value) not in GIT_LFS_FILTERS:
                return True
            return not _trusted_path_executable(
                "git-lfs", allow_missing=True, zones=zones, blocked_base=blocked_base, created=created
            )
        if (section, key) in GIT_CONFIG_BAD_PAIRS:
            return True
        if section == "credential" and key == "helper":
            return repo or not credential_helper_ok(value, zones=zones, blocked_base=blocked_base, created=created)
        return repo and section == "url"

    def _resolve_user_git_include(self, config_path: str, raw_target: str, blocked_base: str) -> str | None:
        """Resolve a static `include.path` / `includeIf.*.path` from a verified non-repo gitconfig."""
        target = raw_target.strip()
        if len(target) >= 2 and target[0] in ("'", '"') and target[-1] == target[0]:
            target = target[1:-1]
        if not target or "\0" in target or "$" in target:
            return None
        if target.startswith("~/"):
            expanded = posixpath.join(self.home, target[2:])
        elif target.startswith("~"):
            return None
        elif target.startswith("/"):
            expanded = target
        else:
            expanded = posixpath.join(posixpath.dirname(config_path), target)
        if _PARENT_SEGMENT.search(target) or _PARENT_SEGMENT.search(expanded):
            return None
        expanded = posixpath.normpath(expanded)
        for created_path in self.created:
            for ctarget in (created_path, os.path.realpath(created_path)):
                if ctarget in (expanded, os.path.realpath(expanded)):
                    return None
        if not _user_gitconfig_safe(expanded, self.zones, blocked_base):
            return None
        return expanded

    def _check_gitconfig_tree(
        self,
        path: str,
        repo: bool,
        *,
        blocked_base: str,
        skip_hooks: bool,
        depth: int,
        visited: set[tuple[int, int]],
        entries_out: list[tuple[str, str, str, str]] | None = None,
    ) -> bool:
        if depth > 2:
            return self._git_failed("git config include depth exceeded")
        parsed = self._read_gitconfig_with_stat(path)
        if parsed is None:
            return self._git_failed("git config unreadable or unsupported")
        if parsed is False:
            return True  # FileNotFoundError: missing config/include is ignored by git
        st, entries = parsed
        file_id = (st.st_dev, st.st_ino)
        if file_id in visited:
            return self._git_failed("git config include cycle or repeated file")
        visited.add(file_id)
        user_safe = (not repo) and _stat_user_gitconfig_safe(st, path, self.zones, blocked_base)
        for section, sub_section, key, value in entries:
            if not repo and user_safe and section in ("include", "includeif") and key == "path":
                inc_path = self._resolve_user_git_include(path, value, blocked_base)
                if inc_path is None:
                    return self._git_failed("git config include path unverified")
                if not self._check_gitconfig_tree(
                    inc_path,
                    False,
                    blocked_base=blocked_base,
                    skip_hooks=skip_hooks,
                    depth=depth + 1,
                    visited=visited,
                    entries_out=entries_out,
                ):
                    return False
                continue
            if self.git_entry_bad(
                section,
                sub_section,
                key,
                value,
                repo,
                zones=self.zones,
                blocked_base=blocked_base,
                created=self.created,
                skip_hooks=skip_hooks,
                user_config_safe=user_safe,
                assigns=self.assigns,
            ):
                if section == "credential" and key == "helper":
                    if repo:
                        return self._git_failed("credential.helper forbidden in repository config")
                    if value not in GIT_CREDENTIAL_HELPERS:
                        return self._git_failed("credential.helper not allowlisted")
                    return self._git_failed("credential.helper executable or search path untrusted")
                if section in ("include", "includeif"):
                    return self._git_failed("git config include not allowed in this file")
                if section == "filter":
                    return self._git_failed("git filter or executable not allowlisted")
                if section == "url":
                    return self._git_failed("git URL rewrite in repository config")
                if key in GIT_CONFIG_BAD_KEYS:
                    return self._git_failed(f"git config key {key} not allowed")
                if (section, key) in GIT_CONFIG_BAD_PAIRS:
                    return self._git_failed(f"git config setting {section}.{key} not allowed")
                return self._git_failed("git recursive configuration not allowed")
            if entries_out is not None:
                entries_out.append((section, sub_section, key, value))
        return True

    def git_repo_ok(self, base: str, *, skip_hooks: bool = False, folder: str | None = None) -> bool:
        """The checks every agent root git command gets: the hooks folders (unless strictly read-only) and every
        configuration file. `pull_remote_ok` judges the remote URLs on top of this."""
        if self.unknown_write:
            return self._git_failed("earlier write has an unresolved target")
        dirs = self.git_dirs(base)
        if dirs is None:
            return self._git_failed("git metadata layout unverified")
        if not skip_hooks and not self.git_hooks_ok(base):
            return self._git_failed("git hooks directory or executable hook unsafe")
        paths = self.git_config_paths(base)
        if paths is None:
            return self._git_failed("git configuration paths unverified")
        cfg_targets = {target for config_path, _ in paths for target in (config_path, os.path.realpath(config_path))}
        dir_targets = {target for gdir in dirs for target in (gdir, os.path.realpath(gdir))}
        for created_path in self.created:
            for target in (created_path, os.path.realpath(created_path)):
                if target in cfg_targets or any(target == g or target.startswith(g + "/") for g in dir_targets):
                    return self._git_failed("earlier write touches git configuration or metadata")
        blocked_base = folder or self.agent_folder(base) or base
        for path, repo in paths:
            if not self._check_gitconfig_tree(
                path,
                repo,
                blocked_base=blocked_base,
                skip_hooks=skip_hooks,
                depth=0,
                visited=set(),
            ):
                return False
        return True

    @classmethod
    def git_strategy_skip(cls, sub: str, rest: list[Word]) -> set[int] | None:
        """For merge, pull and rebase: only built-in strategies (any other name runs `git-merge-<name>` from PATH) and
        plain strategy options. Returns the indexes of option values (not positional words), or None to refuse."""
        skip: set[int] = set()
        if sub not in ("merge", "pull", "rebase"):
            return skip
        i = 0
        while i < len(rest):
            t = rest[i].text
            if t == "--":
                if not cls._opt_without_eq(rest[i - 1] if i > 0 else None):
                    break
                i += 1
                continue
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

    def _read_gitconfig_with_stat(
        self, path: str
    ) -> tuple[os.stat_result, list[tuple[str, str, str, str]]] | Literal[False] | None:
        """Open one gitconfig once with `O_NOFOLLOW`, returning `(fstat, entries)`, `False` when missing, or `None`
        on error/unparseable content (eliminates check-then-use race between stat and read)."""
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return False
        except OSError:
            return None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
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
        return st, entries

    def git_config_file(self, path: str) -> list[tuple[str, str, str, str]] | None:
        """Entries (section, subsection, key, value) of one git configuration file, read without following a symlink.
        A missing file is an empty list; a file that cannot be read or understood is None (the caller fails closed)."""
        parsed = self._read_gitconfig_with_stat(path)
        if parsed is None:
            return None
        return [] if parsed is False else parsed[1]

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
            if self.unknown_write:
                return None
            if any(
                target == dot or target.startswith(dot + "/")
                for path in self.created
                for target in (path, os.path.realpath(path))
            ):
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
            folder = self.agent_folder(base)
            agents_dir = posixpath.dirname(folder) if folder else posixpath.dirname(base)
            if (
                posixpath.basename(parent) != "worktrees"
                or posixpath.basename(common) != ".git"
                or not common.startswith(self.home + "/")
                or common.startswith(agents_dir + "/")
                or self.agent_folder(common) is not None
                or os.stat(gitdir).st_uid != os.getuid()
                or self.git_pointer(posixpath.join(gitdir, "commondir")) != common
                or self.git_pointer(posixpath.join(gitdir, "gitdir")) != dot
            ):
                return None
            for created_path in self.created:
                for target in (created_path, os.path.realpath(created_path)):
                    if target in (common, gitdir) or target.startswith((common + "/", gitdir + "/")):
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
                return self._git_failed(
                    "git pull argument separator not allowed"
                )  # no real pull needs it, and git would read the next word as a remote or a URL
            if n not in skip and not word.text.startswith("-"):
                positional.append(word.text)
        name = positional[0] if positional else ""
        if name and not _REMOTE_NAME.match(name):
            return self._git_failed("git pull requires a remote name")
        paths = self.git_config_paths(base)
        if paths is None:
            return self._git_failed("git configuration paths unverified")
        remotes: dict[str, list[str]] = {}
        branch_remotes: list[str] = []
        blocked_base = self.agent_folder(base) or base
        for path, repo in paths:
            collected: list[tuple[str, str, str, str]] = []
            if not self._check_gitconfig_tree(
                path,
                repo,
                blocked_base=blocked_base,
                skip_hooks=False,
                depth=0,
                visited=set(),
                entries_out=collected,
            ):
                return False
            for section, sub_section, key, value in collected:
                if section == "url":
                    if key not in ("insteadof", "pushinsteadof") or not sub_section.startswith(GIT_SAFE_URL_PREFIXES):
                        return self._git_failed("git pull URL rewrite untrusted")
                elif section == "remote" and key in ("url", "pushurl"):
                    if not value.startswith(GIT_SAFE_URL_PREFIXES) or any(c in value for c in '"\\#; \t\0'):
                        return self._git_failed("git pull remote URL untrusted")
                    remotes.setdefault(sub_section, []).append(value)
                elif section == "branch" and key == "remote":
                    branch_remotes.append(value)
                elif section == "remote":
                    remotes.setdefault(sub_section, [])
        if any(not urls for urls in remotes.values()):
            return self._git_failed("git pull remote lacks URL")
        if name:
            return name in remotes or self._git_failed("git pull remote unknown")
        if any(b != "." and b not in remotes for b in branch_remotes):
            return self._git_failed("git pull branch remote unknown")
        return "origin" in remotes or bool(branch_remotes) or self._git_failed("git pull default remote unknown")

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
            if _GIT_EXEC_KEY.search(key):
                return Finding("a git program setting supplied through --config-env", "")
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
                if not self._opt_without_eq(rest[k - 1] if k > 0 else None):
                    break
                k += 1
                continue
            nxt = rest[k + 1] if k + 1 < len(rest) else None
            if t.startswith("--"):
                name, eq, value = t[2:].partition("=")
                word = Word(value, None, a.expands, a.quoted) if eq else nxt
                if self.abbreviates(name, "output", 2) or self.abbreviates(name, "output-directory"):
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
        operands, _ = self.operands(args, frozenset({"-e", "--expression", "-f", "--file", "-l", "--line-length"}))
        # Without an explicit script option, the first operand is the script itself.
        explicit = any(
            self.long_is(a.text, "expression", 1)
            or self.long_is(a.text, "file", 1)
            or re.match(r"^-[a-zA-Z]*[ef]", a.text)
            for a in args
        )
        scripts: list[Word] = []
        script_files: list[Word] = []
        skip_kind = ""
        for a in args:
            t = a.text
            if skip_kind:
                if skip_kind == "expr":
                    scripts.append(a)
                elif skip_kind == "file":
                    script_files.append(a)
                skip_kind = ""
                continue
            if not a.quoted and t == "--":
                break
            if t in ("-e", "--expression"):
                skip_kind = "expr"
            elif t.startswith("--expression="):
                scripts.append(Word(t.split("=", 1)[1], None, a.expands, a.quoted))
            elif t in ("-f", "--file"):
                skip_kind = "file"
            elif t.startswith("--file="):
                script_files.append(Word(t.split("=", 1)[1], None, a.expands, a.quoted))
            elif t.startswith("-") and not t.startswith("--"):
                e_pos = t.find("e", 1)
                f_pos = t.find("f", 1)
                if e_pos > 0 and (f_pos < 0 or e_pos < f_pos):
                    if e_pos + 1 < len(t):
                        scripts.append(Word(t[e_pos + 1 :], None, a.expands, a.quoted))
                    else:
                        skip_kind = "expr"
                elif f_pos > 0:
                    if f_pos + 1 < len(t):
                        script_files.append(Word(t[f_pos + 1 :], None, a.expands, a.quoted))
                    else:
                        skip_kind = "file"
        if not explicit and operands:
            scripts.append(operands[0])
        in_zone = self.cwd is not None and self.zones.roots(self.cwd) is not None
        for sf in script_files:
            if in_zone or zone_text(sf.text):
                return Finding("a sed script file in a shared dev directory", "")
        for script in scripts:
            if (script.expands or _sed_script_dangerous(script.text)) and (in_zone or zone_text(script.text)):
                return Finding("a sed script that executes commands or writes files in a shared dev directory", "")
        if not inplace:
            return None
        targets = operands if explicit else operands[1:]
        found = self.judge_existing_all(targets)
        for target in targets:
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
        in_zone = self.cwd is not None and self.zones.roots(self.cwd) is not None
        programs: list[Word] = []
        program_files: list[Word] = []
        has_program_opt = False
        skip_kind = ""
        after_dd = False
        operands: list[Word] = []
        for a in args:
            t = a.text
            if skip_kind:
                if skip_kind == "prog":
                    programs.append(a)
                elif skip_kind == "file":
                    program_files.append(a)
                skip_kind = ""
                continue
            if not after_dd and not a.quoted and t == "--":
                after_dd = True
                continue
            if not after_dd and t.startswith("-") and len(t) > 1:
                if t in ("-e", "--source"):
                    has_program_opt = True
                    skip_kind = "prog"
                elif t.startswith("--source="):
                    has_program_opt = True
                    programs.append(Word(t.split("=", 1)[1], None, a.expands, a.quoted))
                elif t.startswith("-e") and not t.startswith("--"):
                    has_program_opt = True
                    programs.append(Word(t[2:], None, a.expands, a.quoted))
                elif t in ("-f", "--file"):
                    has_program_opt = True
                    skip_kind = "file"
                elif t.startswith("--file="):
                    has_program_opt = True
                    program_files.append(Word(t.split("=", 1)[1], None, a.expands, a.quoted))
                elif t.startswith("-f") and not t.startswith("--"):
                    has_program_opt = True
                    program_files.append(Word(t[2:], None, a.expands, a.quoted))
                elif t in ("-F", "-v", "-i", "--field-separator", "--assign", "--include"):
                    skip_kind = "val"
                continue
            operands.append(a)
        if not has_program_opt and operands:
            programs.append(operands[0])
        for pf in program_files:
            if in_zone or zone_text(pf.text):
                return Finding("an awk program file aimed at a shared dev directory", "")
        for prog in programs:
            if (prog.expands or _awk_program_runs_commands(prog.text)) and (in_zone or zone_text(prog.text)):
                return Finding("an awk program that runs commands, aimed at a shared dev directory", "")
        inplace = any(
            (a.text == "-i" and n + 1 < len(args) and args[n + 1].text == "inplace")
            or a.text in ("-iinplace", "--include=inplace")
            for n, a in enumerate(args)
        )
        if not inplace:
            return None
        inplace_operands, _ = self.operands(
            args, frozenset({"-i", "-f", "-e", "-v", "-F", "--include", "--file", "--source", "--assign"})
        )
        return self.judge_existing_all(inplace_operands)

    def python(self, args: list[Word]) -> Finding | None:
        return self.interpreter(args, is_python=True)

    def interpreter(self, args: list[Word], *, is_python: bool = False) -> Finding | None:
        """`python -c`, `perl -e`, `ruby -e`, `node -e`, `php -r`: code the hook cannot read. Fail closed when the cwd
        is in or above a zone, or the program text names one; strictly allowlisted read-only stdlib `python -c` ASTs
        with closed boolean flags are allowed outside shared roots and inside agent worktrees when no `PYTHON*`/`LD_*`
        override, directory change, or CWD module shadow is present."""
        code: list[Word] = []
        isolated = False
        safe_path = False
        py_flags_ok = is_python
        if is_python:
            idx = 0
            while idx < len(args):
                a = args[idx]
                t = a.text
                if t == "-c":
                    if idx + 1 >= len(args):
                        py_flags_ok = False
                        break
                    code.append(args[idx + 1])
                    break
                if not t.startswith("-") or t.startswith("--") or len(t) < 2:
                    py_flags_ok = False
                    break
                flags = t[1:]
                if "c" in flags:
                    c_pos = flags.find("c")
                    prefix = flags[:c_pos]
                    if any(ch not in _PY_SAFE_BOOL_FLAGS for ch in prefix):
                        py_flags_ok = False
                        break
                    isolated = isolated or ("I" in prefix)
                    safe_path = safe_path or ("P" in prefix)
                    if c_pos + 1 < len(flags):
                        code.append(Word(flags[c_pos + 1 :], None, a.expands, a.quoted))
                    elif idx + 1 < len(args):
                        code.append(args[idx + 1])
                    else:
                        py_flags_ok = False
                    break
                if any(ch not in _PY_SAFE_BOOL_FLAGS for ch in flags):
                    py_flags_ok = False
                    break
                isolated = isolated or ("I" in flags)
                safe_path = safe_path or ("P" in flags)
                idx += 1
        if not code:
            for n, a in enumerate(args):
                t = a.text
                if t in ("-c", "-e", "-E", "-r", "--eval", "-p", "--print") and n + 1 < len(args):
                    code.append(args[n + 1])
                elif t.startswith("-c") and len(t) > 2 and not t.startswith("--") and t[1] == "c":
                    code.append(Word(t[2:], None, a.expands, a.quoted))
                elif re.fullmatch(r"-[a-zA-Z]*[ceEr]", t) and n + 1 < len(args):
                    code.append(args[n + 1])
            if code:
                py_flags_ok = False
        if not code:
            reads, operand = self.interpreter_reads_stdin(args)
            if reads:
                return self.stdin_program(self.depth, program_runs_sh=False)
            return self.hidden_program(operand)
        if (
            py_flags_ok
            and self.cwd is not None
            and (self.zones.roots(self.cwd) is None or self.agent_folder(self.cwd) is not None)
            and not self.path_env
            and not any(a.text.startswith("PATH=") for a in self.assigns)
            and _safe_python_path_env(self.zones, self.cwd, self.current_head)
            and not self.ld_env
            and not any(k.startswith("LD_") and v for k, v in os.environ.items())
            and (isolated or (not self.py_env and not _ambient_python_env_unsafe()))
        ):
            top_modules: set[str] = set()
            all_safe = True
            for c in code:
                if c.expands:
                    all_safe = False
                    break
                mods = _python_code_readonly(c.text)
                if mods is None:
                    all_safe = False
                    break
                top_modules.update(mods)
            if all_safe and (
                isolated or safe_path or (not self.cwd_shifted and not _has_cwd_module_shadow(self.cwd, top_modules))
            ):
                return None
        if self.cwd is not None and self.zones.roots(self.cwd) is not None:
            return Finding("an inline program run from a shared dev directory", "")
        for c in code:
            if zone_text(c.text) or ("\0" in c.text and self.near_zone()):
                return Finding("an inline program that names a shared dev directory", "")
        return None

    def follow_cd(self, args: list[Word]) -> None:
        self.moved = True
        self.cwd_shifted = True
        targets = [a for a in args if not a.text.startswith("-") or a.quoted]
        if len(targets) != 1 or targets[0].expands or targets[0].glob is not None or targets[0].text == "-":
            self.cwd = None
            return
        res = resolve(targets[0], self.cwd)
        self.cwd = res[0] if res else None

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
        saved, moved, shifted = self.cwd, self.moved, self.cwd_shifted
        if unknown_cwd:
            self.cwd = None
            self.cwd_shifted = True
        try:
            return self.scan(text, depth + 1)
        finally:
            self.cwd, self.moved, self.cwd_shifted = saved, moved, shifted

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
            if a.text in _FIND_OUTPUT_ACTIONS and not a.quoted and k + 1 < len(args):
                found = self.existing_shared(args[k + 1])
                if found:
                    return Finding(_FIND_OUTPUT_ACTIONS[a.text] + found.reason, found.target, found.hint)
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

    def scan(self, text: str, depth: int = 0) -> Finding | None:
        sc = Scanner(text, self.scan_home)
        commands = sc.run()
        # Substitutions can change saved rebase state before Git runs, even though we scan them last.
        self.standalone = depth == 0 and len(commands) == 1 and not sc.nested and not sc.has_expansion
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
        stack: list[tuple[str | None, bool]] = []
        chain: list[Cmd] = []  # the stages of the pipeline so far
        for cmd in commands:
            if cmd.paren == "(":
                stack.append((self.cwd, self.cwd_shifted))
                continue
            if cmd.paren == ")":
                if stack:
                    self.cwd, self.cwd_shifted = stack.pop()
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


def too_large() -> Finding:
    """An evaluated command must fit in the scan budget in full."""
    return Finding("a command too large to check safely (over 65,536 characters)", "", "command-size")


def check(command: str, home: str, cwd: str | None) -> Finding | None:
    """Allow commands outside the gate. Deny evaluated commands that exceed the limit or cannot be parsed."""
    if not has_delete_word(command, cwd, home):
        return None
    if len(command) > MAX_SCAN_CHARS:
        return too_large()
    checker = Checker(home, cwd, None if home_unknown(command) else home)
    checker.zone_named = any(
        _ZONE_NAME.search(v) for v in (command, _QUOTES.sub("", command), _QUOTES.sub(" ", command))
    )
    checker.plain = plain_delete_word(command)
    checker.git_env = bool(_GIT_ENV.search(_QUOTES.sub("", command)))
    checker.exec_env = bool(_GIT_RISK_ENV.search(_QUOTES.sub("", command)) or _GIT_RISK_ENV.search(command))
    checker.py_env = bool(_PY_RISK_ENV.search(_QUOTES.sub("", command)) or _PY_RISK_ENV.search(command))
    checker.ld_env = bool(_LD_RISK_ENV.search(_QUOTES.sub("", command)) or _LD_RISK_ENV.search(command))
    checker.path_env = bool(_PATH_RISK_ENV.search(_QUOTES.sub("", command)) or _PATH_RISK_ENV.search(command))
    try:
        return checker.scan(command)
    except UnknownCommand:
        return Finding(
            "a command word built from an expansion or a pattern, aimed at a shared dev directory",
            "",
            "command-dynamic",
        )
    except (Unparseable, RecursionError):
        return Finding(
            "a command too tangled to check (unterminated quote, nesting or a built command word)", "", "command-parse"
        )


# -- the hook --------------------------------------------------------------------------------------------------------


def _vocabulary(labels: set[str]) -> dict[str, str]:
    """Look up canonical text so the formatter only renders strings owned by the guard."""
    return {label: label for label in labels}


# Findings are internal data. Only exact matches from this vocabulary can reach the hook,
# including for compound reasons. Never copy a target, a partial match or an unknown name.
_MESSAGE_CATEGORIES = _vocabulary(
    {
        "agent-root",
        "command-dynamic",
        "command-parse",
        "command-size",
        "git-arguments",
        "git-context",
        "git-credential-helper",
        "git-cwd-cross-folder",
        "git-cwd-indirect",
        "git-cwd-parent",
        "git-cwd-unresolved",
        "git-global-override",
        "git-redirect",
        "shared-zone",
    }
)
_PATH_REASONS = frozenset(
    {
        "a glob inside a shared dev directory",
        "a path in a shared dev directory outside a per-agent folder",
        "a target that cannot be resolved (an expansion, or a relative path after an unfollowed cd)",
        "a target that cannot be resolved (an expansion, or a relative path)",
        "removal of a shared dev directory or one of its parents",
        "removal of an agent folder root",
    }
)
_MESSAGE_REASONS = _vocabulary(
    {
        "PATH unsafe for git",
        "`git -C` with a directory that could not be resolved",
        "`tar -C` with a directory that could not be resolved",
        "a command too large to check safely (over 65,536 characters)",
        "a command too tangled to check (unterminated quote, nesting or a built command word)",
        "a command word built from an expansion or a pattern, aimed at a shared dev directory",
        "a git command whose work tree is set by the environment, aimed near a zone",
        "a git program setting supplied through --config-env",
        "a git worktree command outside the permitted new agent directory form",
        "a program read from a process substitution, aimed at or near a shared dev directory",
        "a script written earlier in the same command line, aimed at or near a shared dev directory",
        "a sed script file in a shared dev directory",
        "a sed script that executes commands or writes files in a shared dev directory",
        "a shell that reads its program from a descriptor, aimed at or near a shared dev directory",
        "a shell that reads its program from a pipeline, aimed at or near a shared dev directory",
        "agent folder is not a real directory",
        "agent folder path is indirect",
        "agent folder unavailable",
        "an awk program file aimed at a shared dev directory",
        "an awk program that runs commands, aimed at a shared dev directory",
        "an inline program run from a shared dev directory",
        "an inline program that names a shared dev directory",
        "credential.helper executable or search path untrusted",
        "credential.helper forbidden in repository config",
        "credential.helper not allowlisted",
        "earlier write has an unresolved target",
        "earlier write touches git configuration or metadata",
        "earlier write touches git metadata",
        "git -C contains a parent directory segment",
        "git -C directory could not be resolved",
        "git -C from a shared directory requires staying within the same agent folder",
        "git HOME or XDG_CONFIG_HOME unverified",
        "git URL rewrite in repository config",
        "git command in a working directory that could not be followed",
        "git config include cycle or repeated file",
        "git config include depth exceeded",
        "git config include not allowed in this file",
        "git config include path unverified",
        "git config unreadable or unsupported",
        "git configuration for a program setting that cannot be read here",
        "git configuration from the environment that cannot be read here",
        "git configuration from the environment with a count that cannot be read",
        "git configuration from the environment with too many entries to read",
        "git configuration parameters that cannot be read here",
        "git configuration paths unverified",
        "git directory outside agent folder",
        "git environment assignment not allowed",
        "git environment executable untrusted",
        "git environment override in command",
        "git environment value not allowlisted",
        "git filter or executable not allowlisted",
        "git global option changes repository or configuration",
        "git global option not recognized",
        "git hooks directory or executable hook unsafe",
        "git metadata is indirect or unsupported",
        "git metadata layout unverified",
        "git metadata unavailable",
        "git pager environment not allowlisted",
        "git pull URL rewrite untrusted",
        "git pull argument separator not allowed",
        "git pull branch remote unknown",
        "git pull default remote unknown",
        "git pull remote URL untrusted",
        "git pull remote lacks URL",
        "git pull remote unknown",
        "git pull requires a remote name",
        "git rebase resume requires a standalone command",
        "git rebase state unverified",
        "git recursive configuration not allowed",
        "git repository or environment unverified",
        "git repository path is indirect",
        "git repository redirect from a shared folder",
        "git strategy or arguments not allowlisted",
        "git subcommand not allowlisted",
        "git subcommand or arguments unverified",
        "git working directory differs from its real path",
        "git working directory is not a real directory",
        "git working directory path is indirect",
        "git working directory unavailable",
        "input from xargs in or near a shared dev directory",
        "input from xargs with a working directory that could not be followed",
        "invalid git directory component",
        "no .git directory or file within agent folder",
        *(f"git config key {key} not allowed" for key in GIT_CONFIG_BAD_KEYS),
        *(f"git config setting {section}.{key} not allowed" for section, key in GIT_CONFIG_BAD_PAIRS),
        *_PATH_REASONS,
        *(f"a redirection that truncates {reason}" for reason in _PATH_REASONS),
        *(f"git command in {reason}" for reason in _PATH_REASONS),
        *(f"`find` that deletes in or from a shared dev directory ({reason})" for reason in _PATH_REASONS),
        *(f"`git {sub}` that writes {reason}" for sub in GIT_SAFE | {"branch"} for reason in _PATH_REASONS),
        *(prefix + reason for prefix in _FIND_OUTPUT_ACTIONS.values() for reason in _PATH_REASONS),
    }
)


def message(found: Finding) -> str:
    category = _MESSAGE_CATEGORIES.get(found.hint, "shared-zone")
    reason = _MESSAGE_REASONS.get(found.reason, "operation could not be verified")
    prefix = f"safo rmguard: blocked, [category={category}] {reason}."
    if category.startswith("git-"):
        return prefix
    if category == "agent-root":
        return (
            f"{prefix} Agent folder roots are removed by the owner in a batch. "
            "Delete only exact files or subfolders below your per-agent folder root."
        )
    return (
        f"{prefix} Shared dev directories hold other sessions' work. "
        "Use a per-agent folder such as ~/.local/share/<project>-dev/agents/<issue>-<role>/. "
        "Remove only the EXACT path of a file or subfolder below its root. "
        "The owner removes folder roots in a batch."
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
            return Outcome(
                "safo rmguard: blocked, [category=event-unreadable] the hook event could not be read. Retry it.",
                raw,
                "",
            )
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
    except Timeout:
        return Outcome(
            "safo rmguard: blocked, [category=check-timeout] internal error checking command (timed out).", command, ""
        )
    except Exception:  # fail closed: an evaluated command that crashes is blocked
        reason = "safo rmguard: blocked, [category=check-error] internal error checking command. Retry it."
        return Outcome(reason, command, "")
    return Outcome(message(found) if found else "", command, "")


def _read_event(stdin: Iterable[str] | None) -> str:
    """Use one deadline for all chunks and stop at the first excess byte."""
    data = bytearray()
    old = signal.signal(signal.SIGALRM, _on_alarm)
    try:
        signal.setitimer(signal.ITIMER_REAL, TIMEOUT_SECONDS)
        if stdin is None:
            fd = sys.stdin.fileno()
            while len(data) <= MAX_BYTES:
                chunk = os.read(fd, min(65536, MAX_BYTES + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
        else:
            for part in stdin:
                remaining = MAX_BYTES + 1 - len(data)
                data.extend(part[:remaining].encode("utf-8")[:remaining])
                if len(data) > MAX_BYTES:
                    break
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)
    if len(data) > MAX_BYTES:
        raise OverflowError
    return data.decode("utf-8")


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
        raw = _read_event(stdin)
    except Timeout:
        outcome = Outcome("safo rmguard: blocked, [category=event-timeout] reading the hook event timed out.", "", "")
    except OverflowError:
        outcome = Outcome("safo rmguard: blocked, [category=event-size] the hook event is too large.", "", "")
    except (OSError, ValueError, AttributeError):
        outcome = Outcome(
            "safo rmguard: blocked, [category=event-unreadable] the hook event could not be read.", "", ""
        )
    else:
        try:
            outcome = evaluate(raw, home, os.getcwd())
        except Exception:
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
