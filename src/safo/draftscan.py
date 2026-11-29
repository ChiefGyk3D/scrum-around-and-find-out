# SPDX-License-Identifier: Apache-2.0
"""Conservative detectors for secrets, personal identifiers and shell command lines in model output.

Each function takes the text and returns a count of matches. A caller turns a count into a rule identifier and never
echoes a match. The detectors run on the raw text and on normalized forms (HTML entities decoded, NFKC, zero-width and
other invisible characters removed, Markdown emphasis removed), and the highest count wins.

Limits, stated in docs/local-draft.md: these are shapes, not understanding. An arbitrary name, a free-form personal
detail or a secret with no known shape is not recognized, and ordinary prose that looks like a command is refused.
"""

from __future__ import annotations

import html
import math
import re
import shlex
import unicodedata
from collections.abc import Callable, Iterator
from fnmatch import fnmatchcase
from functools import lru_cache

MAX_FORM_CHARS = 80_000  # a normalized form is cut here; the caller has already capped the raw text

_INVISIBLE = {"Cf", "Mn", "Me", "Cc", "Cs", "Co", "Cn", "Zl", "Zp"}
_MD_CHARS = re.compile(r"[*~\\`]")  # emphasis, strikethrough, escapes and code marks; `_` stays (`ghp_` is a token)


def _normalize(text: str) -> str:
    """Entities decoded (twice, for a doubled escape), NFKC, then invisible characters removed, newlines kept."""
    for _ in range(2):
        text = html.unescape(text)
    text = unicodedata.normalize("NFKC", text)[:MAX_FORM_CHARS]
    return "".join(c for c in text if c in "\n\t" or unicodedata.category(c) not in _INVISIBLE)


def forms(text: str) -> list[str]:
    """The raw text and each distinct normalized form."""
    norm = _normalize(text)
    out = [text]
    for form in (norm, _MD_CHARS.sub("", norm)):
        if form not in out:
            out.append(form)
    return out


def _best(text: str, count: Callable[[str], int]) -> int:
    return max(count(form) for form in forms(text))


# ---- secrets ---------------------------------------------------------------------------------------------------

_B = r"(?<![A-Za-z0-9_])"
_TOKEN_SHAPES = re.compile(
    rf"{_B}(?:"
    r"gh[pousr]_[A-Za-z0-9]{20,200}"  # code-host personal, OAuth, user, server and refresh tokens
    r"|github_pat_[A-Za-z0-9_]{20,200}"
    r"|glpat-[A-Za-z0-9_-]{16,200}"
    r"|npm_[A-Za-z0-9]{30,200}"
    r"|xox[abposr]-[A-Za-z0-9-]{10,200}"
    r"|[sr]k_(?:live|test)_[A-Za-z0-9]{16,200}"
    r"|AIza[0-9A-Za-z_-]{30,200}"
    r"|(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ABIA|ACCA)[A-Z0-9]{16}"  # cloud access key ids
    r"|eyJ[A-Za-z0-9_-]{8,200}\.[A-Za-z0-9_-]{8,200}\.[A-Za-z0-9_-]{4,200}"  # a signed web token
    r")"
)  # every repeat is bounded, so a long run of look-alike characters cannot make the scan quadratic
_KEY_BLOCK = re.compile(r"(?<!-)-{3,10}\s{0,5}BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?\s{0,5}-{3,10}", re.IGNORECASE)
_AUTH_HEADER = re.compile(r"(?i)\bauthorization\s{0,3}[:=]\s{0,3}(?:bearer|basic|token|digest)\s{1,3}[^\s'\"`]{6,200}")
_BEARER = re.compile(r"(?i)\bbearer\s{1,3}(?=[A-Za-z0-9._~+/=-]{0,200}\d)[A-Za-z0-9._~+/=-]{16,200}")
_BASIC = re.compile(r"(?i)\bbasic\s{1,3}(?=[A-Za-z0-9+/]{0,200}\d)[A-Za-z0-9+/]{12,200}={0,2}")
_ASSIGN = re.compile(
    r"(?i)(?:key|token|secret|passw(?:or)?d|passphrase|pwd|credential)s?[\w-]{0,20}"
    r"(?:\s{0,3}[:=]\s{0,3}|\s{1,3}is\s{1,3})[\"'`]?([A-Za-z0-9+/_.=~!@#$%^&*-]{12,200})"
)


def _entropy(value: str) -> float:
    counts = {c: value.count(c) for c in set(value)}
    return -sum(n / len(value) * math.log2(n / len(value)) for n in counts.values())


def _looks_random(value: str) -> bool:
    """A long value that mixes letters and digits, or that is long and varied: a key, not a word."""
    value = value.rstrip(".,;:!)")
    if len(value) < 12:
        return False
    digits = any(c.isdigit() for c in value)
    letters = any(c.isalpha() for c in value)
    return (digits and letters and _entropy(value) >= 3.0) or (len(value) >= 20 and _entropy(value) >= 3.8)


def _secrets_in(text: str) -> int:
    n = len(_TOKEN_SHAPES.findall(text)) + len(_KEY_BLOCK.findall(text))
    n += len(_AUTH_HEADER.findall(text)) + len(_BEARER.findall(text)) + len(_BASIC.findall(text))
    n += sum(1 for m in _ASSIGN.finditer(text) if _looks_random(m.group(1)))
    return n


def count_secrets(text: str) -> int:
    return _best(text, _secrets_in)


# ---- personal identifiers --------------------------------------------------------------------------------------

_NATIONAL = re.compile(
    r"(?<![\w-])(?:"
    r"\d{3}[- ]\d{2}[- ]\d{4}"  # US social security shape
    r"|\d{3}[- ]\d{3}[- ]\d{3}"  # Canadian social insurance shape
    r"|[A-Z]{2}[ ]?\d{2}[ ]?\d{2}[ ]?\d{2}[ ]?[A-D]"  # UK national insurance shape, any prefix letters
    r"|\d{8}[A-Z]"  # Spanish national id shape
    r")(?![\w-])"
)
_NATIONAL_CUE = re.compile(
    r"(?i)\b(?:ssn|social security(?: number| no\.?)?|national insurance(?: number)?|national id(?: number)?|"
    r"passport(?: number| no\.?)?|tax id|taxpayer id|driver'?s licen[cs]e(?: number)?)\b[\s:#=]+"
    r"(?=[A-Z0-9 -]*\d)[A-Z0-9][A-Z0-9 -]{5,}"
)
_PHONE = re.compile(
    r"(?<![\w.+-])(?:\+\d{1,3}[ .-]?)?(?:\(\d{3}\)[ .-]?|\d{3}[ .-])\d{3}[ .-]\d{4}(?![\w-])"  # 3-3-4 with separators
)
_PHONE_INTL = re.compile(r"(?<![\w+])\+\d{1,3}(?:[ .-]?\d{1,5}){2,5}(?![\w-])")
_PHONE_CUE = re.compile(r"(?i)\b(?:phone|tel|telephone|mobile|cell|fax|whatsapp)\b[\s:#=.]*(\+?[\d(][\d\s().-]{5,}\d)")
_STREET_SUFFIX = (
    r"(?:street|st|avenue|ave|road|rd|boulevard|blvd|lane|ln|drive|dr|court|ct|way|place|pl|terrace|ter|highway|hwy|"
    r"parkway|pkwy|circle|cir|square|sq)"
)
# the whole vocabulary is case-insensitive (`123 main rd`); common words that sit before a suffix word in prose
# (`2 tests in place`, `5 minutes drive`) are not street names, so a match that names only such words is skipped
_ADDRESS = re.compile(rf"(?i)(?<![\w.#-])\d{{1,6}}[ \t]+((?:[\w.'-]+[ \t]+){{1,4}})({_STREET_SUFFIX})\b")
_LONG_SUFFIX = frozenset(["street", "avenue", "boulevard"])  # never confused with prose: always counted
_NOT_A_STREET = frozenset(
    [
        "a",
        "an",
        "the",
        "in",
        "on",
        "of",
        "to",
        "by",
        "for",
        "and",
        "or",
        "is",
        "are",
        "was",
        "were",
        "at",
        "as",
        "it",
        "its",
        "this",
        "that",
        "new",
        "more",
        "other",
        "same",
        "one",
        "two",
        "no",
        "all",
        "any",
        "some",
        "each",
        "every",
        "test",
        "tests",
        "file",
        "files",
        "issue",
        "issues",
        "item",
        "items",
        "line",
        "lines",
        "job",
        "jobs",
        "run",
        "runs",
        "retry",
        "retries",
        "time",
        "times",
        "check",
        "checks",
        "step",
        "steps",
        "minute",
        "minutes",
        "min",
        "mins",
        "second",
        "seconds",
        "sec",
        "secs",
        "hour",
        "hours",
        "day",
        "days",
        "week",
        "weeks",
        "month",
        "months",
        "year",
        "years",
        "ms",
        "out",
        "up",
        "down",
        "back",
        "way",
        "review",
        "approval",
        "pr",
        "prs",
    ]
)
_PO_BOX = re.compile(r"(?i)\bP\.?[ \t]?O\.?[ \t]+Box[ \t]+\d+")


def _digits(s: str) -> int:
    return sum(c.isdigit() for c in s)


def _national_in(text: str) -> int:
    return len(_NATIONAL.findall(text)) + sum(1 for _ in _NATIONAL_CUE.finditer(text))


def _phone_in(text: str) -> int:
    n = len(_PHONE.findall(text))
    n += sum(1 for m in _PHONE_INTL.finditer(text) if 8 <= _digits(m.group()) <= 15)
    n += sum(1 for m in _PHONE_CUE.finditer(text) if 7 <= _digits(m.group(1)) <= 15)
    return n


def _is_street(words: str) -> bool:
    """A name made only of ordinary prose words is not a street; any other word makes it one."""
    return any(w.strip(".,'-").lower() not in _NOT_A_STREET for w in words.split())


def _address_in(text: str) -> int:
    return sum(
        1 for m in _ADDRESS.finditer(text) if m.group(2).lower() in _LONG_SUFFIX or _is_street(m.group(1))
    ) + len(_PO_BOX.findall(text))


def count_national_ids(text: str) -> int:
    return _best(text, _national_in)


def count_phones(text: str) -> int:
    return _best(text, _phone_in)


def count_addresses(text: str) -> int:
    return _best(text, _address_in)


# ---- shell command lines ---------------------------------------------------------------------------------------

# Files, permissions, network, privilege, services, editors: a match at the start of a segment is enough.
_CMD_ANY = frozenset(
    [
        "rm",
        "rmdir",
        "unlink",
        "shred",
        "cp",
        "mv",
        "ln",
        "dd",
        "chmod",
        "chown",
        "chgrp",
        "chattr",
        "setfacl",
        "mkfs",
        "mount",
        "umount",
        "curl",
        "wget",
        "nc",
        "ncat",
        "netcat",
        "scp",
        "sftp",
        "rsync",
        "ssh",
        "telnet",
        "ftp",
        "sudo",
        "doas",
        "su",
        "pkexec",
        "systemctl",
        "service",
        "journalctl",
        "crontab",
        "kill",
        "killall",
        "pkill",
        "tee",
        "xargs",
        "iptables",
        "nft",
        "ufw",
        "useradd",
        "userdel",
        "usermod",
        "passwd",
        "eval",
        "nohup",
        "vim",
        "vi",
        "nano",
        "emacs",
        "ed",
        "remove-item",
        "invoke-webrequest",
        "invoke-expression",
        "iex",
        "del",
    ]
)
# Interpreters, package managers, version control, containers and tools whose names are also nouns or verbs: a lowercase
# start matches; a capitalized one (a sentence start) matches only with a flag, a path or a variable after it.
_CMD_TOOL = frozenset(
    [
        "python",
        "python3",
        "perl",
        "ruby",
        "node",
        "php",
        "lua",
        "bash",
        "sh",
        "zsh",
        "ksh",
        "dash",
        "fish",
        "pwsh",
        "powershell",
        "pip",
        "pip3",
        "pipx",
        "npm",
        "npx",
        "yarn",
        "pnpm",
        "cargo",
        "gem",
        "go",
        "apt",
        "apt-get",
        "dnf",
        "yum",
        "brew",
        "apk",
        "pacman",
        "snap",
        "flatpak",
        "git",
        "gh",
        "svn",
        "hg",
        "docker",
        "podman",
        "kubectl",
        "helm",
        "terraform",
        "tofu",
        "ansible",
        "make",
        "cmake",
        "tar",
        "unzip",
        "zip",
        "gzip",
        "sed",
        "awk",
        "install",
        "export",
        "alias",
        "source",
        "touch",
        "mkdir",
        "find",
        "env",
        "time",
        "exec",
        "command",
        "dotnet", "mvn", "gradle", "sbt", "lein", "ant", "ninja", "conda", "mamba", "micromamba", "nox", "tox",
        "sqlite3", "psql", "mysql", "gdb",
    ]
)  # fmt: skip
# Wrappers that run the command after their own options. Per wrapper: the short options that take a value, the long
# options that take a value, and how many plain operands come before the wrapped command.
_WRAPPERS: dict[str, tuple[str, frozenset[str], int]] = {
    "env": ("uCaS", frozenset(["unset", "chdir", "argv0", "split-string", "block-signal", "default-signal"]), 0),
    "sudo": ("ughpCDRTUrt", frozenset(["user", "group", "host", "prompt", "chdir", "role", "type"]), 0),
    "doas": ("uC", frozenset(), 0),
    "nice": ("n", frozenset(["adjustment"]), 0),
    "nohup": ("", frozenset(), 0),
    "time": ("fo", frozenset(["format", "output"]), 0),
    "timeout": ("sk", frozenset(["signal", "kill-after"]), 1),
    "xargs": ("IniPLdEsa", frozenset(["replace", "max-args", "max-procs", "delimiter", "arg-file"]), 0),
    "exec": ("a", frozenset(), 0),
    "command": ("", frozenset(), 0),
    "builtin": ("", frozenset(), 0),
    "setsid": ("", frozenset(), 0),
    "ionice": ("cnpPt", frozenset(["class", "classdata", "pid"]), 0),
    "stdbuf": ("ioe", frozenset(["input", "output", "error"]), 0),
    "flock": ("wE", frozenset(["timeout", "conflict-exit-code"]), 1),
    "taskset": ("c", frozenset(["cpu-list"]), 1),
    "chrt": ("", frozenset(), 1),
    "watch": ("ndw", frozenset(["interval"]), 0),
    "strace": ("oeEpsPuabO", frozenset(["output", "expr"]), 0),
    "busybox": ("", frozenset(), 0),
}
# Execution families: shells, interpreters, one-line evaluators, JVM and statistics runtimes. Each runs a script from a
# file, from standard input (`sh <<< 'x'`) or inline (`-c`, `-e`, `-r`, `eval`). In lowercase with anything after it, or
# with an input redirection, or after a wrapper, it is a command; in another case it is one when a flag, path, variable,
# quote or inline-program flag follows. The list is best-effort and open-ended (docs/local-draft.md).
_EXEC_FAMILIES = frozenset(
    [
        "bash", "sh", "zsh", "dash", "ksh", "mksh", "csh", "tcsh", "fish", "ash", "rbash", "yash", "osh", "ysh", "rc",
        "es", "nu", "nushell", "elvish", "xonsh", "pdksh", "posh", "toybox", "busybox",
        "python", "perl", "ruby", "node", "nodejs", "php", "lua", "luajit", "pwsh", "powershell", "deno", "bun", "r",
        "rscript", "julia", "java", "jshell", "kotlin", "kotlinc", "scala", "groovy", "clojure", "clj", "tclsh", "wish",
        "expect", "awk", "gawk", "mawk", "nawk", "osascript", "cscript", "wscript", "cmd", "ghci", "runghc", "racket",
        "guile", "sbcl", "ocaml", "elixir", "iex", "erl", "escript", "dart", "swift", "uv", "uvx", "pipenv", "poetry",
        "pdm", "hatch", "rye", "npx", "bunx",
    ]
)  # fmt: skip
_INLINE_FLAG = re.compile(
    r"(?i)(?:^|\s)(?:-[A-Za-z]*[ceErCpx]\b|--(?:command|eval|print|exec|run)\b|-(?:command|encodedcommand|ec)\b|"
    r"eval\b|run\b|exec\b)"
)
_QUOTE = re.compile(r"[\"']")
_PROMPT = re.compile(r"^(?:PS [^>]*>|[$#%>])[ \t]+")
_LEAD = re.compile(r"^(?:[ \t]*(?:>[ \t]+)+|[ \t]*>$|[ \t]*(?:[-*+]|\d{1,3}[.)])[ \t]+|[ \t]*#{1,6}[ \t]+|[ \t]+)")
_ASSIGN_PREFIX = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=\S*[ \t]+")
_SPLIT = re.compile(r"\|\||&&|[|;&]|\n")
_CODE_SPAN = re.compile(r"(?<!`)`{1,3}([^`]{1,500})`{1,3}(?!`)")
_ARGISH = re.compile(r"(?:^|\s)(?:-{1,2}[A-Za-z]|[~./$]\S|\S*\.[A-Za-z0-9]{1,5}\b|\S+=\S)")
_REDIRECT = re.compile(
    r"(?<![-=<>|&\w])(?:\d?>>|&>|\d?>(?![>=]))[ \t]*(?:/[\w.-]|~|\.{1,2}/|\$\w|[A-Za-z_][\w./~$-]*\.[A-Za-z0-9]{1,5}\b)"
)
_HEREDOC = re.compile(r"<<-?[ \t]*['\"]?[A-Za-z_]\w*")


# a redirection counts when the line is a shell-shaped statement: a word, optional arguments, then the redirection
_REDIRECT_CMD = re.compile(r"^[A-Za-z_./~$][\w./~$:=-]*(?:[ \t]+\S+){0,8}?[ \t]*(?:\d?>>|&>|\d?>(?![>=]))")


def _logical_lines(text: str) -> list[str]:
    """Physical lines, with a backslash continuation joined to the line after it."""
    out: list[str] = []
    carry = ""
    for line in text.splitlines():
        stripped = line.rstrip()
        if stripped.endswith("\\") and not stripped.endswith("\\\\"):
            carry += stripped[:-1] + " "
            continue
        out.append(carry + line)
        carry = ""
    if carry:
        out.append(carry)
    return out


def _strip_lead(segment: str) -> str:
    previous = None
    while previous != segment:
        previous = segment
        segment = _LEAD.sub("", segment, count=1).lstrip("({!")
        segment = _PROMPT.sub("", segment, count=1)
    return segment.strip()


_EXE_SUFFIX = re.compile(r"\.(?:exe|com|bat|cmd)$")


def _family(name: str) -> str:
    """A command name in lowercase, without a path, a Windows executable suffix or a trailing version
    (`/usr/bin/Python3.12` is `python`, `C:\\Windows\\CMD.EXE` is `cmd`)."""
    base = re.split(r"[/\\]", name)[-1].lower()
    return re.sub(r"[\d.]+$", "", _EXE_SUFFIX.sub("", base))


_KNOWN = frozenset(_CMD_ANY | _CMD_TOOL | _EXEC_FAMILIES | frozenset(_WRAPPERS))


_OPERATOR_CHARS = frozenset("<>|&;()")


def _lex(segment: str) -> tuple[list[str], bool, bool, bool] | None:
    """Words of a segment as a POSIX shell lexer reads them (whitespace splits words, quotes and escapes are removed,
    operator runs stand apart), with redirections and their targets removed. Returns the words, whether input is
    redirected or fed (`<`, `<<<`), whether any redirection was present, and whether a process substitution was seen;
    None when the segment cannot be parsed (an unclosed quote)."""
    try:
        lexer = shlex.shlex(segment, posix=True, punctuation_chars="<>|&;()")
        lexer.whitespace_split = True
        lexer.commenters = ""
        tokens = list(lexer)
    except ValueError:
        return None
    words: list[str] = []
    fed = redirected = proc_subst = False
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok and set(tok) <= _OPERATOR_CHARS:
            if tok.endswith(("<(", ">(")) or tok in {"<(", ">("}:
                proc_subst = True
            elif "<" in tok or ">" in tok:
                redirected = True
                fed = fed or "<" in tok
                if words and words[-1].isdigit() and i > 0 and tokens[i - 1] == words[-1]:
                    words.pop()  # a file descriptor number (`2>x`)
                i += 2  # the operator and its target
                continue
            i += 1
            continue
        words.append(tok)
        i += 1
    return words, fed, redirected, proc_subst


def _unwrap(words: list[str]) -> tuple[list[str], str, int, bool]:
    """Drop wrapper words and their options. Returns the words that start the wrapped command, the command string named
    by `env -S`, how many wrappers were dropped, and whether the chain ran out of room (a wrapper still in front)."""
    extra = ""
    dropped = 0
    for _ in range(len(words) + 1):  # each pass drops at least one word, so the word count bounds the chain
        if len(words) < 2 or (name := words[0].rsplit("/", 1)[-1].lower()) not in _WRAPPERS:
            return words, extra, dropped, False
        short, long_opts, operands = _WRAPPERS[name]
        rest = words[1:]
        while rest and rest[0].startswith("-") and rest[0] != "-":
            opt = rest.pop(0)
            if opt == "--":
                break
            if opt.startswith("--"):
                key, has_value, value = opt[2:].partition("=")
                if key == "split-string":
                    extra = " ".join([value, *rest]).strip()
                if key in long_opts and not has_value and rest:
                    rest.pop(0)
                continue
            for i, ch in enumerate(opt[1:], 1):
                if ch in short:
                    if ch == "S" and name == "env":
                        extra = " ".join([opt[i + 1 :], *rest]).strip()
                    if i == len(opt) - 1 and rest:
                        rest.pop(0)  # the value is the next word
                    break
        if name == "env":
            while rest and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", rest[0]):
                rest.pop(0)  # NAME=value operands
        del rest[:operands]
        words = rest
        dropped += 1
    return words, extra, dropped, True  # the bound was reached with a wrapper still in front: fail closed


# Shell syntax found by shape, before any table of command names is consulted. Every pattern is linear: no nested
# repeats, single characters and bounded classes only.
_PROC_SUBST = re.compile(r"[<>]\(")
_ANSI_C = re.compile(r"\$['\"]")
# a redirection operator written against its target: `2>&1`, `&>>out`, `>|out`, `<in`, `>out`, `sh<<<'x'`; not `->`,
# `=>`, `>=`, `<=`, and not an operator followed by a space (a comparison or a quote marker); `<3` and `<-x` are
# redirections when a space or the line start comes before them (`a<1` and `<- ` stay comparisons and arrows)
_ATTACHED_REDIRECT = re.compile(
    r"(?<![-=<>|&])(?:&>>?|\d{0,2}(?:>>|>&|>\||<<<|<<-?|<&|>)|(?:(?<!\S)<(?!-\s)|<(?![\d-]))(?![A-Za-z/!?][^\s<>]{0,60}>))(?![\s=<>|&(])"
)
_HTML_TAG = re.compile(r"<[A-Za-z/!?][^\s<>]{0,60}>")
_CONTRACTION = re.compile(r"^[A-Za-z]+(?:'(?:s|t|d|m|ll|re|ve)|')$", re.IGNORECASE)
_WINDOWS_SHELLS = frozenset(["powershell", "pwsh", "cmd", "cscript", "wscript"])
# words that follow a capitalized shell name in ordinary prose (`PowerShell is supported`)
_PROSE_NEXT = frozenset(
    [
        "is", "are", "was", "were", "be", "been", "has", "have", "had", "can", "could", "will", "would", "should",
        "may", "might", "must", "does", "do", "did", "the", "a", "an", "of", "for", "in", "on", "at", "to", "and",
        "or", "as", "with", "without", "by", "from", "it", "its", "this", "that", "these", "those", "not", "no",
        "also", "now", "then", "still", "only", "just", "only", "support", "supports", "supported", "script",
        "scripts", "version", "versions", "shell", "shells", "session", "sessions", "profile", "module", "modules",
    ]
)  # fmt: skip
_VERSION = re.compile(r"^v?\d[\d.x]*$")


_ASSIGN_WORD = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
# a redirection word standing alone takes the next word as its target; one with the target attached stands by itself
_REDIR_ALONE = re.compile(r"^(?:\d{0,2}(?:>>|<<<|<<-?|>&|<&|>\||<>|>|<)|&>>?)$")
_REDIR_START = re.compile(r"^(?:\d{0,2}[<>]|&>)")
_AMOUNT = re.compile(r"^\$\d[\d,.]*$")  # `$5`, `$12.50`: a price, not a positional parameter
_TILDE = re.compile(r"^~[\w-]*(?:/|$)")
_GLOB = re.compile(r"[*?\[]")
_CMDLET = re.compile(r"^[A-Z][a-z]+-[A-Z]\w+$")
_GLOB_MAX = 64


def _command_words(segment: str) -> Iterator[str]:
    """The words at the command position, from the un-lexed segment: assignment prefixes and redirection words (with
    the target of a lone one) are passed over; the first other word is the effective command word, and when it is a
    wrapper the words after it (options, operands, the wrapped command) are yielded too. Every check on the effective
    word walks this one function; there is no word-count cap."""
    wrapper = skip = False
    for word in segment.split():
        if skip:
            skip = False
            continue
        if _REDIR_ALONE.match(word):
            skip = True
            continue
        if _REDIR_START.match(word) or _ASSIGN_WORD.match(word) or (wrapper and word[:1] == "-"):
            continue
        yield word
        if word.rsplit("/", 1)[-1].lower() in _WRAPPERS:
            wrapper = True
        elif not wrapper:
            return


@lru_cache(maxsize=4096)
def _glob_names_a_command(pattern: str) -> bool:
    """Whether a shell glob could expand to a command name the tables know (`[r]m`, `r?`)."""
    return len(pattern) > _GLOB_MAX or any(fnmatchcase(k, pattern) for k in _KNOWN)


def _holds_expansion(word: str, has_args: bool) -> bool:
    """A command word the shell would expand before running it: a variable, a command substitution, a brace or a
    backtick. A price alone on a line (`$5`) is not."""
    return (has_args or not _AMOUNT.match(word)) and any(c in word for c in "${`")


def _first_word_spliced(first: str, has_args: bool = True) -> bool:
    """A word at a command position that a shell would rewrite before running it: quotes, a backslash, a variable, a
    positional or special parameter, a brace in the middle, a tilde, or a glob that matches a known command name
    (`r''m`, `r$''m`, `\\rm`, `$cmd`, `$1`, `$@`, `rm{,}`, `rm${IFS}x`, `~/x`, `[r]m`, `r?`). One enclosing quote pair
    and a contraction are ordinary prose."""
    core = first
    if len(first) > 1 and first[0] == first[-1] and first[0] in "'\"":
        core = first[1:-1]
    elif _CONTRACTION.match(first):
        return False
    if not has_args and _AMOUNT.match(core):
        return False  # a price on a line of its own
    if core[:1] == "$" and core[1:2] and (core[1].isalnum() or core[1] in "_{(\"'@*#?!-$"):
        return True
    if _TILDE.match(core):
        return True
    if core != "*" and _GLOB.search(core) and _glob_names_a_command(core):
        return True  # a lone `*` is a list marker; other globs are judged by what they could expand to
    return bool(re.search(r"['\"\\]|[A-Za-z0-9_][$]|[A-Za-z0-9_][{]", core))


def _effective_spliced(segment: str) -> bool:
    """The splice test on the effective command word (and the words a wrapper passes on to the command)."""
    has_args = len(segment.split(None, 2)) > 1
    return any(_first_word_spliced(word, has_args) for word in _command_words(segment))


def _unclosed_hit(segment: str) -> bool:
    """A segment with an unclosed quote cannot be lexed. A word the tables know, at the effective command position or
    after a wrapper, is refused."""
    for word in _command_words(segment):
        plain = word.strip("'\"\\")
        base = plain.rsplit("/", 1)[-1].lower()
        if plain and base not in _WRAPPERS and (base in _CMD_ANY or _is_known(plain)):
            return True
    return False


def _structural(segment: str) -> bool:
    """Shell syntax that makes a line refused whatever its first word is."""
    plain = _HTML_TAG.sub(" ", segment)  # a tag is refused by the HTML rule; its `>` is not a redirection
    if _PROC_SUBST.search(segment) or _ANSI_C.search(segment) or _ATTACHED_REDIRECT.search(plain):
        return True
    return _effective_spliced(segment)


def _is_command(segment: str, depth: int = 0) -> bool:
    stripped = _strip_lead(segment)
    if _structural(stripped):
        return True
    lexed = _lex(stripped)
    if lexed is None:
        return _unclosed_hit(stripped)  # an unclosed quote: refuse when the effective word is one the tables know
    words, fed, redirected, proc_subst = lexed
    if proc_subst:
        return True
    while words and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[0]):
        words.pop(0)  # NAME=value prefixes
    if not words:
        return False
    if _holds_expansion(words[0], len(words) > 1):
        return True  # a command word that still holds an expansion after lexing is not a plain word
    if words[0].rsplit("/", 1)[-1].lower() in _CMD_ANY and len(words) > 1:
        return True  # sudo, doas, xargs, nohup and the rest: refused with anything after them
    if not _is_known(words[0]):
        return False  # prose or an unknown word; the structural layer above already judged the syntax
    words, script, dropped, exhausted = _unwrap(words)
    if exhausted:
        return True
    if script and (depth >= 3 or _is_command(script, depth + 1)):
        return True
    if not words:
        return False
    if _holds_expansion(words[0], len(words) > 1):
        return True
    name = words[0].rstrip(":,").rsplit("/", 1)[-1]
    fam = _family(name)
    rest = " ".join(words[1:])
    after_wrapper = dropped > 0 or fed or redirected
    if fam in _CMD_ANY or name.lower() in _CMD_ANY:
        return len(words) > 1 or after_wrapper
    if fam in _EXEC_FAMILIES:
        if name == name.lower():
            return len(words) > 1 or after_wrapper
        if after_wrapper:
            return True
        if len(words) < 2:
            return False
        if fam in _WINDOWS_SHELLS:  # these platforms ignore case: a capitalized name with a real operand is a command
            prose = words[1].lower() in _PROSE_NEXT or _VERSION.match(words[1])
            if not prose or any(_CMDLET.match(w) or _is_known(w) for w in words[2:]):
                return True
        return bool(_ARGISH.search(" " + rest) or _QUOTE.search(segment) or _INLINE_FLAG.search(" " + rest))
    if name.lower() in _CMD_TOOL or fam in _CMD_TOOL:
        if len(words) < 2:
            return after_wrapper and name == name.lower()
        return name == name.lower() or bool(_ARGISH.search(" " + rest))
    return False


def _is_known(word: str) -> bool:
    name = word.rstrip(":,").rsplit("/", 1)[-1]
    return _family(name) in _KNOWN or name.lower() in _KNOWN


_BLOCKQUOTE = re.compile(r"^[ \t]*(?:>[ \t]*)+")


def _piece_has_command(piece: str) -> bool:
    if _structural(_strip_lead(piece)) or _PROC_SUBST.search(piece):
        return True
    readings = [piece]
    if (alt := _BLOCKQUOTE.sub("", piece)) != piece:
        readings.append(alt)  # a leading `>` is a quote marker or a redirection: both readings are checked
    for reading in readings:
        if any(_is_command(seg) for seg in _SPLIT.split(reading)):
            return True
        redirected = bool(_REDIRECT.search(reading) or _HEREDOC.search(reading))
        if redirected and _REDIRECT_CMD.match(_strip_lead(reading)):
            return True
    return False


def _command_lines_in(text: str) -> int:
    count = 0
    for line in _logical_lines(text):
        pieces = [line]
        pieces += [m.group(1) for m in _CODE_SPAN.finditer(line)]  # an inline code span is read as a line of its own
        count += int(any(_piece_has_command(piece) for piece in pieces))
    return count


def count_commands(text: str) -> int:
    return _best(text, _command_lines_in)
