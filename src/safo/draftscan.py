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
from collections.abc import Callable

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
#
# One rule, applied to every logical line: the line is lexed once the way a POSIX shell lexes it (quotes and escapes
# removed, `NAME=value` prefixes, clause words and wrapper words passed over), and the effective command word of every
# clause must be an ordinary prose word. A line is refused when it holds a redirection of any form, a substitution
# (`$(`, `${`, `$'`, a backtick, `<(`, `>(`) or a clause whose effective word is not in the allowlist. There is no table
# of command names: an unknown word is refused, not accepted.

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
# Words that open a shell clause; the clause's command follows them (`if rm x`, `then rm x`, `! rm x`).
_CLAUSE = frozenset(
    ["if", "then", "else", "elif", "fi", "while", "until", "do", "done", "for", "case", "esac", "select", "{", "}", "!"]
)
# Command names. A plain word that is not a prose word is a command when a table names it; a word a shell would rewrite
# (a glob, a tilde, a sigil, a backslash, a quote) is a command without any table.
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
_EXE_SUFFIX = re.compile(r"\.(?:exe|com|bat|cmd)$")


def _family(name: str) -> str:
    """A command name in lowercase, without a path, a Windows executable suffix or a trailing version
    (`/usr/bin/Python3.12` is `python`, `C:\\Windows\\CMD.EXE` is `cmd`)."""
    base = re.split(r"[/\\]", name)[-1].lower()
    return re.sub(r"[\d.]+$", "", _EXE_SUFFIX.sub("", base))


_KNOWN = frozenset(_CMD_ANY | _CMD_TOOL | _EXEC_FAMILIES | frozenset(_WRAPPERS))
# Words that open ordinary sentences and Markdown. None of them is an executable name on a common system, and none
# is a shell keyword; a word that is both English and a command (`find`, `make`, `test`, `file`, `open`, `touch`,
# `which`, `more`, `read`, `type`, `copy`, `move`, `start`, `delete`) is left out on purpose.
_PROSE = frozenset(
    [
        "a", "about", "above", "after", "again", "all", "also", "an", "and", "any", "are", "as", "be",
        "because", "been", "before", "being", "below", "between", "both", "but", "by", "can", "could", "did",
        "does", "done", "each", "either", "else", "even", "every", "few", "first", "for", "from", "further",
        "had", "has", "have", "having", "he", "her", "here", "hers", "him", "his", "how", "i", "if", "in",
        "into", "is", "it", "its", "just", "later", "like", "many", "may", "maybe", "might", "most", "much",
        "must", "my", "need", "never", "new", "next", "no", "nor", "not", "now", "of", "off", "often", "on",
        "once", "one", "only", "or", "other", "our", "out", "over", "own", "per", "please", "same", "second",
        "see", "she", "should", "since", "so", "some", "such", "than", "that", "the", "their", "them", "then",
        "there", "these", "they", "third", "this", "those", "though", "through", "to", "too", "under", "until",
        "up", "us", "very", "was", "we", "were", "what", "when", "where", "while", "who", "why", "will", "with",
        "without", "would", "yet", "you", "your", "thanks", "thank", "hi", "hello", "hey", "note", "notes",
        "summary", "description", "changes", "change", "testing", "tests", "results", "result", "problem",
        "context", "background", "steps", "expected", "actual", "details", "question", "answer", "todo",
        "example", "examples", "fixes", "fixed", "fix", "closes", "closed", "resolves", "resolved", "added",
        "adds", "update", "updated", "updates", "removed", "removes", "renamed", "review", "reviewed",
        "approved", "looks", "lgtm", "confirmed", "confirm", "verified", "verify", "agree", "agreed", "sorry",
        "unfortunately", "currently", "recently", "today", "tomorrow", "yesterday", "overall", "however",
        "therefore", "finally", "additionally", "instead", "otherwise", "although", "whether", "neither",
        "using", "use", "used", "uses", "based", "related", "follow", "followup", "refs", "ref", "part",
        "issue", "issues", "pull", "request", "requests", "pr", "prs", "commit", "commits", "branch", "merge",
        "merged", "merging", "build", "builds", "ci", "check", "checks", "gate", "green", "red", "failing",
        "failed", "passing", "passed", "pass", "fails", "failure", "error", "errors", "warning", "warnings",
        "version", "versions", "release", "releases", "docs", "documentation", "windows", "linux", "macos",
        "ubuntu", "debian", "fedora", "github", "gitlab",
    ]
)  # fmt: skip
# A capitalized plain word opens an ordinary sentence. Case-insensitive systems (Windows, a default macOS volume) run it
# as the command of the same name: the shells that ignore case are excluded from that rule, and a capitalized name from
# the tables needs a flag, a path or a file name after it (`Bash is the default` is prose, `Node -e x` is not).
_TITLE = re.compile(r"^[A-Z][a-z]*$")
_FOLD_RISK = frozenset(["powershell", "pwsh", "cmd", "cscript", "wscript"])
_AMOUNT = re.compile(r"^\$\d[\d,.]*$")  # `$5`, `$12.50`: a price on a line of its own
_NUMBER = re.compile(r"^\d[\d.,:%/-]*[A-Za-z]{0,2}$")  # `3`, `95%`, `2026-11-29`, `3rd`
_ASSIGN_WORD = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_SUBST = re.compile(r"\$[({'\"]|`|[<>]\(")
_APOSTROPHE = re.compile(r"(?<=[A-Za-z])'(?=[A-Za-z])")  # `don't` is a contraction; the shell would join the letters
_FENCE = re.compile(r"^[ \t]*`{3,}[\w+-]*[ \t]*$")
_CODE_SPAN = re.compile(r"(?<!`)`{1,3}([^`]{1,500})`{1,3}(?!`)")
_PROMPT = re.compile(r"^(?:PS [^>]*>|[$#%>])[ \t]+")
_LEAD = re.compile(r"^(?:[ \t]*(?:>[ \t]+)+|[ \t]*>$|[ \t]*(?:[-*+]|\d{1,3}[.)])[ \t]+|[ \t]*#{1,6}[ \t]+|[ \t]+)")
_OPERATOR_CHARS = frozenset("<>|&;()")
_MAX_DEPTH = 3


def _logical_lines(text: str) -> list[str]:
    """Physical lines, with a backslash continuation joined to the line after it."""
    out: list[str] = []
    carry = ""
    for line in text.splitlines():
        stripped = line.rstrip()
        if stripped.endswith("\\") and not stripped.endswith("\\\\"):
            carry += stripped[:-1]  # the shell joins the halves of a word with nothing between them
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


_MASK_RANGE = re.compile(r"[\ue000-\ue07f]")  # the stand-ins below; a line holding any of them is refused unread
_MASK_BASE = 0xE000  # private-use code points stand in for an operator character that sat inside quotes


def _mask_quoted_operators(text: str, escape: str) -> str | None:
    """Replace each operator character inside a closed quote with a private-use stand-in, so the lexer, which removes
    quotes, cannot mistake a quoted `|` or `>` for shell syntax. None when a quote is left open."""
    out: list[str] = []
    quote = ""
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == quote:
                quote = ""
            elif ch == "\\" and quote == '"' and escape and i + 1 < len(text):
                out.append(ch)
                i += 1
                ch = text[i]
            if quote and ch in _OPERATOR_CHARS:
                ch = chr(_MASK_BASE + ord(ch))
        elif ch in "'\"":
            quote = ch
        elif ch == "\\" and escape and i + 1 < len(text):
            out.append(ch)
            i += 1
            ch = text[i]
        out.append(ch)
        i += 1
    return None if quote else "".join(out)


def _unmask(tok: str) -> str:
    return "".join(chr(ord(c) - _MASK_BASE) if _MASK_BASE <= ord(c) < _MASK_BASE + 0x80 else c for c in tok)


def _lex_clauses(text: str, escape: str, mask: bool = True) -> list[list[str]] | None:
    masked = _mask_quoted_operators(text, escape) if mask else None
    attempts = [masked] if masked is not None else []
    attempts.append(text.replace("'", "").replace('"', ""))  # an unclosed quote runs nothing: read it without
    for attempt in attempts:
        try:
            lexer = shlex.shlex(attempt, posix=True, punctuation_chars="<>|&;()")
            lexer.whitespace_split = True
            lexer.commenters = ""
            lexer.escape = escape
            tokens = list(lexer)
            break
        except ValueError:
            continue
    else:
        return None
    clauses: list[list[str]] = [[]]
    for tok in tokens:
        if tok and set(tok) <= _OPERATOR_CHARS:
            if "<" in tok or ">" in tok:
                return None
            clauses.append([])
        else:
            clauses[-1].append(_unmask(tok))
    return [c for c in clauses if c]


def _clauses(line: str) -> list[list[list[str]]] | None:
    """The clauses of a line, lexed as a POSIX shell does (whitespace splits words, quotes and escapes are removed,
    `;`, `|`, `&` and parentheses end a clause), in two readings: with the shell's backslash rule, and with a backslash
    kept in its word (where the active-character test sees it). None when the line holds a redirection of any form (a
    tag-shaped `<foo>bar` included) or a substitution, which are refused whatever the words are."""
    if _SUBST.search(line):
        return None
    if _MASK_RANGE.search(line):
        return None  # the mask stand-ins live in this range: a line that holds one cannot be read safely
    text = _APOSTROPHE.sub("", line)
    readings = []
    for escape, source in (("\\", text), ("", text.replace("\\ ", "-"))):  # an escaped space is part of a word
        clauses = _lex_clauses(source, escape)
        if clauses is None:
            return None
        readings.append(clauses)
        # the quote state is also read on the line as written; where the apostrophe strip changed it, lex once more
        # with no masking, so a real operator that the stripped text hid inside quotes still ends its clause
        written = line if escape else line.replace("\\ ", "-")
        if _APOSTROPHE.sub("", _mask_quoted_operators(written, escape) or "\0") != (
            _mask_quoted_operators(source, escape) or "\0"
        ):
            plain = _lex_clauses(source, escape, mask=False)
            if plain is None:
                return None
            readings.append(plain)
    return readings


_ACTIVE = re.compile(r"[\\~*?\[\]${}()!'\"]")  # characters a shell rewrites in a word before running it


_ARGISH = re.compile(r"^(?:-\S|\S*/\S|\S*\.\w{1,5}$|\S+=\S|.*[\s{($])")  # a flag, a path, a file, a quoted program


def _is_command_word(words: list[str], alone: bool, after_wrapper: bool) -> bool:
    """The effective command word `words[0]` of a clause, with the words after it. A prose word, a number and a price
    alone on a line are not commands. A word a shell would rewrite (a glob, a tilde, a sigil, a backslash) is one, with
    no table. A plain word is one when a table names it and something follows it (or a wrapper stood before it); a
    capitalized table word also needs a flag, a path or a file name after it, as `Bash is the default` is prose."""
    word = words[0]
    core = word.strip(",:;.!?*_\"'()[]")
    if alone and _AMOUNT.match(word):
        return False
    low = core.lower()
    if low in _PROSE or _NUMBER.match(core) or re.match(r"^#\d*$", core):
        return False
    title = bool(_TITLE.match(word.rstrip(",:;.!?")))
    if not title and _ACTIVE.search(word):
        return True  # a glob, a tilde, a sigil or a backslash: the word may be rewritten into any command
    if title and low in _FOLD_RISK:
        return len(words) > 1 or after_wrapper
    if not (len(words) > 1 or after_wrapper):
        return False
    fam = _family(low)
    if fam not in _KNOWN:
        return False
    if not title or fam in _CMD_ANY:
        return True
    return any(_ARGISH.match(w) for w in words[1:])


def _clause_is_command(words: list[str], depth: int) -> bool:
    alone = len(words) == 1
    wrapped = False
    while True:
        while words and (_ASSIGN_WORD.match(words[0]) or words[0] in _CLAUSE):
            words = words[1:]
        if not words:
            return False
        if len(words) > 1 and _family(words[0].strip("'\"")) in _CMD_ANY:
            return True  # sudo, doas, xargs, nohup and the rest: refused with anything after them
        words, script, dropped, exhausted = _unwrap(words)
        wrapped = wrapped or dropped > 0
        if exhausted:
            return True
        if script and (depth >= _MAX_DEPTH or _line_is_command(script, depth + 1)):
            return True
        if not words or not (_ASSIGN_WORD.match(words[0]) or words[0] in _CLAUSE):
            break
    return _is_command_word(words, alone and not wrapped, wrapped)


def _line_is_command(line: str, depth: int = 0) -> bool:
    readings = _clauses(_strip_lead(line))
    return readings is None or any(_clause_is_command(c, depth) for clauses in readings for c in clauses)


def _attached(line: str, span: re.Match[str]) -> bool:
    before = line[span.start() - 1 : span.start()]
    after = line[span.end() : span.end() + 1]
    return bool(re.match(r"[\w/$-]", before) or re.match(r"[\w/$-]", after))


def _command_lines_in(text: str) -> int:
    count = 0
    for line in _logical_lines(text):
        if _FENCE.match(line):
            continue
        spans = list(_CODE_SPAN.finditer(line))
        if any(_attached(line, m) for m in spans):
            count += 1  # a span glued to a word is one the shell would run as part of that word
            continue
        # an inline code span is judged as a line of its own; in the line it stands for a word a shell would rewrite,
        # which is refused at a command position
        outer = _CODE_SPAN.sub(" $span ", line)
        count += int(any(_line_is_command(piece) for piece in [outer] + [m.group(1) for m in spans]))
    return count


def count_commands(text: str) -> int:
    return _best(text, _command_lines_in)
