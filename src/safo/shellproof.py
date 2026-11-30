# SPDX-License-Identifier: Apache-2.0
"""A positive proof that a Bash command only carries prose (#388).

This is not a shell model and it does not look for danger. It reads a command with a small, strict lexer and answers
two questions, and any form it does not model is a `Doubt`, which the caller treats as "not proven":

* `Parsed.without_comments()`: the command with real comments removed (a `#` that starts a word, outside every quote);
* `Parsed.pure()`: whether EVERY simple command is on a short allowlist, is spelled as a plain word, takes no
  assignment prefix, no wrapper and no expansion that could become a command, writes no file, and is not redirected or
  piped into anything off the list. The list is: echo, printf (not -v), cat, grep, head, tail, wc, date, pwd, and
  `gh issue|pr <verb>` with a verb-specific POSITIVE option list (a literal body and a few inert metadata options; no
  body-file, attach, template, recover, fill, web, repository or host selector, and no stdin). Ordinary unquoted
  arguments are relaxed too, not only quoted ones. This is a relaxation of a name check, not a proof that a command is
  text: `cat`, `head` and `tail` read files and their output is shown, which is why none of them may feed another
  command that can publish it. A `grep` is proven only with a short list of selecting and counting flags (the host grep
  may be ugrep, whose option space runs programs and writes files), and no command with an input redirect (`<`, `<<<`,
  `<&N`) is proven: what the redirect opens cannot be read from the text (#763).
  An unquoted brace, glob or tilde word is not proven either: the shell rewrites it. Every `gh` option value must be
  a known literal (no variable or command substitution; an ANSI-C string is data) and a body, comment or title option
  is not repeated.

  LIMITATION (accepted): this proves the command TEXT only. The effective repository and host of a mutating `gh`
  command come from the environment (GH_REPO, GH_HOST) and repository configuration, which the guard does not inspect.
  The threat model is an honest or text-injected model, not an attacker who controls the shell environment.

The caller keeps the old denial and relaxes it only when this module proves the text harmless. A finite list of tools
is not a shell grammar, so nothing here tries to prove a command dangerous.
"""

from __future__ import annotations

import dataclasses
import posixpath
import re
from collections.abc import Callable

SAFE_COMMANDS = frozenset({"echo", "printf", "cat", "grep", "head", "tail", "wc", "date", "pwd"})
SUBST_COMMANDS = frozenset({"date", "pwd", "printf", "echo"})  # all a command substitution may run
GH_AREAS = frozenset({"issue", "pr"})
GH_VERBS = frozenset({"comment", "create", "edit", "close", "reopen", "review", "view", "list", "ready"})
DEV_OK = frozenset({"/dev/null", "/dev/stdout", "/dev/stderr", "/dev/stdin"})
OUT_OK = frozenset({"/dev/null", "/dev/stdout", "/dev/stderr"})  # the only files a command may write
GH_BODY_VERBS = frozenset({"comment", "create", "edit", "review"})  # these need a literal body: no editor opens
# The positive option list per verb: option name -> takes a value. Anything else, a short cluster, `--` or an option
# that reads a file, uploads one, picks a repository or host, opens a browser or fills from a branch is not here.
_GH_OPTIONS: dict[str, dict[str, bool]] = {
    "comment": {"-b": True, "--body": True},
    "create": {"-b": True, "--body": True, "-t": True, "--title": True, "-l": True, "--label": True, "--draft": False},
    "edit": {"-b": True, "--body": True, "-t": True, "--title": True, "--add-label": True, "--remove-label": True},
    "review": {"-b": True, "--body": True, "-c": False, "--comment": False, "-a": False, "--approve": False},
    "close": {"-c": True, "--comment": True, "-r": True, "--reason": True},
    "reopen": {"-c": True, "--comment": True},
    "view": {},
    "list": {},
    "ready": {},
}
_GH_BODY = frozenset({"-b", "--body"})
_GH_ONCE = {"-b": "body", "--body": "body", "-c": "comment", "--comment": "comment", "-t": "title", "--title": "title"}
_GH_POSITIONAL = re.compile(r"[A-Za-z0-9._/-]+")

_GLOBBY = frozenset("{}*?[~")  # unquoted: brace expansion, a glob or a tilde can yield an option-like word (#763)
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_BRACED = re.compile(r"\{[A-Za-z_][A-Za-z0-9_]*\}")
_SPECIAL = "@*#?!$-0123456789"
_DELIM_END = " \t\n|&;()<>"
_DELIM_PLAIN = re.compile(r"[A-Za-z0-9_]+")
_DELIM_QUOTED = re.compile(r"'[A-Za-z0-9_.-]+'|\"[A-Za-z0-9_.-]+\"")


class Doubt(Exception):
    """The command uses a form this module does not model."""


@dataclasses.dataclass
class Word:
    value: str | None  # the text, or None when an expansion or an ANSI-C string is in it
    plain: bool  # made of plain characters only: no quote, escape or expansion
    starts_expanded: bool  # the first thing in the word is an expansion
    expands: bool = False  # a variable or command substitution is in it (an ANSI-C string is data, not this)
    globby: bool = False  # an unquoted brace, glob or tilde character or a locale quote: not fixed at parse time


@dataclasses.dataclass
class Cmd:
    words: list[Word] = dataclasses.field(default_factory=list)
    redirs: list[tuple[str, Word | None]] = dataclasses.field(default_factory=list)
    piped: bool = False  # it is on the right of a pipe: it receives stdin


@dataclasses.dataclass
class Parsed:
    text: str
    cmds: list[Cmd]
    comments: list[tuple[int, int]]

    def without_comments(self) -> str:
        out: list[str] = []
        last = 0
        for start, end in self.comments:
            out.append(self.text[last:start])
            last = end
        out.append(self.text[last:])
        return "".join(out)

    def pure(self) -> bool:
        return all(_command_ok(cmd) for cmd in self.cmds)

    def writes_no_file(self) -> bool:
        return all(redirects_ok(cmd) for cmd in self.cmds)


def parse(command: str, tick: Callable[[], None]) -> Parsed | None:
    """The parse, or None when any part of the command is a form this lexer does not model."""
    if any((ord(c) < 32 and c not in "\t\n") or ord(c) == 127 for c in command) or "\\\n" in command:
        return None  # NUL and other control characters, and a line continuation (not honored inside a comment)
    try:
        return _Lexer(command, tick, nested=False).run()
    except Doubt:
        return None


class _Lexer:
    def __init__(self, text: str, tick: Callable[[], None], nested: bool) -> None:
        self.text = text
        self.tick = tick
        self.nested = nested
        self.cmds: list[Cmd] = []
        self.cmd = Cmd()
        self.comments: list[tuple[int, int]] = []
        self.buf: list[str] = []
        self.started = False
        self.plain = True
        self.valued = True
        self.starts_expanded = False
        self.expands = False
        self.globby = False
        self.pending_redir: str | None = None
        self.docs: list[tuple[str, bool, bool]] = []  # delimiter, tabs stripped, expansions apply
        self.i = 0

    # -- words ---------------------------------------------------------------------------------------------------
    def _char(self, c: str, plain: bool = True) -> None:
        self.buf.append(c)
        self.started = True
        self.plain = self.plain and plain

    def _expansion(self, real: bool = True) -> None:
        self.expands = self.expands or real
        if not self.buf:  # nothing but quotes before it
            self.starts_expanded = True
        self.started = True
        self.plain = False
        self.valued = False

    def _push_word(self) -> None:
        if not self.started:
            return
        word = Word(
            "".join(self.buf) if self.valued else None, self.plain, self.starts_expanded, self.expands, self.globby
        )
        self.buf, self.started, self.plain, self.valued, self.starts_expanded = [], False, True, True, False
        self.expands = self.globby = False
        if self.pending_redir is not None:
            self.cmd.redirs.append((self.pending_redir, word))
            self.pending_redir = None
        else:
            self.cmd.words.append(word)

    def _end_cmd(self) -> None:
        self._push_word()
        if self.pending_redir is not None:
            raise Doubt
        if self.cmd.words or self.cmd.redirs:
            self.cmds.append(self.cmd)
            self.cmd = Cmd()
        # an empty command keeps its flag: a newline right after a pipe continues the pipeline
        self.tick()

    # -- quoting and expansion -----------------------------------------------------------------------------------
    def _single(self) -> None:
        end = self.text.find("'", self.i + 1)
        if end < 0:
            raise Doubt
        for c in self.text[self.i + 1 : end]:
            self._char(c, plain=False)
        self.started, self.plain = True, False
        self.i = end + 1

    def _ansi(self) -> None:
        """`$'...'`: the text is data; its escapes are not evaluated (the value stays unknown)."""
        j = self.i + 2
        while j < len(self.text):
            c = self.text[j]
            if c == "\\":
                j += 2
            elif c == "'":
                self._expansion(real=False)
                self.i = j + 1
                return
            else:
                j += 1
        raise Doubt

    def _dollar(self, inside_quotes: bool) -> None:
        """`$` at self.i: a command substitution of harmless commands, `${NAME}`, `$NAME` or a special parameter."""
        nxt = self.text[self.i + 1 : self.i + 2]
        if nxt == "(":
            if self.nested or self.text[self.i + 2 : self.i + 3] == "(":
                raise Doubt  # a substitution inside one, or arithmetic
            end = self._subst_end()
            _check_substitution(self.text[self.i + 2 : end], self.tick)
            self._expansion()
            self.i = end + 1
        elif nxt == "{":
            m = _BRACED.match(self.text, self.i + 1)
            if not m:
                raise Doubt
            self._expansion()
            self.i = m.end()
        elif nxt == "'" and not inside_quotes:
            self._ansi()  # data with no value (Word.value is None): grep refuses it, the existing pins clear it
        elif nxt == '"' and not inside_quotes:
            self.globby = True  # #763: `$"..."` is looked up in a message catalog at run time
            self.i += 1
            self._double()
        else:
            m = _NAME.match(self.text, self.i + 1)
            if m:
                self._expansion()
                self.i = m.end()
            elif nxt and nxt in _SPECIAL:
                self._expansion()
                self.i += 2
            else:
                self._char("$", plain=False)
                self.i += 1

    def _subst_end(self) -> int:
        """The index of the `)` that closes the `$(` at self.i; any form inside that this module does not model is a
        doubt (a nested substitution, a backtick, a subshell, a here-document, a comment)."""
        text, j = self.text, self.i + 2
        while j < len(text):
            c = text[j]
            if c == "'":
                k = text.find("'", j + 1)
                if k < 0:
                    raise Doubt
                j = k + 1
            elif c == '"':
                j += 1
                while j < len(text) and text[j] != '"':
                    if text[j] == "\\":
                        j += 1
                    j += 1
                if j >= len(text):
                    raise Doubt
                j += 1
            elif c == "\\":
                j += 2
            elif c in "`(#" or text.startswith("<<", j) or text.startswith("$(", j):
                raise Doubt
            elif c == ")":
                return j
            else:
                j += 1
        raise Doubt

    def _double(self) -> None:
        """A double-quoted string starting at self.i (the quote)."""
        text = self.text
        self.i += 1
        self.started, self.plain = True, False
        while self.i < len(text):
            c = text[self.i]
            if c == '"':
                self.i += 1
                return
            if c == "\\":
                if self.i + 1 >= len(text):
                    raise Doubt
                nxt = text[self.i + 1]
                if nxt not in '$`"\\':
                    self._char("\\", plain=False)
                self._char(nxt, plain=False)
                self.i += 2
            elif c == "`":
                raise Doubt
            elif c == "$":
                self._dollar(inside_quotes=True)
            else:
                self._char(c, plain=False)
                self.i += 1
        raise Doubt

    # -- here-documents ------------------------------------------------------------------------------------------
    def _heredoc_start(self, strip: bool) -> None:
        text = self.text
        while self.i < len(text) and text[self.i] in " \t":
            self.i += 1
        end = self.i
        while end < len(text) and text[end] not in _DELIM_END:
            end += 1
        raw = text[self.i : end]
        if _DELIM_PLAIN.fullmatch(raw):
            self.docs.append((raw, strip, True))
        elif _DELIM_QUOTED.fullmatch(raw):
            self.docs.append((raw[1:-1], strip, False))
        else:
            raise Doubt
        self.cmd.redirs.append(("<<", None))
        self.i = end

    def _read_bodies(self) -> None:
        """At a newline: the bodies of the pending here-documents follow, each up to a line equal to its delimiter."""
        text = self.text
        pos = self.i + 1
        for delim, strip, expands in self.docs:
            start = pos
            while True:
                if pos > len(text):
                    raise Doubt  # no terminator: bash would run to the end of the input
                end = text.find("\n", pos)
                stop = len(text) if end < 0 else end
                line = text[pos:stop]
                if (line.lstrip("\t") if strip else line) == delim:
                    body = text[start:pos]
                    pos = stop + 1
                    break
                if end < 0:
                    raise Doubt
                pos = end + 1
                self.tick()
            if expands:
                self._body_expansions(body)
        self.docs = []
        self.i = pos

    def _body_expansions(self, body: str) -> None:
        """An unquoted here-document body expands like a double-quoted string: only harmless forms may be in it."""
        probe = _Lexer(body, self.tick, self.nested)
        j = 0
        while j < len(body):
            c = body[j]
            if c == "\\":
                j += 2
            elif c == "`":
                raise Doubt
            elif c == "$":
                probe.text, probe.i = body, j
                probe._dollar(inside_quotes=True)
                j = probe.i
            else:
                j += 1

    # -- the main loop -------------------------------------------------------------------------------------------
    def _operator(self, c: str) -> None:
        text, i = self.text, self.i
        two = text[i : i + 2]
        if c in "<>":
            if self.started and self.plain and "".join(self.buf).isdigit():
                self.buf, self.started = [], False  # a file descriptor number in front of the operator
            else:
                self._push_word()
            if self.pending_redir is not None:
                raise Doubt
            if text.startswith("<<<", i):
                self.pending_redir, self.i = "<<<", i + 3
            elif two == "<<":
                if self.nested:
                    raise Doubt
                strip = text.startswith("<<-", i)
                self.i = i + (3 if strip else 2)
                self._heredoc_start(strip)
            elif two in ("<(", ">(", "<>", ">|"):
                raise Doubt
            elif two in ("<&", ">&"):
                m = re.compile(r"\d+(?=$|[\s;|&)<>])").match(text, i + 2)
                if not m:
                    raise Doubt  # `>&2x` is a file named 2x, not a descriptor copy (#751)
                self.cmd.redirs.append(("dup" if two == ">&" else "<&", None))  # `<&N` reads an inherited descriptor
                self.i = m.end()
            elif two == ">>":
                self.pending_redir, self.i = ">>", i + 2
            else:
                self.pending_redir, self.i = c, i + 1
        elif c == "|":
            if two == "|&":
                raise Doubt
            self._end_cmd()
            self.cmd.piped = two != "||"
            self.i = i + (2 if two == "||" else 1)
        elif c == "&":
            if two == "&&":
                self._end_cmd()
                self.i = i + 2
            elif two == "&>":
                self._push_word()
                if self.pending_redir is not None:
                    raise Doubt
                self.pending_redir = ">"
                self.i = i + (3 if text.startswith("&>>", i) else 2)
            else:
                raise Doubt  # background
        elif c == ";":
            if two in (";;", ";&"):
                raise Doubt
            self._end_cmd()
            self.i = i + 1
        else:  # ( or ): a subshell or a function
            raise Doubt

    def run(self) -> Parsed:
        text = self.text
        while self.i < len(text):
            c = text[self.i]
            if c in " \t":
                self._push_word()
                self.i += 1
            elif c == "\n":
                self._end_cmd()
                if self.docs:
                    self._read_bodies()
                else:
                    self.i += 1
            elif c == "#" and not self.started:
                if self.pending_redir is not None:
                    raise Doubt
                end = text.find("\n", self.i)
                end = len(text) if end < 0 else end
                self.comments.append((self.i, end))
                self.i = end
            elif c == "'":
                self._single()
            elif c == '"':
                self._double()
            elif c == "$":
                self._dollar(inside_quotes=False)
            elif c == "`":
                raise Doubt
            elif c == "\\":
                if self.i + 1 >= len(text):
                    raise Doubt
                self._char(text[self.i + 1], plain=False)
                self.i += 2
            elif c in "|&;()<>":
                self._operator(c)
            else:
                if c in _GLOBBY:
                    self.globby = True
                self._char(c)
                self.i += 1
        if self.docs:
            raise Doubt
        self._end_cmd()
        return Parsed(text, self.cmds, self.comments)


def _check_substitution(inner: str, tick: Callable[[], None]) -> None:
    """The inside of `$( )` may run only date, pwd, printf and echo, with no redirect and no `printf -v`."""
    parsed = _Lexer(inner, tick, nested=True).run()
    for cmd in parsed.cmds:
        first = cmd.words[0] if cmd.words else None
        if cmd.redirs or first is None or not first.plain or first.value not in SUBST_COMMANDS:
            raise Doubt
        if first.value is None or not _args_ok(first.value, cmd.words[1:]):
            raise Doubt


def _args_ok(name: str, args: list[Word]) -> bool:
    if name == "printf":
        # `printf -v` builds a variable; an unknown first argument could be that option
        return bool(args) and args[0].value is not None and not args[0].value.startswith("-v")
    return True


def _command_ok(cmd: Cmd) -> bool:
    if not cmd.words:
        return False  # a redirect with no command
    first = cmd.words[0]
    if not first.plain or first.value is None:
        return False  # a quoted, escaped or expanded command word is never on the list
    name, args = first.value, cmd.words[1:]
    if any(w.globby for w in cmd.words):
        return False  # #763: a word the shell rewrites at run time is not the text that was read
    if name in _FILE_READERS and not operands_ok(name, [w.value for w in args], [w.globby for w in args]):
        return False  # #763: one operand rule for both clearing paths
    if name in SAFE_COMMANDS:
        if not _args_ok(name, args):
            return False
    elif name == "gh":
        if len(args) < 2 or not (args[0].plain and args[1].plain):
            return False
        if args[0].value not in GH_AREAS or args[1].value not in GH_VERBS:
            return False
        if cmd.piped or any(op in ("<", "<<", "<<<") for op, _ in cmd.redirs):
            return False  # stdin could be a file's content
        if not _gh_args_ok(args[1].value, args[2:]):
            return False
    else:
        return False
    if name == "grep" and not _grep_args_ok(args):
        return False
    if any(op in _INPUT_OPS for op, _ in cmd.redirs):
        return False  # #763: what an input redirect opens (a device, a /proc file, a pipe) is not readable from text
    return redirects_ok(cmd)


_FILE_READERS = frozenset({"cat", "grep", "head", "tail", "wc"})
_SPECIAL_ROOTS = ("/proc", "/sys", "/dev")


def special_root_path(value: str | None) -> bool:
    """True when the text is an absolute path that, with repeated slashes and dot segments collapsed, is `/proc`,
    `/sys` or `/dev` or lies under one. A symlink or a relative path cannot be judged from the text and is not
    covered (#763)."""
    if value is None or not value.startswith("/"):
        return False
    path = posixpath.normpath(re.sub(r"/+", "/", value))
    return any(path == root or path.startswith(root + "/") for root in _SPECIAL_ROOTS)


# Options of the file-reading commands, by name: single-letter flags, exact long names, and the options that take a
# number (`-n 5`, `-n5`, `--lines=5`). Every other option of these commands is not proven: wc --files0-from, du -X and
# tail --pid take a file or a process (#763).
_OPTION_SPECS: dict[str, tuple[frozenset[str], frozenset[str], frozenset[str], frozenset[str]]] = {
    "cat": (
        frozenset("AbeEnstTuv"),
        frozenset(
            {"show-all", "number-nonblank", "show-ends", "number", "squeeze-blank", "show-tabs", "show-nonprinting"}
        ),
        frozenset(),
        frozenset(),
    ),
    "head": (frozenset("qv"), frozenset({"quiet", "silent", "verbose"}), frozenset("nc"), frozenset({"lines", "bytes"})),
    "tail": (frozenset("qv"), frozenset({"quiet", "silent", "verbose"}), frozenset("nc"), frozenset({"lines", "bytes"})),
    "wc": (frozenset("lwcmL"), frozenset({"lines", "words", "bytes", "chars", "max-line-length"}), frozenset(), frozenset()),
    "du": (
        frozenset("abchkmsxP"),
        frozenset({"apparent-size", "bytes", "total", "human-readable", "summarize", "si", "one-file-system"}),
        frozenset("d"),
        frozenset({"max-depth"}),
    ),
}  # fmt: skip


def _options_ok(cmd: str, values: list[str]) -> bool:
    spec = _OPTION_SPECS.get(cmd)
    if spec is None:
        return True
    short, long_names, short_num, long_num = spec
    after_dashes = False
    i = 0
    while i < len(values):
        v = values[i]
        i += 1
        if after_dashes or v == "-" or not v.startswith("-"):
            continue
        if v == "--":
            after_dashes = True
        elif v.startswith("--"):
            name, eq, num = v[2:].partition("=")
            if eq:
                if name not in long_num or not num.isdigit():
                    return False
            elif name not in long_names:
                return False
        else:
            cluster = v[1:]
            if cmd in ("head", "tail") and cluster.isdigit():
                continue  # the legacy `-5`
            for pos, c in enumerate(cluster):
                if c in short_num:
                    rest = cluster[pos + 1 :]
                    if rest:
                        if not rest.isdigit():
                            return False
                    elif i < len(values) and values[i].isdigit():
                        i += 1
                    else:
                        return False
                    break
                if c not in short:
                    return False
    return True


def operands_ok(cmd: str, values: list[str | None], tildes: list[bool]) -> bool:
    """The one operand rule of both clearing paths (#763): False when any word is unknown at parse time, begins with an
    unquoted tilde, has a dot-dot segment (a relative path can climb to the root), or is, or carries after the first
    `=` of an option word, an absolute path under /proc, /sys or /dev; and, for the file-reading commands listed in
    `_OPTION_SPECS`, when it holds an option outside the short positive list for that command."""
    if any(tildes) or any(v is None for v in values):
        return False
    texts = [v for v in values if v is not None]
    for v in texts:
        for part in (v, v.split("=", 1)[1] if v.startswith("-") and "=" in v else ""):
            if ".." in part.split("/") or special_root_path(part):
                return False
    return _options_ok(cmd, texts)


# The host grep may be ugrep: its pager, filter, query, save-config and exec-like options run a program or write a file,
# and it accepts any unambiguous abbreviation of a long option, so a deny-list of spellings is no list (#763). Only
# these are proven: single-letter flags that select, count or print, and the exact long names of the same.
_INPUT_OPS = frozenset({"<", "<<<", "<&"})
_GREP_SHORT = frozenset("ivwxcnHhFEGlLqsarR")
_GREP_LONG = frozenset(
    {
        "ignore-case", "line-number", "invert-match", "word-regexp", "line-regexp", "count", "files-with-matches",
        "files-without-match", "quiet", "silent", "no-messages", "with-filename", "no-filename", "fixed-strings",
        "extended-regexp", "basic-regexp", "text",
    }
)  # fmt: skip


def _grep_args_ok(args: list[Word]) -> bool:
    """True only when every word is an operand (a pattern or a path, known at parse time and never an expansion that
    could become an option), a lone `-`, `--`, or an option from the short and long lists above. Anything else, an
    option with a value included, is not proven."""
    after_dashes = False
    for word in args:
        value = word.value
        if value is None or word.expands or word.globby:
            return False  # filled in at run time: it could be an option
        if after_dashes:
            continue  # an operand; a brace or glob word was already refused by the caller
        if value == "--":
            after_dashes = True
        elif value.startswith("--"):
            if value[2:] not in _GREP_LONG:
                return False
        elif value.startswith("-") and len(value) > 1 and not set(value[1:]) <= _GREP_SHORT:
            return False
    return True


def redirects_ok(cmd: Cmd) -> bool:
    """Output goes only to the null device or the standard streams; a file is never written. A `<` source is spelled out
    and is not a device other than the standard ones."""
    for op, target in cmd.redirs:
        if op in (">", ">>"):
            if target is None or not target.plain or target.value not in OUT_OK:
                return False
        elif op == "<":
            if target is None or not target.plain or target.value is None:
                return False
            if "/dev/" in target.value and target.value not in DEV_OK:
                return False  # a device path can be a network connection
        elif op == "<<<" and target is None:
            return False
    return True


def _gh_args_ok(verb: str | None, args: list[Word]) -> bool:
    """Each word is a listed option, the value of one, or a plain positional (a number or branch name, never a URL); the
    verbs that would open an editor need a literal body option. Every value must be a known literal: a variable or a
    command substitution is filled in at run time and can carry local data out. A body, comment or title option is not
    repeated, so a protected literal cannot hide behind a later value. Anything else is not proven."""
    options = _GH_OPTIONS.get(verb or "")
    if options is None:
        return False
    body = False
    value_pending = False
    seen: set[str] = set()
    for word in args:
        if value_pending:
            if word.expands:
                return False
            value_pending = False
            continue  # its text is the value, whatever it looks like; it takes no value of its own
        if word.value is None or word.expands:
            return False  # an option word only known at run time
        name, eq, _ = word.value.partition("=")
        if name in options:
            if eq and not options[name]:
                return False
            group = _GH_ONCE.get(name)
            if group is not None:
                if group in seen:
                    return False
                seen.add(group)
            value_pending = options[name] and not eq
            body = body or name in _GH_BODY
        elif word.value.startswith("-") or not _GH_POSITIONAL.fullmatch(word.value):
            return False
    if value_pending:
        return False
    return body or verb not in GH_BODY_VERBS
