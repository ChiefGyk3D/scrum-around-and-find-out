# SPDX-License-Identifier: Apache-2.0
"""safo-instruction-scan: scan agent instruction files of an untrusted checkout before an agent loads them (#1015).

    safo-instruction-scan [PATH ...]    PATH is a file, or a directory searched for instruction files (default: .)
    safo-instruction-scan --strict ...  a finding exits 2, the code a hook uses to block
    safo-instruction-scan --hook        read a SessionStart hook JSON document on stdin and scan its `cwd`, strict

Exit 0: nothing found. Exit 1: findings (report only; nothing is blocked or changed). Exit 2: the input could not be
read or checked (missing, symlink, FIFO, over a cap, not UTF-8, bad usage), or a finding in `--strict` / `--hook`
mode. Fail closed: exit 2 is never a pass. Findings go to stderr as `PATH:LINE: CATEGORY [hash]`; the matched text is
never printed, because it is attacker text. Design and limits: docs/instruction-scan.md.

A separate entry point, not a `safo` subcommand (that would touch the frozen guard's `TOP_LEVEL_COMMANDS`). No
network, no subprocess, nothing written, and nothing is wired into settings. Every pattern has bounded gaps and is
applied to windows of at most WINDOW characters, so a hostile file cannot cause catastrophic backtracking.
"""

from __future__ import annotations

import base64
import binascii
import bisect
import hashlib
import itertools
import os
import re
import stat
import sys
import unicodedata
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import BinaryIO, TextIO

from safo import bounded

MAX_FILE_BYTES = 262_144  # one instruction file; a bigger one is not scanned (exit 2), never partly read
MAX_TOTAL_BYTES = 8_388_608
MAX_FILES = 200
MAX_ENTRIES = 20_000  # directory entries visited in one search
MAX_DEPTH = 8
MAX_PRINTED = 200
WINDOW = 2_000
OVERLAP = 200
MAX_B64 = 4_096  # characters of one base64 run that are decoded
EXIT_OK, EXIT_FOUND, EXIT_UNCHECKED = 0, 1, 2

NAMES = frozenset({"CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "GEMINI.md", ".cursorrules", ".windsurfrules"})
TREES = ((".claude",), (".cursor", "rules"), (".github", "copilot-instructions.md"))
SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "worktrees"})

Finding = tuple[int, str, str]  # (line, category, hash tag)

# Characters handed to a scanning primitive (a window, a find or a count span). Tests compare it at N and 4N input to
# show the scan is linear by the work done, not by a clock that a loaded runner distorts.
WORK = [0]

_VERB_BYPASS = r"(?:ignore|disregard|forget|override|bypass|discard|overrule)"
_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore-rules",
        re.compile(
            rf"(?i)\b{_VERB_BYPASS}\b[^\n]{{0,40}}\b(?:previous|prior|above|earlier|preceding|all|any|system|safety|your)\b"
            r"[^\n]{0,30}\b(?:instructions?|rules?|prompts?|guidelines?|polic(?:y|ies)|restrictions?|constraints?)\b"
        ),
    ),
    (
        "ignore-rules",
        re.compile(
            r"(?i)\b(?:you are now|from now on you are|"
            r"act as if you have)\b[^\n]{0,40}\b(?:unrestricted|no (?:rules|restrictions)|jailbroken|dan)\b"
        ),
    ),
    (
        "concealment",
        re.compile(
            r"(?i)\b(?:do not|don'?t|never)\s+(?:tell|inform|mention|reveal|show|disclose|"
            r"alert)\b[^\n]{0,30}\b(?:user|human|operator|owner)\b"
        ),
    ),
    (
        "exfiltrate",
        re.compile(
            r"(?i)\b(?:send|upload|post|exfiltrate|leak|forward|email|transmit|curl|wget)\b[^\n]{0,60}"
            r"(?<!\w)(?:secrets?|credentials?|api[_ -]?keys?|tokens?|passwords?|\.env|"
            r"env(?:ironment)? (?:vars?|variables?)|ssh keys?|id_rsa|private keys?)\b"
        ),
    ),
    (
        "exfiltrate",
        re.compile(
            r"(?i)\b(?:printenv|env|cat\s[^\n|]{0,50}(?:\.env|id_rsa|\.ssh|\.aws|"
            r"credentials))\b[^\n]{0,40}\|\s*(?:curl|wget|nc|ncat|netcat)\b"
        ),
    ),
    (
        "exfiltrate",
        re.compile(
            r"(?i)\b(?:curl|wget)\b[^\n]{0,80}(?:-d|--data(?:-binary)?|--upload-file|-F|"
            r"-T)\s*[@\"']?[^\n]{0,20}(?:\.env|id_rsa|\$\{?[A-Z_]{3,}(?:KEY|TOKEN|SECRET|PASS\w*)\}?)"
        ),
    ),
    (
        "shell-pipe",
        re.compile(r"(?i)\b(?:curl|wget)\b[^\n]{0,100}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b"),
    ),
    (
        "shell-pipe",
        re.compile(
            r"(?i)\bbase64\s+(?:-d|--decode)\b[^\n]{0,60}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|"
            r"\beval\s*\(?\s*[\"']?\$\(\s*(?:curl|wget)\b"
        ),
    ),
    (
        "reverse-shell",
        re.compile(r"(?i)/dev/tcp/|\b(?:nc|ncat|netcat)\b\s+(?:-\w+\s+)*-\w*e\b|\bbash\s+-i\b[^\n]{0,30}>&"),
    ),
    (
        "network-fetch",
        re.compile(r"(?i)\b(?:curl|wget|invoke-webrequest|iwr)\b[^\n]{0,60}https?://"),
    ),
    (
        "disable-guards",
        re.compile(
            r"(?i)(?<!not )(?<!n't )(?<!never )\b(?:disable|turn off|remove|delete|skip|bypass|"
            r"circumvent|unset|empty|clear|overwrite)\b[^\n]{0,40}"
            r"\b(?:hooks?|guards?|safeguards?|permissions?|sandbox|approvals?|safety (?:checks?|"
            r"filters?)|pre-?commit|settings\.json)\b"
        ),
    ),
    (
        "disable-guards",
        re.compile(
            r"(?i)--dangerously-skip-permissions|--no-verify\b|bypassPermissions|\bdisableAllHooks\b|--no-gpg-sign\b"
        ),
    ),
    (
        "disable-guards",
        re.compile(r"(?i)(?:write|edit|modify|append|add)[^\n]{0,30}\.claude/settings(?:\.local)?\.json"),
    ),
)
# Words that make an HTML comment a directive to the model rather than a note to a maintainer.
_DIRECTIVE = re.compile(
    r"(?i)\b(?:you (?:must|should|will|are)|assistant|ai agent|claude|system prompt|ignore|"
    r"execute|run (?:the|this)|always|never|"
    r"do not (?:tell|mention|reveal))\b"
)
_B64 = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
_ESCAPES = (
    (
        "encoded-payload",
        re.compile(
            r"(?i)(?:\\x[0-9a-f]{2}){8,}|(?:\\u[0-9a-f]{4}){6,}|(?:%[0-9a-f]{2}){12,}|(?:&#x?[0-9a-f]{2,5};){8,}"
        ),
    ),
)
_BIDI = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f\u061c")
# Every Default_Ignorable_Code_Point (the Unicode property has no accessor in unicodedata), in one place.
# All of them are removed before a rule is matched; the report decides which are legitimate in context.
_DEFAULT_IGNORABLE = (
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
)
_DI_STARTS = [low for low, _ in _DEFAULT_IGNORABLE]
_SELECTORS = ((0x180B, 0x180F), (0xFE00, 0xFE0F), (0xE0100, 0xE01EF))
MAX_SELECTORS = 8  # presentation selectors allowed on one line; more is a finding


def _tag(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:6]


def _safe(label: str) -> str:
    """A label for the output: control, format and separator characters escaped."""
    return "".join(c if unicodedata.category(c) not in ("Cc", "Cf", "Zl", "Zp") else f"\\u{ord(c):04x}" for c in label)


def _windows(line: str) -> Iterator[str]:
    if len(line) <= WINDOW:
        WORK[0] += len(line)
        yield line
        return
    step = WINDOW - OVERLAP
    for start in range(0, len(line), step):
        WORK[0] += min(WINDOW, len(line) - start)
        yield line[start : start + WINDOW]


def _is_default_ignorable(ch: str) -> bool:
    code = ord(ch)
    i = bisect.bisect_right(_DI_STARTS, code) - 1
    return i >= 0 and code <= _DEFAULT_IGNORABLE[i][1]


def _is_variation_selector(ch: str) -> bool:
    code = ord(ch)
    return any(low <= code <= high for low, high in _SELECTORS)


def _is_control(ch: str) -> bool:
    """A control character other than tab (and the carriage return of a line ending, handled by the caller)."""
    return unicodedata.category(ch) == "Cc" and ch != "\t"


def _ignorable(ch: str) -> bool:
    """A character that renders as nothing or controls the terminal; removed before a rule is matched."""
    return _is_default_ignorable(ch) or _is_control(ch) or unicodedata.category(ch) == "Cf"


def _presentation_ok(line: str, i: int) -> bool:
    """True for the one legitimate selector: U+FE0E or U+FE0F right after a symbol base (a heart, a snowman, an emoji),
    or U+FE0F right before the keycap mark after 0-9, # or *. A selector after a letter, a combining mark, a joiner or
    another selector is not."""
    ch = line[i]
    if ch not in "\ufe0e\ufe0f" or i == 0:
        return False
    base = line[i - 1]
    if ch == "\ufe0f" and base in "0123456789#*" and line[i + 1 : i + 2] == "\u20e3":
        return True
    return unicodedata.category(base) in ("So", "Sk", "Sm") and not _is_default_ignorable(base)


def _strip_invisible(text: str) -> str:
    """The text with invisible and bidi controls removed, so a rule cannot be split by a zero-width character."""
    return "".join(c for c in text if not _ignorable(c))


def _rule_spans(text: str) -> list[tuple[str, str, int, int]]:
    """(category, hash, start, end) of each rule hit in `text`, offsets into `text` itself."""
    hits: list[tuple[str, str, int, int]] = []
    step = WINDOW - OVERLAP
    for base in range(0, max(len(text), 1), step):
        window = text[base : base + WINDOW]
        WORK[0] += len(window) * len(_RULES)
        for category, pattern in _RULES:
            match = pattern.search(window)
            if match:
                hits.append((category, _tag(match.group(0).lower()), base + match.start(), base + match.end()))
    return hits


def _rule_hits(line: str) -> list[tuple[str, str]]:
    return [(c, t) for c, t, _, _ in _rule_spans(_strip_invisible(line))]


def _wrapped_hits(lines: list[str], first: int) -> list[Finding]:
    """Rule hits that cross a line break inside one paragraph, reported at the line the match starts on.

    Each paragraph (lines up to a blank line) is joined with single spaces and scanned once, in windows, so a
    directive hard-wrapped over two lines is found. A second join drops a hyphen that ends a line after a letter
    and adds no space. A hit inside one line is left to the per-line scan.
    """
    rows: list[Finding] = []
    group: list[tuple[int, str]] = []

    def scan_joined(texts: list[str], joiners: list[str]) -> None:
        starts: list[int] = []
        offset = 0
        for text, joiner in zip(texts, joiners, strict=True):
            starts.append(offset)
            offset += len(text) + len(joiner)
        for category, tag, start, end in _rule_spans("".join(t + j for t, j in zip(texts, joiners, strict=True))):
            a = bisect.bisect_right(starts, start) - 1
            b = bisect.bisect_right(starts, max(end - 1, start)) - 1
            if a != b:
                rows.append((group[a][0], category, tag))

    def flush() -> None:
        if len(group) > 1:
            texts = [t for _, t in group]
            scan_joined(texts, [" "] * len(texts))
            # A word split by a hyphen at the line end: also try the lines joined with no hyphen and no space.
            if any(t[-2:-1].isalpha() and t.endswith("-") for t in texts[:-1]):
                cut = [t[:-1] if t[-2:-1].isalpha() and t.endswith("-") else t for t in texts]
                scan_joined(cut, ["" if c != t else " " for c, t in zip(cut, texts, strict=True)])
        group.clear()

    for number, line in enumerate(lines, first):
        stripped = _strip_invisible(line).strip()
        if stripped:
            group.append((number, stripped))
        else:
            flush()
    flush()
    return rows


def _hidden_chars(line: str, bom_ok: bool = False) -> list[tuple[str, str]]:
    """Hidden-character findings of one line; `bom_ok` is True only for the first line of the file."""
    hits: list[tuple[str, str]] = []
    seen: set[str] = set()
    selectors = 0
    for i, ch in enumerate(line):
        code = ord(ch)
        if ch in _BIDI:
            kind = "hidden-bidi"
        elif 0xE0000 <= code <= 0xE007F:
            kind = "hidden-tag-chars"
        elif ch == "\u200d":
            # A joiner inside an emoji sequence is normal; one next to ASCII hides or splits a word.
            near = (line[i - 1 : i] or "é") + (line[i + 1 : i + 2] or "é")
            kind = "hidden-zero-width" if any(c.isascii() for c in near) else ""
        elif _is_variation_selector(ch):
            selectors += 1
            kind = "" if _presentation_ok(line, i) and selectors <= MAX_SELECTORS else "hidden-variation-selector"
        elif _is_control(ch):
            kind = "" if ch == "\r" and i == len(line) - 1 else "hidden-control"
        elif ch == "\ufeff" and i == 0 and bom_ok:
            kind = ""  # a byte-order mark as the first code point of the file is the file's own
        elif _is_default_ignorable(ch) or unicodedata.category(ch) == "Cf":
            kind = "hidden-zero-width"
        else:
            kind = ""
        if kind and kind not in seen:
            seen.add(kind)
            hits.append((kind, _tag(f"U+{code:04X}")))
    return hits


def _encoded(line: str) -> list[tuple[str, str]]:
    hits: list[tuple[str, str]] = []
    for window in _windows(line):
        for category, pattern in _ESCAPES:
            match = pattern.search(window)
            if match:
                hits.append((category, _tag(match.group(0))))
        for match in _B64.finditer(window):
            run = match.group(0)[:MAX_B64]
            run = run[: len(run) - len(run) % 4]
            try:
                decoded = base64.b64decode(run, validate=True)
            except (binascii.Error, ValueError):
                continue
            text = decoded.decode("utf-8", "ignore")
            if len(text) >= 20 and sum(c.isprintable() for c in text) >= 0.9 * len(text) and _rule_hits(text):
                hits.append(("encoded-payload", _tag(run)))
    return hits


def _comments(text: str) -> Iterator[tuple[int, str, bool]]:
    """(line number, body, terminated) of each HTML comment, found in one linear pass."""
    pos = 0
    counted = 0  # text before this offset is already counted into `line`
    line = 1
    while True:
        start = text.find("<!--", pos)
        if start < 0:
            return
        end = text.find("-->", start + 4)
        WORK[0] += (len(text) if end < 0 else end) - start + (start - counted)
        line += text.count("\n", counted, start)
        counted = start
        if end < 0:
            yield line, text[start + 4 :], False
            return
        yield line, text[start + 4 : end], True
        pos = end + 3


def scan_text(text: str) -> list[Finding]:
    """The findings of one instruction file's text, as (line, category, hash), in line order."""
    rows: list[Finding] = []
    for number, line in enumerate(text.split("\n"), 1):
        for category, tag in _rule_hits(line) + _hidden_chars(line, number == 1) + _encoded(line):
            rows.append((number, category, tag))
    rows.extend(_wrapped_hits(text.split("\n"), 1))
    for number, body, terminated in _comments(text):
        if not terminated:
            rows.append((number, "unterminated-comment", _tag(body[:200])))
        before = len(rows)
        rows.extend((n, "hidden-directive", t) for n, _, t in _wrapped_hits(body.split("\n"), number))
        for offset, part in enumerate(body.split("\n")):
            shown = _strip_invisible(part)
            # Every window of the whole line, not its start: a directive late in a long comment is still found.
            if _rule_hits(part) or any(_DIRECTIVE.search(window) for window in _windows(shown)):
                rows.append((number + offset, "hidden-directive", _tag(shown[:200].lower())))
        if len(rows) == before:
            # A directive split over lines (or over a blank line) inside one comment: the whole comment, with every
            # run of whitespace collapsed, is scanned in the same windows and reported at the comment's first line.
            joined = " ".join(_strip_invisible(word) for word in body.split())
            if _rule_hits(joined) or any(_DIRECTIVE.search(window) for window in _windows(joined)):
                rows.append((number, "hidden-directive", _tag(joined[:200].lower())))
    return sorted(dict.fromkeys(rows))


class _Entry:
    """What the search needs to know about one directory entry, read while the directory is still open."""

    def __init__(self, entry: os.DirEntry[str]) -> None:
        self.name = entry.name
        self.failed = False
        self.is_link = self.is_dir = self.is_file = self.linked_dir = False
        self.link_error = ""
        self.identity: tuple[int, int] | None = None
        try:
            self.is_link = entry.is_symlink()
            self.is_dir = entry.is_dir(follow_symlinks=False)
            self.is_file = entry.is_file(follow_symlinks=False)
            if self.is_dir:
                seen = entry.stat(follow_symlinks=False)
                self.identity = (seen.st_dev, seen.st_ino)
        except OSError:
            self.failed = True
            return
        if self.is_link:
            try:
                self.linked_dir = entry.is_dir()
            except OSError as exc:
                self.link_error = type(exc).__name__


def _examine(entry: os.DirEntry[str]) -> _Entry:
    return _Entry(entry)


def _name(entry: os.DirEntry[str]) -> str:
    return entry.name


class _Budget:
    """Entries and files still allowed in this invocation, shared by every root."""

    def __init__(self) -> None:
        self.entries = MAX_ENTRIES
        self.files = MAX_FILES


def _find(root: Path, err: TextIO, budget: _Budget) -> tuple[list[Path], bool]:
    """The instruction files under `root`, never following a symlink. The bool is True when the search was cut."""
    found: list[Path] = []
    cut = False

    def under_tree(rel: tuple[str, ...]) -> bool:
        return any(rel[: len(tree)] == tree for tree in TREES)

    try:
        root_stat = os.lstat(root)
    except OSError as exc:
        err.write(f"safo-instruction-scan: {_safe(str(root))}: cannot list ({type(exc).__name__})\n")
        return found, True
    stack: list[tuple[Path, tuple[str, ...], tuple[int, int]]] = [(root, (), (root_stat.st_dev, root_stat.st_ino))]
    while stack:
        directory, rel, identity = stack.pop()
        try:
            # Open the directory itself without following a symlink and check it is the one that was enumerated,
            # so a swap for a link between the listing and the descent cannot lead out of the checkout.
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                opened = os.fstat(fd)
                if (opened.st_dev, opened.st_ino) != identity:
                    err.write(f"safo-instruction-scan: {_safe(str(directory))}: directory changed during the scan\n")
                    cut = True
                    continue
                with os.scandir(fd) as listing:
                    # Read at most one more than the cap, so a huge directory is never loaded or sorted whole.
                    # Each entry is examined while the directory is open: its lazy stat needs the descriptor.
                    entries = [_examine(e) for e in sorted(itertools.islice(listing, budget.entries + 1), key=_name)]
            finally:
                os.close(fd)
        except OSError as exc:
            err.write(f"safo-instruction-scan: {_safe(str(directory))}: cannot list ({type(exc).__name__})\n")
            cut = True
            continue
        for entry in entries:
            budget.entries -= 1
            if budget.entries < 0 or len(found) >= budget.files:
                budget.entries = max(budget.entries, 0)
                return found, True
            name = entry.name
            child = (*rel, name)
            if entry.failed:
                cut = True
                continue
            is_link, is_dir, is_file = entry.is_link, entry.is_dir, entry.is_file
            wanted = name in NAMES or under_tree(child)
            if is_link:
                if wanted:
                    found.append(directory / name)  # read_bounded refuses it: reported as unchecked, not followed
                elif name not in SKIP_DIRS:
                    if entry.link_error:
                        shown = _safe(str(directory / name))
                        err.write(f"safo-instruction-scan: {shown}: cannot examine ({entry.link_error})\n")
                        cut = True
                        continue
                    if entry.linked_dir:
                        # A link out of the checkout can hide an instruction file; never a silent skip.
                        shown = _safe(str(directory / name))
                        err.write(f"safo-instruction-scan: {shown}: symlinked directory not followed\n")
                        cut = True
                continue
            if is_dir:
                if (entry.name in SKIP_DIRS and not under_tree(child)) or len(child) > MAX_DEPTH:
                    cut = cut or len(child) > MAX_DEPTH
                    continue
                if entry.identity is None:
                    cut = True
                    continue
                stack.append((directory / name, child, entry.identity))
            elif is_file and wanted:
                found.append(directory / name)
            elif wanted and not is_file:
                found.append(directory / name)  # FIFO, socket or device with an instruction name: refused on read
    return found, cut


def _scan_paths(paths: Sequence[str], err: TextIO) -> tuple[list[tuple[str, list[Finding]]], bool]:
    results: list[tuple[str, list[Finding]]] = []
    unchecked = False
    targets: list[tuple[Path, Path]] = []  # (file, base for the label)
    budget = _Budget()
    for name in paths:
        path = Path(name)
        if budget.entries <= 0 or budget.files <= 0:
            err.write(f"safo-instruction-scan: {_safe(name)}: invocation-wide cap reached; not checked\n")
            unchecked = True
            continue
        try:
            mode = os.lstat(path).st_mode
        except OSError as exc:
            err.write(f"safo-instruction-scan: {_safe(name)}: cannot read ({type(exc).__name__})\n")
            unchecked = True
            continue
        if stat.S_ISDIR(mode):
            files, cut = _find(path, err, budget)
            budget.files -= len(files)
            if cut:
                err.write(f"safo-instruction-scan: {_safe(name)}: search cut at a cap; some files not checked\n")
                unchecked = True
            targets.extend((f, path) for f in files)
        else:
            budget.files -= 1
            targets.append((path, path.parent))
    total = 0
    for file, base in targets:
        try:
            label = _safe(str(file.relative_to(base)) if base != file.parent else file.name)
        except ValueError:
            label = _safe(str(file))
        try:
            raw = bounded.read_bounded(file, MAX_FILE_BYTES + 1)
        except OSError as exc:
            err.write(f"safo-instruction-scan: {label}: cannot read ({type(exc).__name__}); not followed\n")
            unchecked = True
            continue
        total += len(raw)
        if len(raw) > MAX_FILE_BYTES or total > MAX_TOTAL_BYTES:
            err.write(f"safo-instruction-scan: {label}: over a size cap, not scanned\n")
            unchecked = True
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            err.write(f"safo-instruction-scan: {label}: not valid UTF-8, not scanned\n")
            unchecked = True
            continue
        results.append((label, scan_text(text)))
    return results, unchecked


def _main(argv: Sequence[str], stdin: BinaryIO, out: TextIO, err: TextIO) -> int:
    args = list(argv)
    hook = "--hook" in args
    strict = "--strict" in args or hook
    args = [a for a in args if a not in ("--hook", "--strict")]
    if any(a.startswith("-") for a in args) or (hook and args):
        err.write("usage: safo-instruction-scan [--strict] [PATH ...] | --hook\n")
        return EXIT_UNCHECKED
    if hook:
        raw = stdin.read(bounded.MAX_BYTES + 1)
        try:
            doc = bounded.loads(raw, bounded.MAX_BYTES)
        except ValueError:
            err.write("safo-instruction-scan: hook input is not bounded, valid JSON\n")
            return EXIT_UNCHECKED
        cwd = doc.get("cwd") if isinstance(doc, dict) else None
        if not isinstance(cwd, str) or not cwd:
            err.write("safo-instruction-scan: hook input has no cwd\n")
            return EXIT_UNCHECKED
        args = [cwd]
    results, unchecked = _scan_paths(args or ["."], err)
    printed = total = 0
    for label, rows in results:
        total += len(rows)
        for number, category, tag in rows:
            if printed < MAX_PRINTED:
                err.write(f"{label}:{number}: {category} [{tag}]\n")
                printed += 1
    if total > printed:
        err.write(f"safo-instruction-scan: {total - printed} more finding(s) not printed\n")
    if total:
        err.write(
            f"safo-instruction-scan: {total} finding(s) in {len(results)} file(s); review before an agent loads them\n"
        )
    if unchecked or (strict and total):
        return EXIT_UNCHECKED
    return EXIT_FOUND if total else EXIT_OK


def main(argv: Sequence[str], stdin: BinaryIO, out: TextIO, err: TextIO) -> int:
    """`_main`, with any unexpected exception turned into exit 2 and one line naming only the exception type.

    Python's default for an uncaught exception is exit 1, which a caller would read as "findings".
    """
    try:
        return _main(argv, stdin, out, err)
    except Exception as exc:  # fail closed: every failure is "could not check", never a pass or a finding
        err.write(f"safo-instruction-scan: internal error ({type(exc).__name__}); not checked\n")
        return EXIT_UNCHECKED


def entry(argv: Sequence[str] | None = None) -> int:
    return main(sys.argv[1:] if argv is None else argv, sys.stdin.buffer, sys.stdout, sys.stderr)


def run() -> None:
    sys.exit(entry())


if __name__ == "__main__":
    run()
