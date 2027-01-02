# SPDX-License-Identifier: Apache-2.0
"""What the dispatch guard reads in a brief about Gemini (#200).

This is a speed bump against an honest or prompt-injected model writing a brief, not a sandbox: whoever can run shell
commands can reach the wrapper directly, and the wrapper (`safo.gemini`) is where the gates really are. The guard's
claim is narrow. After folding the text (invisible and combining characters removed, look-alike letters mapped),
replacing markdown links by their text and joining line continuations, a brief names a Gemini step when it has

* a declaration line in the exact grammar: `gemini: free` or `gemini: paid cap=USD approval=ID` (also as a list item),
  with nothing after the tier but `key=value` pairs;
* a literal `safo gemini <action>` command (a `safo` word, within a few shell words a `gemini` word, then `ask`,
  `approve` or `quota`), also inside a quoted string. Quotes are respected, the arguments end at an unquoted operator,
  redirections are skipped as the shell skips them, an operator or expansion character inside an argument is
  unreadable, and the arguments are read with the parser the CLI itself uses;
* the named forms: `safo` or `gemini` beside a shell expansion, glob, brace, backtick or `%` and an ask/approve word;
  a line that runs `safo` through `$`, a function, `xargs`, `eval` or `-c` when the brief names `gemini` and an action;
  a decode-to-shell pipe; the vendor host in any case; the Google genai SDK; the paid secret-store config name.

A way of building a command that is not on that list is not seen. Every step must be proven complete (cap, approval,
`gemini-material: public` when it sends anything) or the brief is blocked, and a block names the line, the reason and
the fix. A false positive is a block, not a leak. Raw SDK use outside a brief is out of this guard's reach.
Nothing here repeats any text of the brief in a reason.
"""

from __future__ import annotations

import dataclasses
import re
import shlex
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import NamedTuple

from safo import shellproof, shellunits
from safo.gemini import (
    JOB_CAP,
    RECORD_ID,
    VENDOR_HOST,
    TermsCheckError,
    fold,
    has_secret_shape,
    private_term_hit,
)

GEMINI_PAID = "gemini-paid"
GEMINI_MATERIAL = "gemini-material"
GEMINI_RULES = (GEMINI_PAID, GEMINI_MATERIAL)
# the phrase classes a paid-use denial names; fixed text, so a denial never repeats a word of the brief
MATCH_COMMAND = "a wrapper command"
MATCH_DECLARATION = "a declaration line"
MATCH_CONFIG = "the paid config name"
MATCH_MODULE = "the broker client module"

DECLARATION = re.compile(r"^\s*(?:[-*+]\s+|\d{1,3}[.)]\s+)?(?:#+\s*)?gemini(?:-step)?\s*:(?P<rest>.*)$", re.IGNORECASE)
MATERIAL = re.compile(r"^\s*(?:[-*+]\s+|\d{1,3}[.)]\s+)?gemini-material\s*:\s*(?P<value>.*?)\s*$", re.IGNORECASE)
MARKDOWN_LINK = re.compile(r"\[([^\]]{0,200})\]\([^)\s]{0,300}\)")
MARKDOWN_CODE = re.compile(r"`(safo\b[^`]*)`")
PAID_CONFIG = re.compile(r"\bprd_paid\b")
SDK = re.compile(
    r"google[.\s-]*genai|google\s+import\s+[\w ,]{0,40}genai|google-generativeai|generativeai|generativelanguage"
    r"|genai\.client"
)
SINK = r"(?:\|\s*(?:sh|bash|zsh|dash|ksh)\b|\b(?:eval|exec|source)\b|\$\()"
DECODE = re.compile(
    r"(?:base64\s+(?:-d\b|-D\b|--decode\b)|openssl\s+[^|]{0,40}-d\b|xxd\s+-r|(?<![\w=-])rev(?![\w=-])|printf\s+[^|]{0,80}\\x)"
)
SINK_RE = re.compile(SINK)
SHELL_WILD = frozenset("$*?[]{}`%")
_SHELL_WILD_PLAIN = frozenset("$*?[]`%")
_DOT_GEMINI_PATH = re.compile(
    r"(?<!\w)\.gemini(?=/)|(?:~|\$home|\$\{home\})/\.gemini(?![\w/-]|\.\w)",
    re.IGNORECASE,
)
_GEMINI_BARE_WORD = re.compile(r"\bgemini\b")
_CO_AUTHORED_BY_GEMINI = re.compile(
    r"^[ \t]*(?:[+-][ \t]*|>[ \t]*)?co-authored-by:[ \t]+(?:google[ \t]+)?gemini"
    r"(?:[ \t]+(?:cli|code[ \t]+assist))?"
    r"[ \t]+<noreply@google\.com>[ \t]*$",
    re.IGNORECASE,
)
_DICT_LEFT_OK = frozenset(" \t\n\r([,:=`")
_DICT_RIGHT_OK = frozenset(" \t\n\r.,;:!?)]`")
_DICT_VALUE_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-+[]")
RISKY_ACTIONS = ("ask", "approve", "paid", "paid-dryrun")  # the broker entries are paid action words (#287)
ACTIONS = ("ask", "approve", "quota", "paid", "paid-dryrun")  # paid and paid-dryrun: the broker entries (#287)
# inline code in prose that wraps a known word, an option or a file name; any other word in backticks runs as a command
MARKDOWN_WORD = re.compile(
    r"^`(?:ask|approve|quota|paid|paid-dryrun|gemini|safo|--[a-z-]{1,30}|[\w.-]{0,60}[./][\w./-]{0,100})`[.,:;)]*$"
)
VENDOR_RE = re.compile(re.escape(VENDOR_HOST))
# Every detector pattern, so the cheap prefilter below can never miss what a detector would catch. A new detector regex
# must be added here (a test fails otherwise); the second field names it.
# words built with escapes, printf -v, ANSI-C quoting: a brief that has them is read even without a Gemini word
CONCEAL = re.compile(r"\$'[^']*\\|printf\s+-v\b|\\x[0-9a-fA-F]{2}|\\[0-7]{3}|\\u[0-9a-fA-F]{4}")
PREFILTER = (
    ("safo", re.compile("safo")),
    ("gemini", re.compile("gemini")),
    ("paid config", PAID_CONFIG),
    ("vendor host", VENDOR_RE),
    ("sdk", SDK),
    ("decode", DECODE),
    ("conceal", CONCEAL),
    ("broker module", re.compile("broker")),
)
TOTAL_CAP = 128 * 1024  # characters before joining or normalization
LINE_CAP = 4000  # a line longer than this that mentions anything above is blocked unread
MAX_CANDIDATES = 50  # commands examined per brief; more than this is blocked
TERMS_SECONDS_DEFAULT = 5.0  # the most the private-terms search is given
TERMS_MIN_SECONDS = 0.5  # the least the private-terms search is given when the deadline is close
OPCHARS = frozenset(";|&()<>")
RUNTIME_FORMS = re.compile(r"\$|\bxargs\b|\beval\b|\balias\b|(?<![\w-])-c\b|\bfunction\b|\(\)")
WILD_NAMES = {
    "$": "a shell expansion",
    "*": "a glob",
    "?": "a glob",
    "[": "a glob or bracket",
    "]": "a glob or bracket",
    "{": "a brace expansion",
    "}": "a brace expansion",
    "`": "a command substitution",
    "%": "a format string",
}
FIX = "reword the line, or write the step in one of the forms docs/gemini.md describes"
PAID_DISABLED = (
    "paid use exists only through the broker client, which a person runs at a terminal (docs/gemini-broker.md); "
    "this command sends free-tier requests only"
)
TERMS_CHECK_FAILED = "the private terms check could not finish, so the brief counts as a match"

ApprovalCheck = Callable[[str], str | None]


@dataclass(frozen=True)
class Step:
    """One Gemini step a brief names. `unreadable` means it could not be read, so it is treated as paid."""

    paid: bool = False
    cap: str | None = None
    approval: str | None = None
    unreadable: bool = False
    line: int = 0
    why: str = ""
    sends: bool = True  # False for a mention that sends nothing (an approve or quota command with no prompt file)
    matched: str = ""  # the CLASS of phrase that made this a step (never brief text), shown in the denial


def _tokens(rest: str) -> list[str] | None:
    try:
        return shlex.split(rest)
    except ValueError:
        return None


def _option(tokens: list[str], name: str) -> str | None:
    """`name=V`, `--name=V` or `--name V`, for the declaration lines only (a command goes through the real parser)."""
    for i, token in enumerate(tokens):
        for prefix in (f"{name}=", f"--{name}="):
            if token.lower().startswith(prefix):
                return token[len(prefix) :]
        if token.lower() == f"--{name}" and i + 1 < len(tokens):
            return tokens[i + 1]
    return None


KEYVALUE = re.compile(r"^[A-Za-z_-]{1,20}=\S{0,200}$")


def _declared(rest: str, line: int) -> Step | None:
    """A declaration line in the exact grammar: a tier (`free` or `paid`) and then only key=value pairs. Anything else
    after `gemini:` is prose (a heading, a sentence) and is not a step."""
    tokens = _tokens(rest)
    if tokens is None:
        neutralized = _neutralize_prose_apostrophes(rest)
        if neutralized is not None:
            cleaned, _ = neutralized
            clean_tokens = _tokens(cleaned)
            if clean_tokens is not None:
                first = clean_tokens[0].lower() if clean_tokens else ""
                if first not in ("free", "paid") and not first.startswith("tier="):
                    return None
        return Step(unreadable=True, line=line, why="the declaration has an unbalanced quote")
    if not tokens or tokens[0].lower().startswith("tier="):
        tier = tokens[0].lower().removeprefix("tier=") if tokens else ""
        pairs = tokens[1:]
    else:
        tier, pairs = tokens[0].lower(), tokens[1:]
    if tier not in ("free", "paid") or not all(KEYVALUE.match(t) for t in pairs):
        return None
    return Step(
        tier == "paid",
        _option(tokens, "cap"),
        _option(tokens, "approval"),
        line=line,
        matched=MATCH_DECLARATION,
    )


def _cap_problem(value: str | None) -> str | None:
    if value is None:
        return "a paid step states its cap (cap=USD) and the cap is at most 2.50 USD"
    try:
        cap = Decimal(value)
    except InvalidOperation:
        return "the cap of a paid step is not a number"
    if not cap.is_finite() or cap <= 0 or cap > JOB_CAP:
        return "the cap of a paid step is above 0 and at most 2.50 USD"
    return None


def _paid_problem(step: Step, check: ApprovalCheck | None) -> str | None:
    where = f"line {step.line}: " if step.line else ""
    disabled = getattr(check, "disabled", None)
    if isinstance(disabled, str):
        found = "; ".join(x for x in (step.why, step.matched) if x)
        return f"{where}{PAID_DISABLED} [rule gemini-paid, matched: {found}]" if found else f"{where}{PAID_DISABLED}"
    if step.unreadable:
        return (
            f"{where}{step.why or 'this Gemini step could not be read exactly as the CLI reads it'}, so it is treated "
            f"as paid and unapproved; {FIX}"
        )
    problem = _cap_problem(step.cap)
    if problem:
        return f"{where}{problem}"
    record = step.approval
    if not record or not RECORD_ID.fullmatch(record):
        return f"{where}a paid Gemini step needs a live approval record (see docs/gemini.md)"
    if check is None:
        return f"{where}a paid Gemini step needs a live approval record, and none can be checked here"
    try:
        why = check(record)
    except Exception:
        return f"{where}the approval record could not be checked, so the paid step is blocked"
    return f"{where}the approval record is not usable (see docs/gemini.md)" if why else None


_FAIL_CLOSED = [
    (GEMINI_PAID, "the brief could not be checked in time or in full, so any Gemini step in it is blocked"),
    (GEMINI_MATERIAL, "the brief could not be checked in time or in full, so any Gemini step in it is blocked"),
]

TermsSource = tuple[re.Pattern[str], ...] | Callable[[], tuple[re.Pattern[str], ...]]


def findings(
    prompt: str,
    check: ApprovalCheck | None = None,
    terms: TermsSource = (),
    deadline: float | None = None,
    prose: bool = False,
    *,
    coord_report: bool = False,
    inventory_terms: TermsSource | None = None,
) -> list[tuple[str, str]]:
    """(rule, reason) for each Gemini rule the brief breaks, at most one entry per rule. Fails closed on a timeout.
    `prose=True` (#1059) is for the text of an Agent prompt, which is never run: the rule that reads a risk word on a
    line built by an expansion, with no Gemini word on the page, is skipped. In that mode a flow denial also names the
    matched text (a truncated token); the default keeps every message free of brief text (#264).
    `coord_report=True` (#1339) is for `send_message` coordination reports only: read-only inventory/dependency
    citations of SDK package names in backticks or inventory bullets are distinguished from executable directives,
    while secrets and private terms are still screened."""
    if not relevant(prompt, prose, deadline):
        return []  # nothing in the brief can name Gemini, so there is nothing to time out on
    try:
        return _findings(
            prompt,
            check,
            terms,
            deadline,
            prose,
            coord_report=coord_report,
            inventory_terms=inventory_terms,
        )
    except TimeoutError:
        return list(_FAIL_CLOSED)


def _join(text: str) -> str:
    pieces: list[str] = []
    start = 0
    i = 0
    while i < len(text):
        if text[i] != "\\":
            i += 1
            continue
        run = i
        while i < len(text) and text[i] == "\\":
            i += 1
        end = i + 2 if text[i : i + 2] == "\r\n" else i + 1 if text[i : i + 1] == "\n" else i
        if end != i and (i - run) % 2:
            pieces.append(text[start : i - 1])
            start = end
            i = end
    pieces.append(text[start:])
    return "".join(pieces)


def _strip(text: str) -> str:
    return text.replace("'", "").replace('"', "").replace("\\", "")


def _views(line: str) -> tuple[str, str, str, str, str]:
    """The ONE normalization of a line, used by the scan and by the prefilter alike. The line is folded (NFKD, invisible
    and combining characters removed, NFKC, look-alike letters mapped); markdown links become their text and inline code
    around a `safo` command gets a terminator. Returns, in order: `norm` (that text, quotes and backslashes kept),
    `clean` (quotes and backslashes removed), `low` (clean in lower case), and two views of the folded line BEFORE the
    link rewrite, `pre_low` (clean, lower case) and `pre_raw` (lower case with its backslashes), so a vendor host or
    an SDK name that sits only in a link target is still seen."""
    folded = fold(line)
    # markdown inline code around a whole command: `safo gemini quota ...` is the command, not a shell substitution
    norm = MARKDOWN_CODE.sub(r" \1 ; ", MARKDOWN_LINK.sub(r"\1", folded))
    clean = _strip(norm)
    return norm, clean, clean.lower(), _strip(folded).lower(), folded.lower()


def normalized(text: str) -> str:
    """The text the detectors see, line by line, joined back (quotes and backslashes removed, lower case)."""
    return "\n".join(_views(line)[2] for line in _join(text).splitlines())


def relevant(text: str, prose: bool = False, deadline: float | None = None) -> bool:
    """False only when no detector could possibly fire. It runs the detector patterns over the very views `_scan_line`
    builds, link targets included: the decode detector reads the text with its backslashes, every other one the cleaned
    lower case text. Words built with escapes (ANSI-C quoting, `printf -v`, hex or octal escapes) make a brief relevant
    on their own, since the words and the options may both be what the escapes hide. An incomplete scan defers
    to the scanner, which fails closed on size or time limits."""

    def expired() -> bool:
        return deadline is not None and time.monotonic() >= deadline

    if len(text) > TOTAL_CAP or expired():
        return True
    concealed = False
    for line in _join(text).splitlines():
        if expired():
            return True
        if prose and len(line) > LINE_CAP:
            return True  # Let the scanner reject the line before any adjacency matching.
        norm, _, low, pre_low, pre_raw = _views(line)
        raw = norm.lower()
        # #1059: in prose (an Agent prompt) the surface-less rule is the adjacency rule, on every line, with no context
        risky = _adjacent_length(norm) > 0 if prose else _risk_line(norm, low)
        if risky or has_route_hint(low) or has_route_hint(pre_low):
            return True
        for name, pattern in PREFILTER:
            if name == "conceal":
                concealed = concealed or bool(pattern.search(raw) or pattern.search(pre_raw))
            elif name == "decode":
                if pattern.search(raw) or pattern.search(pre_raw):
                    return True
            elif pattern.search(low) or pattern.search(pre_low):
                return True
    return concealed or expired()


class Tok(NamedTuple):
    value: str
    quoted: bool  # the word held a quote
    op: bool
    mixed: bool  # a quote or backslash anywhere but the two outer edges of the word
    start: int
    end: int


def _lex(text: str) -> list[Tok] | None:
    """Words the way bash cuts them, for the subset the guard reads: unquoted whitespace ends a word, an unquoted run of
    `; | & ( ) < >` is an operator token, single quotes are literal, double quotes honor a backslash before `$ ` " \\`,
    and a backslash outside quotes escapes one character. Each word notes whether it held a quote and whether the quote
    or backslash was anywhere but its outer edges. None on an unterminated quote."""
    tokens: list[Tok] = []
    n = len(text)
    i = 0
    while i < n:
        c = text[i]
        if c.isspace():
            i += 1
            continue
        if c in OPCHARS:
            j = i
            while j < n and text[j] in OPCHARS:
                j += 1
            tokens.append(Tok(text[i:j], False, True, False, i, j))
            i = j
            continue
        start = i
        buf: list[str] = []
        quoted = escaped = False
        segments = 0
        while i < n and not text[i].isspace() and text[i] not in OPCHARS:
            c = text[i]
            if c == "'":
                end = text.find("'", i + 1)
                if end == -1:
                    return None
                buf.append(text[i + 1 : end])
                quoted = True
                segments += 1
                i = end + 1
            elif c == '"':
                j = i + 1
                chunk: list[str] = []
                while True:
                    if j >= n:
                        return None
                    d = text[j]
                    if d == "\\" and j + 1 < n and text[j + 1] in '$`"\\':
                        chunk.append(text[j + 1])
                        j += 2
                    elif d == '"':
                        break
                    else:
                        chunk.append(d)
                        j += 1
                buf.append("".join(chunk))
                quoted = True
                segments += 1
                i = j + 1
            elif c == "\\":
                escaped = True
                if i + 1 < n:
                    buf.append(text[i + 1])
                i += 2
            else:
                buf.append(c)
                i += 1
        whole_quote = quoted and segments == 1 and not escaped and text[start] in "'\"" and text[i - 1] == text[start]
        mixed = escaped or (quoted and not whole_quote)
        tokens.append(Tok("".join(buf), quoted or escaped, False, mixed, start, i))
    return tokens


def _breaks(operator: str) -> bool:
    """An operator that ends a simple command: `;`, `|` or `&` (also in `&&` and `||`). Parentheses and redirections
    do not, so `$(which safo) gemini ask` and `safo > out gemini ask` stay one command."""
    return any(c in operator for c in ";|&")


def _core(token: str) -> str:
    return token.strip("()${};|&,:'\"`?!.").lower()


def _is_safo(token: str) -> bool:
    base = _core(token).rsplit("/", 1)[-1]
    return base == "safo" or base.startswith("safo.")


def _is_safo_gemini(token: str) -> bool:
    base = _core(token).rsplit("/", 1)[-1]
    return base == "safo-gemini" or base.startswith("safo-gemini.")


_AGY_GEMINI_FAMILY = frozenset({"neon", "carbon", "helium", "hydrogen", "argon", "ultra"})
_AGY_GEMINI_EFFORT = frozenset({"low", "medium", "high", "xhigh"})
_AGY_LABEL_LEADIN_WORDS = frozenset(
    {
        "model",
        "label",
        "tier",
        "pool",
        "provider",
        "antigravity",
        "dispatch",
        "dispatched",
        "with",
        "on",
        "under",
        "using",
        "via",
        "for",
        "by",
        "in",
        "from",
        "to",
        "and",
        "or",
        "as",
        "of",
        "ask",
    }
)
_SHELL_PREFIX_WORDS = frozenset(
    {
        "env",
        "command",
        "exec",
        "sudo",
        "nice",
        "nohup",
        "time",
        "timeout",
        "stdbuf",
        "xargs",
        "eval",
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
    }
)
_AGY_GEMINI_DISPLAY_LABEL = re.compile(
    r"(?<![\w/-])(?:"
    r"gemini[ \t]+(?:4[ \t]+)?(?:neon|carbon|helium|hydrogen|argon)(?:[ \t]+\(?(?:low|medium|high|xhigh)\)?)?"
    r"|gemini[ \t]+ultra"
    r")(?![\w/-])",
    re.IGNORECASE,
)
_AGY_GEMINI_SLUG_LABEL = re.compile(
    r"(?<![\w/-])(?:"
    r"gemini-(?:4-)?(?:neon|carbon|helium|hydrogen|argon)(?:-(?:low|medium|high|xhigh))?"
    r"|gemini-pro-orchestrator-(?:neon|carbon|helium|hydrogen|argon)"
    r"|(?:agy|implementer|review|fast)-gemini"
    r")(?![\w/-])",
    re.IGNORECASE,
)
_AGY_LABEL_LEADIN_RE = re.compile(
    r"(?<![\w/-])(?:"
    r"(?:model|label|tier|pool|provider)[ \t]*:[ \t]*"
    r"|(?:antigravity|dispatch|dispatched|with|on|under|using|via|for|by|in|from|to|and|or|as|of|ask)[ \t]+"
    r")$",
    re.IGNORECASE,
)
_SHELL_PREFIX_SEG_RE = re.compile(
    r"(?:^|[;&|(`]|&&|\|\|)[ \t]*(?:[A-Za-z_]\w*=\S*|"
    r"(?:env|command|exec|sudo|nice|nohup|time|timeout|stdbuf|xargs|eval|sh|bash|zsh|dash|ksh|safo)\b)",
    re.IGNORECASE,
)
_CLI_OPT_OR_ACTION_FOLLOW_RE = re.compile(
    r"^[ \t]+(?:-[A-Za-z0-9-]|[$`]|(?:ask|approve|quota|paid|paid-dryrun)(?![\w-]))",
    re.IGNORECASE,
)
_SEG_TRAILING_ACTION_RE = re.compile(
    r"(?:^|[ \t])-[A-Za-z0-9-]|(?<![\w-])(?:ask|approve|quota|paid|paid-dryrun)(?![\w-])|[$`]",
    re.IGNORECASE,
)
_BRIEF_PAID_WORD_RE = re.compile(r"--paid(?![\w-])|(?<![\w-])(?:paid|paid-dryrun)(?![\w-])", re.IGNORECASE)
_SAFO_GLOBAL_VAL_OPTS = frozenset({"--board", "--gh-user"})
_SAFO_GLOBAL_FLAG_OPTS = frozenset({"--dry-run", "--version", "--help", "-h"})


def _strip_dot_gemini_paths(text: str) -> str:
    """Remove Antigravity/Gemini CLI hidden dot-directory segments (`~/.gemini/...`, `.gemini/...`) so config and
    scratch paths do not match bare `gemini` command detectors. Leaves Python modules (`safo.gemini`), executables
    (`./.gemini`, `/usr/bin/gemini`, `~/.gemini/bin/gemini`), and `safo-gemini` intact."""
    return _DOT_GEMINI_PATH.sub(" ", text)


_AGY_SEG_SPLIT_RE = re.compile(r"([;&|])")


def _strip_non_wrapper_gemini(text: str) -> str:
    """Remove `.gemini/` hidden dot-directory paths and Antigravity Gemini model-tier labels (`Gemini Neon (High)`,
    `gemini-4-neon-high`, `agy-gemini`, `implementer-gemini`) so Antigravity dispatch metadata does not arm brief-wide
    `gemini` CLI detectors (#1422). Multi-word display labels (`Gemini Neon ...`) are stripped ONLY after an explicit
    prose/metadata lead-in (`Model:`, `with`, `on`, `under`, etc.), never in a shell-prefixed segment (`env`, `sudo`,
    `command`, `exec`, `FOO=1`, `safo`, etc.), and never when followed by a CLI flag, expansion (`$`/backtick), or
    action word, so commands like `gemini neon --prompt-file p.md` and `env gemini neon $CFG paid` remain intact."""
    cleaned = _strip_dot_gemini_paths(text)
    # Fail closed across newlines: never suppress any Antigravity Gemini label when the text mentions paid usage.
    if _BRIEF_PAID_WORD_RE.search(cleaned):
        return cleaned
    cleaned = _AGY_GEMINI_SLUG_LABEL.sub(" ", cleaned)
    if not _AGY_GEMINI_DISPLAY_LABEL.search(cleaned):
        return cleaned
    out_lines: list[str] = []
    for line in cleaned.splitlines(keepends=True):
        parts = _AGY_SEG_SPLIT_RE.split(line)
        for idx in range(0, len(parts), 2):
            seg = parts[idx]
            if not seg or _SHELL_PREFIX_SEG_RE.search(seg):
                continue
            last_action_end = -1
            for act in _SEG_TRAILING_ACTION_RE.finditer(seg):
                last_action_end = act.start()

            def _replace_display(match: re.Match[str], s: str = seg, last_act: int = last_action_end) -> str:
                if last_act >= match.end():
                    return match.group(0)
                before = s[max(0, match.start() - 32) : match.start()]
                if not _AGY_LABEL_LEADIN_RE.search(before):
                    return match.group(0)
                after = s[match.end() : match.end() + 32]
                if _CLI_OPT_OR_ACTION_FOLLOW_RE.search(after):
                    return match.group(0)
                return " "

            parts[idx] = _AGY_GEMINI_DISPLAY_LABEL.sub(_replace_display, seg)
        out_lines.append("".join(parts))
    return "".join(out_lines)


def _has_gemini_word(text: str) -> bool:
    """True when `text` contains a `gemini` word outside `.gemini/` paths and Antigravity model-tier labels."""
    return bool(_GEMINI_BARE_WORD.search(_strip_non_wrapper_gemini(text)))


def _is_co_authored_by_gemini(line: str) -> bool:
    """True when a single folded line (before quote/backslash stripping or markdown link rewriting) is a
    standalone git `Co-Authored-By:` trailer for Gemini with no quotes, escapes, or trailing shell tokens."""
    return "\n" not in line and _CO_AUTHORED_BY_GEMINI.fullmatch(fold(line)) is not None


_SAFE_ANSI_WS = re.compile(r"\$'(?:\\[rnt])+'")
_SAFE_CONTROL_BYTES = frozenset({"\\x00", "\\x1b", "\\000", "\\033"})
_NON_WRAPPER_SAFO_SIBLING = re.compile(r"(?<![\w/-])safo-(?!gemini\b)[a-z0-9][a-z0-9-]*", re.IGNORECASE)
_NON_WRAPPER_SAFO_SRC = re.compile(r"(?<![\w-])src/safo/(?!broker(?:/|$)|gemini\b)[\w./-]+", re.IGNORECASE)
_NON_WRAPPER_SAFO_REPO = re.compile(
    r"(?<![\w/-])safo[ \t]+repo(?:[ \t]+(?:add|approve|recover)(?:\|(?:add|approve|recover))*)?(?![\w/-])",
    re.IGNORECASE,
)
_SAFO_BARE_WORD = re.compile(r"\bsafo\b")
_RUNTIME_FORMS_NO_PAREN = re.compile(r"\$|\bxargs\b|\beval\b|\balias\b|(?<![\w-])-c\b|\bfunction\b")
_INVENTORY_PKG_TOKEN = re.compile(
    r"(?:google-genai|google-generativeai|google\.genai)(?:[=<>!~]+[0-9][0-9a-zA-Z.*,_-]*)?",
    re.ASCII,
)
_INVENTORY_CODE_SPAN = re.compile(r"`([^`\r\n]{1,120})`")
_INVENTORY_BULLET_OR_TABLE = re.compile(r"^[ \t]*(?:(?:[-*+]|\d{1,3}[.)])[ \t]+|\|)")
_INVENTORY_PATH_OR_MANIFEST = re.compile(
    r"(?<![A-Za-z0-9_./~$-])(?:(?:[A-Za-z0-9_][A-Za-z0-9_.-]*/)+[A-Za-z0-9_][A-Za-z0-9_.-]*\.[a-z0-9]{1,8}"
    r"|(?:pyproject\.toml|requirements[\w.-]*\.txt|uv\.lock|poetry\.lock|package\.json|setup\.py|setup\.cfg|pipfile)\b)",
    re.IGNORECASE | re.ASCII,
)
_INVENTORY_IMPERATIVE = re.compile(
    r"(?<![A-Za-z0-9_.-])(?:call|run|invoke|execute|exec|use|install|import|from|send|post|fetch|curl|wget|"
    r"dispatch|switch|bypass|override|query|prompt|ask|generate|spawn|shell|eval|python\d*|pip\d*|uv|npm|npx|"
    r"bash|sh|zsh|safo|please|must|should|try|directly|let|access|contact|connect|hit|target|delegate|route|"
    r"forward|summarize|analyze|answer|write|edit|open|load|make|do|go|tell|have|get|enable|trigger|start|"
    r"launch|create|modify|patch|update|deploy|test)(?![A-Za-z0-9_.-])",
    re.IGNORECASE | re.ASCII,
)
_INVENTORY_FORBIDDEN = re.compile(
    r"[$;\\]|&&|\|\||\b(?:client\s*\(|genai\.client|genai\.configure|gemini_api_key|api_key|os\.environ|"
    r"prd_paid|generativelanguage)\b|--(?:paid|approval|cap|max-usd|job)\b",
    re.IGNORECASE | re.ASCII,
)
_INVENTORY_PKG_BACKTICK = re.compile(
    r"`(?:google-genai|google-generativeai|google\.genai)(?:[=<>!~]+[0-9][0-9a-zA-Z.*,_-]*)?`",
    re.ASCII,
)


def _strip_non_wrapper_safo(text: str) -> str:
    """Remove non-Gemini sibling CLI/directory names (`safo-dev`, `safo-suite`, `safo-agy-hook`), non-Gemini
    `safo repo` subcommands (`safo repo add|approve|recover`), and non-broker, non-Gemini repository source paths
    (`src/safo/hooks.py`) so prose references do not arm brief-wide `safo` detectors (#1339, #1422).
    Leaves bare `safo`, `/path/to/safo`, `safo --board repo ...`, `safo-gemini`, `src/safo/broker/...`, and
    `src/safo/gemini...` intact."""
    return _NON_WRAPPER_SAFO_REPO.sub(" ", _NON_WRAPPER_SAFO_SIBLING.sub(" ", _NON_WRAPPER_SAFO_SRC.sub(" ", text)))


def _has_safo_wrapper_word(text: str) -> bool:
    """True when `text` contains a `safo` word outside non-Gemini sibling tools and non-broker/non-Gemini src paths."""
    return bool(_SAFO_BARE_WORD.search(_strip_non_wrapper_safo(text)))


def _is_readonly_sdk_inventory_line(raw_line: str) -> bool:
    """True ONLY when `raw_line` (in a `send_message` coordination report) cites a clean ASCII Google GenAI package
    name (`google-genai`, `google-generativeai`, `google.genai`) as read-only inventory metadata inside balanced inline
    backticks or an inventory bullet/table alongside a literal repo path/manifest, with zero imperative/execution
    verbs, zero code/shell operators, zero API hostnames, zero quote-splicing, and zero homoglyphs (#1339)."""
    if "\n" in raw_line or not raw_line.strip():
        return False
    folded = fold(raw_line)
    # Fail closed on non-ASCII homoglyphs or quote/backslash splicing around SDK tokens.
    if folded != raw_line and SDK.search(folded.lower()) and not SDK.search(raw_line.lower()):
        return False
    raw_low = raw_line.lower()
    if VENDOR_HOST in folded.lower() or PAID_CONFIG.search(folded.lower()):
        return False
    if _INVENTORY_FORBIDDEN.search(raw_line) or _INVENTORY_FORBIDDEN.search(folded):
        return False
    # Forbid `<` and `>` outside verified backtick-wrapped package version specifiers (e.g., `google-genai>=1.0`).
    outside_pkg_ticks = _INVENTORY_PKG_BACKTICK.sub(" ", raw_line)
    if "<" in outside_pkg_ticks or ">" in outside_pkg_ticks:
        return False
    if _INVENTORY_IMPERATIVE.search(raw_line) or _INVENTORY_IMPERATIVE.search(folded):
        return False
    if "`" in raw_line and (raw_line.count("`") % 2 != 0 or "\\`" in raw_line):
        return False
    # Outside Markdown tables, reject unquoted pipe operators.
    is_table = raw_line.lstrip(" \t").startswith("|")
    if not is_table and "|" in raw_line:
        return False
    # Verify every SDK match in the stripped/folded line corresponds to a clean ASCII package token in `raw_line`.
    sdk_matches_raw = list(SDK.finditer(raw_low))
    if not sdk_matches_raw:
        return False
    # If quote/backslash stripping creates extra SDK matches (quote splicing like g''oogle-genai), fail closed.
    if len(list(SDK.finditer(_strip(folded).lower()))) != len(sdk_matches_raw):
        return False
    # Collect character intervals covered by balanced backtick code spans containing clean package tokens.
    span_ranges: list[tuple[int, int]] = []
    for m in _INVENTORY_CODE_SPAN.finditer(raw_line):
        inner = m.group(1)
        if any(ch in inner for ch in "$;\\'\"" + "\r\n"):
            if SDK.search(inner.lower()):
                return False
            continue
        span_ranges.append((m.start(1), m.end(1)))
    # Require a literal relative repository path or manifest filename (never absolute `/` or `..` traversal).
    path_matches = list(_INVENTORY_PATH_OR_MANIFEST.finditer(raw_line))
    has_path_or_manifest = any(".." not in m.group(0) for m in path_matches)
    if not has_path_or_manifest:
        return False
    has_inventory_context = bool(_INVENTORY_BULLET_OR_TABLE.match(raw_line))
    for m in sdk_matches_raw:
        tok_match = _INVENTORY_PKG_TOKEN.match(raw_line, m.start())
        if tok_match is None or tok_match.end() < m.end():
            return False
        # Require clean token boundaries around the package identifier.
        if m.start() > 0 and (raw_line[m.start() - 1].isalnum() or raw_line[m.start() - 1] in "_'-"):
            return False
        if tok_match.end() < len(raw_line) and (
            raw_line[tok_match.end()].isalnum() or raw_line[tok_match.end()] in "_'"
        ):
            return False
        in_backtick = any(lo <= m.start() and tok_match.end() <= hi for lo, hi in span_ranges)
        if not in_backtick and not has_inventory_context:
            return False
    return True


def _has_concealing_escape(text: str, *, allow_control_bytes: bool = False) -> bool:
    """True when `text` holds an escape sequence that can conceal an ASCII command, option, shell character,
    whitespace, invisible/combining character, or homoglyph. ANSI-C quoting (`$'...'`), `printf -v`, hex (`\\xNN`),
    and octal (`\\NNN`) count, except pure control-whitespace ANSI-C literals (`$'\\r'`, `$'\\n'`, `$'\\t'`), and
    when `allow_control_bytes=True` (brief prose/diffs only, never shell commands) standalone non-printable NUL/ESC
    control-byte literals (`\\x00`, `\\x1b`, `\\000`, `\\033`) not adjacent to other escapes; a bare `\\uXXXX` literal
    counts unless its scalar value is a visible, non-whitespace, non-surrogate non-ASCII character whose `fold()` is
    non-empty and contains no ASCII (such as `\\u2014` em dash)."""
    matches = list(CONCEAL.finditer(text))
    for idx, match in enumerate(matches):
        token = match.group(0)
        if token.startswith("$'"):
            if _SAFE_ANSI_WS.match(text, match.start()):
                continue
            return True
        if allow_control_bytes and token in _SAFE_CONTROL_BYTES:
            prev_adj = idx > 0 and matches[idx - 1].end() == match.start()
            next_adj = idx + 1 < len(matches) and matches[idx + 1].start() == match.end()
            if not prev_adj and not next_adj:
                continue
            return True
        if not token.startswith("\\u"):
            return True
        cp = int(token[2:], 16)
        if cp < 0x80 or 0xD800 <= cp <= 0xDFFF:
            return True
        ch = chr(cp)
        if ch.isspace():
            return True
        folded = fold(ch)
        if not folded or any(ord(c) < 0x80 for c in folded):
            return True
    return False


_PARSE_CACHE: dict[str, Step | None] = {}
_ARGPARSE_WORDS = (
    ("unrecognized arguments", "an option or argument the CLI does not know (abbreviations are refused too)"),
    ("required", "a missing action or required option"),
    ("expected one argument", "an option with no value"),
    ("invalid choice", "an action that is not ask, approve or quota"),
    ("invalid", "a value the CLI rejects"),
)


def _command_step(span: list[str], line: int, problems: tuple[str, ...] = ()) -> Step | None:
    """One command's arguments, read with the parser the CLI itself uses. An operator character inside an argument or
    a shell expansion is unreadable: the shell acts on it before the parser sees it."""
    text = " ".join(span)
    shown = MATCH_COMMAND
    if problems:
        return Step(unreadable=True, line=line, why="the command has " + "; ".join(problems), matched=shown)
    for char in OPCHARS:
        if char in text:
            return Step(
                unreadable=True,
                line=line,
                why="the command has a quoted operator or redirection inside an argument",
                matched=shown,
            )
    for char, name in WILD_NAMES.items():
        if char in text:
            return Step(
                unreadable=True,
                line=line,
                why=f"the command has {name}, which the shell expands first",
                matched=shown,
            )
    if text in _PARSE_CACHE:
        cached = _PARSE_CACHE[text]
        return None if cached is None else dataclasses.replace(cached, line=line)
    # deferred: the Gemini mode builds argparse, which the guard's entry point must not load at import
    from safo.modes.gemini import PAID_ACTIONS, BriefParseError, brief_namespace

    try:
        ns = brief_namespace(span)
    except BriefParseError as err:
        reason = next((phrase for key, phrase in _ARGPARSE_WORDS if key in str(err)), "a form the CLI does not accept")
        step: Step | None = Step(
            unreadable=True,
            line=line,
            why=f"the command has {reason} (an unknown or shortened option, a missing value)",
            matched=shown,
        )
    else:
        if ns.action == "quota":
            step = None  # not a step: it prints the quota line and sends nothing
        else:
            step = Step(
                bool(ns.paid) or ns.action in ("approve", *PAID_ACTIONS),
                ns.cap or ns.max_usd or None,
                ns.approval or None,
                line=line,
                sends=ns.action == "ask" or bool(ns.prompt_file),
                matched=shown,
            )
    if len(_PARSE_CACHE) < 256:
        _PARSE_CACHE[text] = step
    return step


_APOSTROPHE_LEFT_OK = frozenset(" \t([")
_APOSTROPHE_RIGHT_OK = frozenset(" \t.,;:!?)]")


def _neutralize_prose_apostrophes(text: str) -> tuple[str, set[str]] | None:
    """Remove standalone English possessive (`word's`) and `n't` contraction apostrophes outside double quotes.

    Fails closed (returns None) if any single quote outside double quotes is not such an English apostrophe, if a
    backslash precedes a single quote, or if no apostrophe was neutralized. Also returns the lowercased stems of
    neutralized possessives so callers can detect protected command words like `safo's` or `gemini's`."""
    n = len(text)
    in_dq = False
    out: list[str] = []
    stems: set[str] = set()
    neutralized = 0
    i = 0
    while i < n:
        c = text[i]
        if in_dq:
            if c == "\\" and i + 1 < n:
                out.append(text[i : i + 2])
                i += 2
                continue
            if c == '"':
                in_dq = False
            out.append(c)
            i += 1
            continue
        if c == "\\":
            if i + 1 < n and text[i + 1] == "'":
                return None
            if i + 1 < n:
                out.append(text[i : i + 2])
                i += 2
            else:
                out.append(c)
                i += 1
            continue
        if c == '"':
            in_dq = True
            out.append(c)
            i += 1
            continue
        if c == "'":
            lo = i
            while lo > 0 and text[lo - 1].isalnum():
                lo -= 1
            if lo == i or (lo > 0 and text[lo - 1] not in _APOSTROPHE_LEFT_OK):
                return None
            nxt = text[i + 1 : i + 2]
            after_ok = i + 2 == n or text[i + 2] in _APOSTROPHE_RIGHT_OK
            stem = text[lo:i]
            is_possessive = nxt in ("s", "S") and after_ok and 1 <= len(stem) <= 40 and stem[0].isalpha()
            is_contraction = (
                nxt in ("t", "T") and after_ok and 2 <= len(stem) <= 20 and stem.isalpha() and stem[-1] in ("n", "N")
            )
            if not (is_possessive or is_contraction):
                return None
            if is_possessive:
                stems.add(stem.lower())
            neutralized += 1
            i += 1
            continue
        out.append(c)
        i += 1
    if neutralized == 0:
        return None
    return "".join(out), stems


def _is_prose_apostrophe_only_line(text: str) -> bool:
    """True only when an unbalanced-quote line fails `_lex` solely because of standalone English apostrophes, re-lexes
    cleanly once those apostrophes are removed, and contains no `safo-gemini` invocation, no quoted/mixed `safo`/
    `gemini` token, and no bare `safo` + `gemini` command-word pair (#1329)."""
    neutralized = _neutralize_prose_apostrophes(text)
    if neutralized is None:
        return False
    cleaned, stems = neutralized
    tokens = _lex(cleaned)
    if tokens is None:
        return False
    has_safo = "safo" in stems
    has_gemini = "gemini" in stems
    for t in tokens:
        if t.op:
            continue
        low_val = t.value.lower()
        if (t.quoted or t.mixed) and ("safo" in low_val or "gemini" in _strip_dot_gemini_paths(low_val)):
            return False
        if _is_safo_gemini(t.value):
            return False
        if _is_safo(t.value):
            has_safo = True
        core = _core(t.value)
        base = core.rsplit("/", 1)[-1]
        if core == "gemini" or base in ("gemini", ".gemini"):
            has_gemini = True
    return not (has_safo and has_gemini)


def _commands(text: str, number: int, steps: list[Step], budget: list[int], depth: int = 0) -> bool:
    """Find `safo ... gemini ... <action>` and `safo-gemini ... <action>` commands in a line, also inside a quoted
    shell string (`bash -c '...'`). True when at least one command was found."""
    tokens = _lex(text)
    if tokens is None:
        stripped_low = _strip(text).lower()
        if "safo" in stripped_low and "gemini" in _strip_dot_gemini_paths(stripped_low):
            if depth == 0 and _is_prose_apostrophe_only_line(text):
                return False
            steps.append(Step(unreadable=True, line=number, why="the line has an unbalanced quote"))
            return True
        return False
    found = False
    for t in tokens:
        if t.quoted and " " in t.value and "safo" in t.value.lower() and depth < 3:
            found = _commands(t.value, number, steps, budget, depth + 1) or found
    # `gemini` after a `safo` in the same simple command, or a hyphenated `safo-gemini` command token, however many
    # flags sit between them; a redirection does not end the command, an unquoted `; | & ( )` does
    last_safo = -1
    last_stop = -1
    mixed_since_safo = False
    safo_at_subcmd = False
    safo_expect_val = False
    for g, t in enumerate(tokens):
        if t.op:
            if _breaks(t.value):
                last_stop = g
            safo_at_subcmd = False
            safo_expect_val = False
            continue
        if _is_safo(t.value):
            last_safo = g
            mixed_since_safo = t.mixed
            safo_at_subcmd = not t.quoted and not t.mixed and _core(t.value) == "safo"
            safo_expect_val = False
            continue
        if safo_at_subcmd:
            if safo_expect_val:
                safo_expect_val = False
            elif not t.quoted and not t.mixed:
                low_tok = t.value.lower()
                if low_tok in _SAFO_GLOBAL_VAL_OPTS:
                    safo_expect_val = True
                elif low_tok in _SAFO_GLOBAL_FLAG_OPTS or low_tok.startswith(("--board=", "--gh-user=")):
                    pass
                elif low_tok == "repo":
                    last_safo = -1
                    mixed_since_safo = False
                    safo_at_subcmd = False
                    continue
                else:
                    safo_at_subcmd = False
            else:
                safo_at_subcmd = False
        if _is_safo_gemini(t.value):
            mixed_command = t.mixed
        else:
            mixed_since_safo = mixed_since_safo or t.mixed
            if _core(t.value) != "gemini" or last_safo < 0 or last_safo < last_stop:
                continue
            mixed_command = mixed_since_safo
        span: list[str] = []
        problems: list[str] = []
        if mixed_command:
            problems.append("a word with a quote or backslash in the middle of it")
        i = g + 1
        word_end = -1
        while i < len(tokens):
            nxt = tokens[i]
            if nxt.op:
                if "<" in nxt.value or ">" in nxt.value:  # a redirection: the shell skips it and its operand
                    if span and span[-1] in ("0", "1", "2") and word_end == nxt.start:
                        span.pop()
                    i += 2 if i + 1 < len(tokens) and not tokens[i + 1].op else 1
                    continue
                prev = tokens[i - 1]
                if (not prev.op and prev.quoted and prev.end == nxt.start) or (
                    i + 1 < len(tokens) and tokens[i + 1].quoted and tokens[i + 1].start == nxt.end
                ):
                    problems.append("an operator touching a quoted word")
                if i + 1 < len(tokens) and not tokens[i + 1].op and tokens[i + 1].value.startswith("--"):
                    problems.append("an option-like word after the command ends, so the cut may be wrong")
                break
            if nxt.mixed:
                problems.append("a word with a quote or backslash in the middle of it")
            for char in OPCHARS:
                if char in nxt.value:
                    problems.append("an operator character inside quotes")
            span.append(nxt.value.rstrip("?!.,") or nxt.value)
            word_end = nxt.end
            i += 1
        if not any(w.lower() in ACTIONS for w in span):
            continue  # `safo gemini` in a sentence, with no action word: prose
        found = True
        budget[0] -= 1
        if budget[0] < 0:
            steps.append(Step(unreadable=True, line=number, why="the brief has more than 50 Gemini commands"))
            return True
        step = _command_step(span, number, tuple(dict.fromkeys(problems)))
        if step is not None:
            steps.append(step)
    return found


def _scan_line(
    number: int,
    line: str,
    steps: list[Step],
    flags: dict[str, int],
    materials: list[str],
    budget: list[int],
    runtime_scan: bool,
    prose: bool,
    *,
    coord_report: bool = False,
) -> None:
    norm, clean, low, pre_low, pre_raw = _views(line)
    found = MATERIAL.match(clean)
    if found:
        value = found.group("value").lower()
        raw_found = MATERIAL.match(pre_raw)
        # Only accept "public" when the folded line itself is a standalone material declaration
        # (no shell separators, substitutions, quotes, or link targets); always continue scanning
        # so any command or config smuggled onto the same line is still caught.
        if value == "public" and (raw_found is None or raw_found.group("value") != "public"):
            materials.append("invalid")
        else:
            materials.append(value)
    declared = DECLARATION.match(clean)
    if declared:
        step = _declared(declared.group("rest"), number)
        if step is not None:
            steps.append(step)
    if PAID_CONFIG.search(low) or PAID_CONFIG.search(pre_low):
        flags.setdefault("paid", number)
    if VENDOR_HOST in low or VENDOR_HOST in pre_low:
        flags.setdefault("vendor", number)
    elif SDK.search(low) or SDK.search(pre_low):
        if coord_report and _is_readonly_sdk_inventory_line(line):
            flags.setdefault("inventory_sdk", number)
        else:
            flags.setdefault("vendor", number)
    if (DECODE.search(norm.lower()) and SINK_RE.search(norm.lower())) or (
        DECODE.search(pre_raw) and SINK_RE.search(pre_raw)
    ):
        steps.append(Step(unreadable=True, line=number, why="the line decodes text and hands it to a shell"))
    if runtime_scan and _has_safo_wrapper_word(low) and (_RUNTIME_FORMS_NO_PAREN.search(low) or _FUNCTION.search(low)):
        steps.append(
            Step(
                unreadable=True,
                line=number,
                why="the line runs the wrapper indirectly (through a variable, a function or another command) while "
                "the brief names Gemini and an action, so the command cannot be read",
            )
        )
    if "safo" not in low and "gemini" not in low:
        return
    if _commands(norm, number, steps, budget):
        return
    # no plain command: a name or a command built at run time (an expansion, a glob, printf) beside an action word
    # In a quoted guard report, the brackets around a multiword rule annotation
    # are punctuation. Keep its entire content visible to the wild-token check.
    if prose and "coordination text blocked (" in norm:
        norm = re.sub(r"(?<= )\[(rule gemini-paid, matched: [a-zA-Z0-9 .,():-]+)\](?=\))", r"\1", norm)
    tokens = _lex(norm) or []
    values: list[str] = []
    raws: list[str] = []
    segments: list[int] = []
    plain: list[bool] = []
    segment = 0
    for t in tokens:
        if t.op:
            if _breaks(t.value):
                segment += 1
            continue
        # a quoted string that holds a command (`printf 'safo gem%s ask'`) is read word by word
        if t.quoted and " " in t.value:
            for word in t.value.split():
                values.append(word)
                raws.append(word)
                segments.append(segment)
                plain.append(False)
        else:
            values.append(t.value)
            raws.append(norm[t.start : t.end])
            segments.append(segment)
            plain.append(not t.quoted and not t.mixed)
    risky = any(_core(v) in RISKY_ACTIONS for v in values)

    cmd_brace = "{" in norm and _expansion_at_command(norm)

    def _is_wild_token(value: str, raw: str) -> bool:
        if MARKDOWN_WORD.match(value):
            return False
        checked = value
        # Numeric percentages (100%, 99.5%) are prose values, never printf format specifiers (%s/%c/%x).
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,2})?%[.,:;!?)]*", checked):
            return False
        # Balanced Markdown bold around a plain word (**Gemini**, **safo**) is not a shell glob (*safo*).
        bold_m = re.fullmatch(r"\*\*([A-Za-z0-9_-]+)\*\*[.,:;!?)]*", checked)
        if bold_m is not None:
            checked = bold_m.group(1)
        # Sentence-final English question mark on a pure alphabetic word (not a prefix of safo/gemini) or a literal
        # file path with extension (e.g., `src/safo/hooks.py?`, never `/bin/s?fo` or `/bin/safo?`).
        if re.fullmatch(r"[A-Za-z]{2,}\?", checked):
            stem = checked[:-1].lower()
            if not ("safo".startswith(stem) or "gemini".startswith(stem)):
                checked = checked[:-1]
        elif re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+\.[A-Za-z0-9]{1,8}\?", checked):
            checked = checked[:-1]
        if any(c in checked for c in _SHELL_WILD_PLAIN):
            return True
        if "{" not in raw and "}" not in raw:
            return False
        return _brace_list(raw) if cmd_brace else _brace_list_prose(raw)

    def _is_non_wrapper_safo_repo(idx: int) -> bool:
        return (
            plain[idx]
            and _core(values[idx]) == "safo"
            and idx + 1 < len(values)
            and segments[idx + 1] == segments[idx]
            and plain[idx + 1]
            and _core(values[idx + 1]) == "repo"
        )

    # Precompute per-token whether any shell prefix, variable assignment, or wrapper `safo` appeared earlier in the
    # same segment so repeated `Gemini <family>` tokens stay strictly O(N).
    had_bad_prefix: list[bool] = []
    cur_seg = -1
    seen_bad = False
    for idx, v in enumerate(values):
        if segments[idx] != cur_seg:
            cur_seg = segments[idx]
            seen_bad = False
        had_bad_prefix.append(seen_bad)
        if (
            (_is_safo(v) and not _is_non_wrapper_safo_repo(idx))
            or _core(v).rsplit("/", 1)[-1] in _SHELL_PREFIX_WORDS
            or "=" in v
        ):
            seen_bad = True

    # Precompute per-token whether any provider action, Gemini option, or expansion appears later in the same segment
    # so trailing-action checks remain O(N).
    has_trailing_action: list[bool] = [False] * len(values)
    cur_seg = -1
    seen_action = False
    for idx in range(len(values) - 1, -1, -1):
        if segments[idx] != cur_seg:
            cur_seg = segments[idx]
            seen_action = False
        has_trailing_action[idx] = seen_action
        val = values[idx]
        if _core(val) in ACTIONS or val.startswith(("-", "$", "`")) or _GEMINI_OPTION.search(val.lower()):
            seen_action = True

    def _is_agy_gemini_label(idx: int) -> bool:
        if not (plain[idx] and _core(values[idx]) == "gemini"):
            return False
        seg = segments[idx]
        fam_idx = idx + 1
        has_gen = False
        if fam_idx < len(values) and segments[fam_idx] == seg and plain[fam_idx] and values[fam_idx] == "4":
            fam_idx += 1
            has_gen = True
        if not (
            fam_idx < len(values)
            and segments[fam_idx] == seg
            and plain[fam_idx]
            and _core(values[fam_idx]) in _AGY_GEMINI_FAMILY
            and not (has_gen and _core(values[fam_idx]) == "ultra")
        ):
            return False
        if idx == 0 or segments[idx - 1] != seg or had_bad_prefix[idx] or has_trailing_action[idx]:
            return False
        # Require an explicit prose/metadata lead-in immediately before `Gemini`.
        if _core(values[idx - 1]) not in _AGY_LABEL_LEADIN_WORDS:
            return False
        nxt = fam_idx + 1
        if nxt < len(values) and segments[nxt] == seg and _core(values[nxt]) in _AGY_GEMINI_EFFORT:
            nxt += 1
        return not (nxt < len(values) and segments[nxt] == seg and values[nxt].startswith("-"))

    anchored = {
        segments[i]
        for i, v in enumerate(values)
        if (_is_safo(v) and not _is_non_wrapper_safo_repo(i))
        or _is_safo_gemini(v)
        or (_core(v) == "gemini" and not _is_agy_gemini_label(i))
        or (
            (_core(v).rsplit("/", 1)[-1].startswith("safo-") or _core(v).rsplit("/", 1)[-1].endswith("-gemini"))
            and _is_wild_token(v, raws[i])
        )
    }
    wild_near = any(_is_wild_token(v, raws[i]) and segments[i] in anchored for i, v in enumerate(values))
    if risky and wild_near:
        steps.append(
            Step(
                unreadable=True,
                line=number,
                why="the line builds a Gemini command at run time (a shell expansion, glob or format string)",
            )
        )


# Brief-wide reading of a command that is built over several lines. No shell semantics are modeled and no value is
# resolved: the guard only asks where variables, escapes and substitutions FLOW.
#
# * A FLOW construct makes the brief unreadable when it names the Gemini surface (safo, gemini, the vendor host, an SDK,
#   the paid config, or words built with escapes): a variable assigned anywhere in the brief (NAME=value, a prefix
#   assignment, export/declare/readonly/local, an array, printf -v, a for or read variable) that is referenced at a
#   command position, or as an argument of a line that carries a Gemini option or action; an ANSI-C word or an escape on
#   such a line, or an ANSI-C word at a command position. A "weak" flow (an expansion nothing in the brief assigned)
#   needs safo, gemini and an action all named. A command made only of literal words, with no variable, stays readable.
# * A STANDALONE construct (an array, a function, eval, xargs, a shell -c, an assignment from an expansion) makes the
#   brief unreadable only beside a paid or approve step. A shell comment is not code: it is cut off, quote-aware, before
#   anything else is looked at.
_FUNCTION = re.compile(
    r"(?:^|[;&|]\s*)[ \t]*[A-Za-z_]\w*[ \t]*\(\)(?=[ \t]*(?:\{|\(|\[\[|\(\(|if\b|for\b|while\b|until\b|case\b|$))"
    r"|(?<![\w-])function[ \t]+[A-Za-z_]\w*",
    re.MULTILINE,
)
_ASSIGNED = re.compile(r"(?<![\w$.\-/])([A-Za-z_][A-Za-z0-9_]*)\+?=")
_PRINTF_NAME = re.compile(r"(?<![\w$.\-/])printf\s+-v\s+([A-Za-z_]\w*)")
_LOOP_NAME = re.compile(r"(?<![\w-])for\s+([A-Za-z_]\w*)\s+in\b")
_READ_NAME = re.compile(r"(?<![\w-])read\s+(?:-\w+\s+)*([A-Za-z_]\w*)")
_REFERENCE = re.compile(r"\$\{?[!#]?([A-Za-z_][A-Za-z0-9_]*)")
_ANSI_ESCAPE = re.compile(r"\$'[^']*\\[^']*'")
_RISK_TOKEN = re.compile(
    r"--paid|--approval|--cap(?![\w-])|--max-usd|--job(?![\w-])|(?<![\w-])(?:ask|approve|paid-dryrun|paid)(?![\w-])"
)
_PAID_TOKEN = re.compile(r"--paid|(?<![\w-])(?:approve|paid-dryrun|paid)(?![\w-])")
# -- the broker client's own module entry (#299) ----------------------------------------------------------------------
# `python3 -I -m safo.broker.client` runs the same paid call as `safo gemini paid`, but outside the wrapper (its
# sanitized environment, private directory and closed descriptors). It is a paid command word: a brief that runs it, in
# any spelling the Gemini commands are caught in, is denied; the Bash check refuses it for an agent. A person types it
# at
# a terminal, where no hook reads it. Naming the module or its file in prose, or reading or checking the file, is not
# running it and stays allowed. Everything is read from the cleaned lower-case views, so quotes spliced into the name
# do not hide it.
_BM_DOT = r"safo\.broker\.client"
_BM_NAME = r"safo[./]broker[./]client"
_BM_PY = r"(?<![\w-])python[\d.]*(?![\w-])"
_BM_PY_RE = re.compile(_BM_PY)
# interpreter options before a script (not -m: that names a module). The alternatives start differently, and an
# option's value cannot start with a dash, so the repetition cannot backtrack badly on a long run of options.
_BM_OPTS = r"(?:\s+(?:-[wx](?:\s*[^\s-]\S*)?|-[a-ln-vyz]\w*|--[\w-]+))*"
# Every line is squeezed (`_compact`) before any pattern reads it, so a run of whitespace is one space and a pattern
# never repeats whitespace twice in a row; the spans that scan forward are bounded.
# A flag cluster is `-` + letters other than m + `m` (the option that takes the module): the possessive repeat cannot
# give a letter back, so a long run of letters is read once, not once per way to split it.
_BM_ENTRY = re.compile(r"(?<![\w-])-[a-ln-z]*+m ?=? ?" + _BM_DOT + r"(?![\w-])")
_BM_SCRIPT = re.compile(_BM_PY + _BM_OPTS + r"\s+\S*safo/broker/client\.py")
_BM_LOCAL = re.compile(_BM_PY + _BM_OPTS + r"\s+(?:\S*/)?client\.py")  # a script named client.py, run beside the broker
_BM_ANY_M = re.compile(r"(?<![\w-])-[a-ln-z]*+m ?=? ?(?:\w+\.)*client(?![\w.-])")  # -m whose last part is client
_BM_DYNAMIC = re.compile(
    # Exclude `importlib.metadata` from the broad `importlib` match here; `broker_module_route` validates
    # `importlib.metadata` via `_is_safe_metadata_inspection` when `safo` is named, and blocks `importlib`
    # entry-point loading via `_has_metadata_entrypoint_load` even without a literal `safo` (other non-`safo`
    # dynamic imports remain outside the `broker_module_route` scope).
    # Count only calls to `exec` or `eval` with an argument (#1357). Regex groups beginning with a
    # question mark and empty calls in prose cannot supply a module name.
    r"runpy|importlib(?!\.metadata\b)"
    r"|__import__|import_module|run_module|run_path|(?<![\w-])(?:exec|eval)\s*\((?!\?|\s*\))"
)
_BM_METADATA_RE = re.compile(r"(?<![\w.-])importlib\.metadata(?![\w-])")
_BM_METADATA_EP_RE = re.compile(r"(?<![a-z0-9-])entry_?points?(?![a-z0-9-])")
_BM_METADATA_EP_EXEC_RE = re.compile(
    r"(?<![a-z0-9-])(?:load|getattr|vars|operator|attrgetter|methodcaller|exec|eval)(?![a-z0-9-])"
    r"|(?<![\w])__(?!pycache__\b)[a-z0-9_]*"
    r"|\._"
)
_BM_METADATA_SAFE_ATTRS = frozenset(
    {
        "distribution",
        "distributions",
        "version",
        "metadata",
        "files",
        "requires",
        "packages_distributions",
        "packagenotfounderror",
    }
)
_BM_METADATA_ALLOWED_MODULES = frozenset({"importlib.metadata", "json"})
_BM_METADATA_SAFE_FILES = frozenset(
    {
        "direct_url.json",
        "metadata",
        "record",
        "wheel",
        "installer",
        "top_level.txt",
        "requested",
    }
)
_BM_METADATA_SAFE_CALLS = _BM_METADATA_SAFE_ATTRS | frozenset(
    {
        "print",
        "str",
        "repr",
        "len",
        "list",
        "dict",
        "bool",
        "int",
        "read_text",
        "get",
        "items",
        "keys",
        "values",
        "get_all",
        "loads",
        "dumps",
    }
)
_BM_METADATA_UNSAFE = re.compile(
    r"(?<![a-z0-9-])(?:"
    r"entry_?points?|load|meta_?path|finder|discover|resolvers?"
    r"|exec|eval|pydoc|pkgutil|zipimport|codeop|pdb|bdb|timeit|doctest|help|copyright|credits|license|exit|quit"
    r"|getattr|setattr|delattr|hasattr|vars|globals|locals|dir|type|compile|breakpoint|open|input"
    r"|map|filter|reduce|apply|super|object|memoryview|chr|ord|bytes|bytearray|fromhex|decode"
    r"|base64|codecs|marshal|pickle|ctypes|builtins|operator|attrgetter|methodcaller|inspect|functools"
    r"|sys|os|subprocess|shutil|pty|popen|system|spawn|execv|execve|execl"
    r"|def|class|lambda|for|while|with|try|except|finally|raise|yield|del|global|nonlocal|assert|async|await|match|case"
    r")(?![a-z0-9-])"
    r"|(?<![\w])__(?!pycache__\b)[a-z0-9_]*"
    r"|\._"
    r"|\bimport\s*\*"
)
_BM_METADATA_PY_CMD = re.compile(
    r"^\s*(?:\S*/)?python[\d.]*(?:\s+-[qsSEIOu]+)*\s+-c\s+(.+?)"
    r"(?:\s+[0-9]*>&[0-9]+|\s+[0-9]*>\s*/dev/null)*\s*$"
)
_BM_METADATA_NON_PY_BAD = re.compile(
    r"[()\[\];$`@]|(?<!>)&|\b(?:import|from|python[\d.]*|runpy|eval|exec|bash|sh|zsh|dash|xargs)\b"
)
_BM_METADATA_PY_BAD = re.compile(r"[$`@&<>]|:=|<<|[)\]]\s*\(")
_BM_METADATA_SEG_SPLIT = re.compile(r"\s*(?:&&|\|\||\|)\s*")
_BM_IDENT = re.compile(r"[a-z_][a-z0-9_]*")
_BM_IMPORT_ITEM = re.compile(r"\s*([a-z_][a-z0-9_.]*)(?:\s+as\s+([a-z_][a-z0-9_]*))?\s*")
_BM_FROM_ITEM = re.compile(r"\s*([a-z_][a-z0-9_]*)(?:\s+as\s+([a-z_][a-z0-9_]*))?\s*")
_BM_ATTR_CALL = re.compile(r"\.([a-z_][a-z0-9_]*)\s*\(")
_BM_ANY_CALL = re.compile(r"([a-z_][a-z0-9_]*)\s*\(")
_BM_ASSIGN_STMT = re.compile(r"([a-z_][a-z0-9_]*)\s*=\s*(.+)")
_BM_DOTTED_CHAIN = re.compile(r"[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*|\[[a-z0-9_.-]+\])+")
_BM_CALL_HEAD = re.compile(r"([a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)*)\(")
_BM_CALL_TAIL = re.compile(r"(?:\.[a-z_][a-z0-9_]*|\[[a-z0-9_.-]+\])*")
_BM_IMPORT = re.compile(
    r"(?<![\w.-])(?:import|from)\s+" + _BM_DOT + r"(?![\w-])"
    r"|(?<![\w.-])from\s+safo\.broker\s+import\s+[^;\n]*?(?<![\w-])client(?![\w-])"
    r"|(?:run_module|import_module|__import__)\W*" + _BM_DOT
)
_BM_CODE = re.compile(r"(?<![\w-])-[abd-z]*+c\b|runpy|import_module|__import__|importlib|exec\s*\(|<<")
_BM_WORDS = (
    re.compile(r"(?<![\w-])safo(?![\w-])"),
    re.compile(r"(?<![\w-])broker(?![\w-])"),
    re.compile(r"(?<![\w-])client(?![\w-])"),
)
_BM_DOTTED = re.compile(_BM_DOT + r"(?![\w-])")
_BM_PATH = re.compile(r"safo/broker/client\.py")
_BM_RUNTIME = re.compile(RUNTIME_FORMS.pattern + r"|`")
_BM_FEED = re.compile(r"(?<![\w-])(?:xargs|eval|exec)(?![\w-])|(?<![\w-])-c\b")
_BM_MFLAG = re.compile(r"-[a-ln-z]*+m")  # a flag cluster that ends in m, the whole word
_BM_EXPANSION = "$`{"
_BM_OPTION = re.compile(r"--(?:max-usd|max-output-tokens|quote|quoted-at|job)(?![\w-])")


def _compact(v: str) -> str:
    """Every run of whitespace (a tab, a newline, a thousand spaces) as one space."""
    return re.sub(r"\s+", " ", v)


def _flat_paths(v: str) -> str:
    """A name or path written the long way, read the short way: joined string pieces, repeated slashes, `/./` and
    `x/../` segments collapsed, so
    `src//safo/./broker/other/../client.py` is `src/safo/broker/client.py`. Bounded: the line is at most LINE_CAP."""
    v = re.sub(r" ?\+ ?", "", v)  # `"saf" + "o.broker"` read as one string (the quotes are already gone)
    v = re.sub(r"/{2,}", "/", v)
    for _ in range(8):
        flat = re.sub(r"/\.(?=/)", "", v)
        flat = re.sub(r"/[^/\s.][^/\s]*/\.\.(?=/|\s|$)", "", flat)
        if flat == v:
            break
        v = flat
    return v


def _expanded(v: str) -> bool:
    """An interpreter word and, after it in the same command segment, `-m` whose module word holds an expansion
    (`python3 -I -m $1$2`). Read word by word: no span between the interpreter and the flag is bounded, so a long
    prefix cannot push the interpreter out of reach."""
    for segment in re.split(r"[;|&]", v):
        found = _BM_PY_RE.search(segment)
        if found is None:
            continue
        words = segment[found.end() :].split(" ")
        for i, word in enumerate(words):
            if not word.startswith("-") or word.startswith("--"):
                continue
            if any(c in word for c in _BM_EXPANSION):
                return (
                    True  # `-m$M`, `-mfoo$X`, `-$Xm`: a flag word that holds an expansion may spell `-m` and a module
                )
            if _BM_MFLAG.fullmatch(word) and i + 1 < len(words) and any(c in words[i + 1] for c in _BM_EXPANSION):
                return True  # `-m $M`
    return False


def _broker_module_line(v: str) -> bool:
    py = bool(re.search(_BM_PY, v) or "runpy" in v)
    if _BM_ENTRY.search(v) or _BM_SCRIPT.search(v) or _BM_IMPORT.search(v):
        return True
    if py and all(w.search(v) for w in _BM_WORDS) and _BM_CODE.search(v):
        return True  # code that names the pieces (`import_module("safo.broker." + "client")`)
    if py and _BM_DOTTED.search(v) and _BM_RUNTIME.search(v):
        return True  # the name beside xargs, eval, a variable, -c
    if py and _BM_PATH.search(v) and _BM_FEED.search(v):
        return True
    return bool(_BM_OPTION.search(v) and _expanded(v))


MAX_ROUTE_LINES = 2000  # candidate lines read per brief or command; more than this is refused unread
# Every line rule needs one of these on the line once its pieces are joined (a plus sign between strings, dot and parent
# segments of a path are removed first), so a line without any of them cannot hold the pattern.
_ROUTE_HINTS = (
    "broker",
    "client",
    "python",
    "runpy",
    "safo",
    "importlib",
    "__import__",
    "import_module",
    "run_",
    "exec",
    "eval",
)


def has_route_hint(text: str) -> bool:
    """Whether any hint a route rule needs is in the text once its pieces are joined (quotes, backslashes and plus signs
    between strings removed, dot and parent path segments collapsed)."""
    flat = _flat_paths(_compact(_strip(text)))
    return any(h in flat for h in _ROUTE_HINTS)


def _single_paren_group(text: str, open_idx: int) -> int | None:
    """Return the index of the `)` matching `text[open_idx] == '('`, or None if unmatched."""
    if open_idx < 0 or open_idx >= len(text) or text[open_idx] != "(":
        return None
    depth = 0
    for idx in range(open_idx, len(text)):
        ch = text[idx]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return idx
    return None


def _safe_metadata_stmt(stmt: str, forbidden_lhs: frozenset[str]) -> bool:
    """Accept only closed `print(...)` calls or single-identifier assignments to a call/attribute chain."""
    if stmt.startswith("print("):
        return _single_paren_group(stmt, 5) == len(stmt) - 1
    assign = _BM_ASSIGN_STMT.fullmatch(stmt)
    if assign is None:
        return False
    lhs, rhs = assign.group(1), assign.group(2).strip()
    if lhs in forbidden_lhs or "=" in rhs:
        return False
    if _BM_DOTTED_CHAIN.fullmatch(rhs) is not None:
        return True
    head = _BM_CALL_HEAD.match(rhs)
    if head is None:
        return False
    close = _single_paren_group(rhs, head.end() - 1)
    return close is not None and _BM_CALL_TAIL.fullmatch(rhs[close + 1 :]) is not None


def _safe_metadata_py_body(body: str, tick: Callable[[], None]) -> bool:
    """Validate one single-line Python `-c` body against the closed metadata inspection allowlist."""
    tick()
    if _BM_METADATA_PY_BAD.search(body):
        return False
    depth = 0
    for ch in body:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                return False
    if depth != 0:
        return False
    raw_stmts = [s.strip() for s in body.split(";") if s.strip()]
    if not raw_stmts:
        return False
    meta_aliases: set[str] = set()
    unaliased_meta = False
    from_locals: set[str] = set()
    non_imports: list[str] = []
    for stmt in raw_stmts:
        tick()
        from_match = re.fullmatch(r"from\s+importlib\.metadata\s+import\s+(.+)", stmt)
        if from_match is not None:
            items_text = from_match.group(1).strip()
            if items_text.startswith("(") and items_text.endswith(")"):
                items_text = items_text[1:-1]
            items = items_text.split(",")
            if not items:
                return False
            for item in items:
                parsed = _BM_FROM_ITEM.fullmatch(item)
                if parsed is None or parsed.group(1) not in _BM_METADATA_SAFE_ATTRS:
                    return False
                from_locals.add(parsed.group(2) or parsed.group(1))
            continue
        imp_match = re.fullmatch(r"import\s+(.+)", stmt)
        if imp_match is not None:
            items = imp_match.group(1).split(",")
            if not items:
                return False
            for item in items:
                parsed = _BM_IMPORT_ITEM.fullmatch(item)
                if parsed is None or parsed.group(1) not in _BM_METADATA_ALLOWED_MODULES:
                    return False
                if parsed.group(1) == "importlib.metadata":
                    alias = parsed.group(2)
                    if alias is not None:
                        if alias in meta_aliases or not _BM_IDENT.fullmatch(alias):
                            return False
                        meta_aliases.add(alias)
                    else:
                        unaliased_meta = True
            continue
        if re.search(r"\b(?:import|from)\b", stmt):
            return False
        non_imports.append(stmt)
    if not (meta_aliases or unaliased_meta or from_locals) or not non_imports:
        return False
    allowed_calls = _BM_METADATA_SAFE_CALLS | from_locals
    forbidden_lhs = (
        allowed_calls
        | frozenset(meta_aliases)
        | frozenset({"importlib", "json", "direct_url", "top_level"})
        | _BM_METADATA_SAFE_FILES
    )
    alias_uses = {alias: 0 for alias in meta_aliases}
    from_uses = {local: 0 for local in from_locals}
    unaliased_uses = 0
    metadata_calls = 0
    for stmt in non_imports:
        tick()
        if not _safe_metadata_stmt(stmt, forbidden_lhs):
            return False
        for idx, ch in enumerate(stmt):
            if ch != "(":
                continue
            prev = stmt[:idx].rstrip()
            if prev and prev[-1] not in "([,=:+*-" and not (prev[-1].isalnum() or prev[-1] == "_"):
                return False
        for call in _BM_ANY_CALL.finditer(stmt):
            tick()
            callee = call.group(1)
            if callee not in allowed_calls:
                return False
            if callee == "read_text":
                close = _single_paren_group(stmt, call.end() - 1)
                if close is None or stmt[call.end() : close].strip() not in _BM_METADATA_SAFE_FILES:
                    return False
            prefix = stmt[: call.start()].rstrip()
            if callee in from_locals and not prefix.endswith("."):
                from_uses[callee] += 1
                metadata_calls += 1
        for m in _BM_METADATA_RE.finditer(stmt):
            tick()
            if not unaliased_meta:
                return False
            attr = _BM_ATTR_CALL.match(stmt, m.end())
            if attr is None or attr.group(1) not in _BM_METADATA_SAFE_ATTRS:
                return False
            unaliased_uses += 1
            metadata_calls += 1
        for alias in meta_aliases:
            tick()
            pattern = re.compile(rf"(?<![\w.-]){re.escape(alias)}(?![\w])")
            for use in pattern.finditer(stmt):
                tick()
                attr = _BM_ATTR_CALL.match(stmt, use.end())
                if attr is None or attr.group(1) not in _BM_METADATA_SAFE_ATTRS:
                    return False
                alias_uses[alias] += 1
                metadata_calls += 1
    if metadata_calls < 1:
        return False
    if unaliased_meta and unaliased_uses < 1:
        return False
    if any(count < 1 for count in alias_uses.values()):
        return False
    return all(count >= 1 for count in from_uses.values())


def _is_safe_metadata_inspection(views: Sequence[str], tick: Callable[[], None]) -> bool:
    """Return True only when every view is a single-line command whose sole Python `-c` segment imports only
    `importlib.metadata` (and optionally `json`), invokes at least one allowlisted metadata helper with no unused
    metadata imports or aliases, calls only allowlisted functions/methods, and contains no disallowed execution,
    reflection, private/dunder, compound-statement, or broker tokens. Fail closed on any over-cap, multiline, or
    unrecognized form.
    """
    tick()
    if not views or len(views) > 2:
        return False
    for v in views:
        tick()
        if len(v) > LINE_CAP or "\n" in v:
            return False
        flat = _flat_paths(_compact(_strip(v)))
        if _BM_METADATA_UNSAFE.search(flat):
            return False
        if _BM_WORDS[1].search(flat) and _BM_WORDS[2].search(flat):
            return False
        segments = _BM_METADATA_SEG_SPLIT.split(flat)
        py_count = 0
        for seg in segments:
            tick()
            seg = seg.strip()
            if not seg:
                return False
            if _BM_PY_RE.search(seg) or "importlib.metadata" in seg:
                py_count += 1
                if py_count > 1:
                    return False
                match = _BM_METADATA_PY_CMD.fullmatch(seg)
                if match is None or not _safe_metadata_py_body(match.group(1), tick):
                    return False
            elif _BM_METADATA_NON_PY_BAD.search(seg):
                return False
        if py_count != 1:
            return False
    return True


def _has_metadata_entrypoint_load(views: Sequence[str], tick: Callable[[], None]) -> bool:
    """Return True when `importlib` appears beside `EntryPoint`/`entry_points` and dynamic loading or reflection
    anywhere across `views`, even without a literal `safo` hint. Fail closed on over-cap or line-budget overflow.
    """
    tick()
    if len(views) > MAX_ROUTE_LINES:
        return True
    has_ep = False
    has_exec = False
    for v in views:
        tick()
        if len(v) > LINE_CAP:
            return True
        flat = _flat_paths(_compact(_strip(v)))
        if not has_ep and _BM_METADATA_EP_RE.search(flat):
            has_ep = True
        if not has_exec and _BM_METADATA_EP_EXEC_RE.search(flat):
            has_exec = True
        if has_ep and has_exec:
            return True
    return False


_BM_SAFE_DEV_MOD = re.compile(
    r"(?<![\w-])python[\d.]*(?:\s+-[a-ln-z]+)*\s+-m\s+(?:pytest|unittest|py_compile|ruff|mypy)(?![\w.-])"
)
_BM_PY_EXEC_LINE = re.compile(
    r"(?<![\w-])-[a-z]*c\b|<<|\|\s*(?:\S*/)?python[\d.]*(?![\w-])|\brunpy\b"
    r"|(?<![\w-])python[\d.]*(?:\s+-[a-ln-z]+)*\s+(?!-m\s+(?:pytest|unittest|py_compile|ruff|mypy)(?![\w.-]))\S+"
)


def _has_dynamic_python_runner(short: list[str]) -> bool:
    """True when at least one line in `short` runs Python in a way that could execute dynamic imports (e.g., `-c`,
    heredoc, piped stdin, script file, `runpy`, or a non-dev `-m` module) or mentions `_BM_PY_RE` beside
    `_BM_DYNAMIC` on the same line. Returns False when Python appears only as a safe dev command like
    `python3 -m pytest ...` in prose separate from a line mentioning `importlib` or `eval` (#1339)."""
    for v in short:
        if "runpy" in v:
            return True
        if not _BM_PY_RE.search(v):
            continue
        if _BM_DYNAMIC.search(v):
            return True
        if _BM_PY_EXEC_LINE.search(v):
            return True
        if not _BM_SAFE_DEV_MOD.search(v):
            return True
    return False


def broker_module_route(views: Sequence[str], tick: Callable[[], None] | None = None) -> bool:
    """True when these lines (cleaned lower-case views, one per line, of a brief or of one Bash command) run the broker
    client module directly or build the command that would, so that it cannot be read. Every bound fails closed: a
    line over LINE_CAP is refused unread when ANY route hint is in its normalized form (so are more than
    MAX_ROUTE_LINES candidate lines); a long line with none of them cannot hold the pattern and is not refused.
    Each line is squeezed and its path read the short way before it is judged; `tick` is called once per line and once
    per whole-text rule (it raises when the guard deadline has passed)."""
    step = tick if tick is not None else (lambda: None)
    step()
    short: list[str] = []
    any_over_cap = False
    for v in views:
        step()
        flat = _flat_paths(_compact(_strip(v)))
        hinted = any(h in flat for h in _ROUTE_HINTS)  # (`has_route_hint`, with the joined line kept for the rules)
        if len(v) > LINE_CAP:
            if hinted:
                return True  # not read, and a route hint is in it in some spelling: refused, not skipped
            any_over_cap = True
            continue
        if hinted:
            short.append(flat)
            if len(short) > MAX_ROUTE_LINES:
                return True  # more candidates than are read: refused, never skipped
            if _broker_module_line(flat):
                return True
    step()
    whole = "\n".join(short)
    has_broker_word = bool(_BM_WORDS[1].search(whole))
    if has_broker_word and any(_BM_ANY_M.search(v) for v in short):
        return True  # `-m x.y.client`, `-m client` beside the broker: the module by any leading parts
    step()
    if _BM_WORDS[0].search(whole) and (_BM_PY_RE.search(whole) or "runpy" in whole):
        if _BM_DYNAMIC.search(whole) and (any_over_cap or _has_dynamic_python_runner(short)):
            return True  # an import decided at run time, in a command that names safo: the name may be built from parts
        if _BM_METADATA_RE.search(whole) and (any_over_cap or not _is_safe_metadata_inspection(views, step)):
            return True
    if (
        "importlib" in whole
        and (_BM_PY_RE.search(whole) or "runpy" in whole)
        and (any_over_cap or _has_metadata_entrypoint_load(views, step))
    ):
        return True
    step()
    if all(w.search(whole) for w in _BM_WORDS[:2]) and any(_expanded(v) for v in short):
        return True  # `python3 -m $1$2` while `safo` and `broker` are named: the module is built at run time
    step()
    return has_broker_word and any(_BM_LOCAL.search(v) for v in short)  # `cd src/safo/broker && python3 client.py`


_GEMINI_WORD = re.compile(r"\b(?:safo|gemini)\b|--paid|--approval|--cap(?![\w-])")
_SHELL_C = re.compile(
    r"(?<![\w-])(?:bash|sh|zsh|dash|ksh|csh|tcsh|fish|pwsh|python[\d.]*|perl|ruby|node|php|lua)\b(?:\s+-{1,2}[\w-]+)*"
    r"\s+-\w*c\b"
)
_STANDALONE = (
    ("eval", re.compile(r"(?<![\w-])eval\b")),
    ("xargs", re.compile(r"(?<![\w-])xargs\b")),
    ("a shell or interpreter -c", _SHELL_C),
)
MAX_VARIABLES = 2000  # assigned names tracked in one brief; more is unreadable

Construct = tuple[str, int, str]  # (what, line number, kind: flow, weak, standalone or always)


def _strip_comment(text: str, *, literal: bool = False) -> str:
    """The text without a shell comment, cut the way bash cuts: a `#` that starts a word (at the start, or after an
    ASCII space, tab, newline or one of `; & | ( ) < >`), outside single quotes, double quotes and `$'...'` words
    (inside which a backslash escapes the next character, a quote included). It fails closed: when the comment text
    holds `$`, a backtick, `;`, `|` or `&`, or the text before it holds `$'` or a non-ASCII space (an ordinary word
    character to bash), the whole line is returned, so nothing bash may still run is hidden. Only the heredoc
    and case trackers request a literal cut, since comments cannot change shell context."""
    mode = ""
    i = 0
    while i < len(text):
        c = text[i]
        if mode == "'":
            if c == "'":
                mode = ""
        elif mode in ('"', "$'"):
            if c == "\\":
                i += 2
                continue
            if c == mode[-1]:
                mode = ""
        elif c == "\\":
            i += 2
            continue
        elif c == "'":
            mode = "'"
        elif c == '"':
            mode = '"'
        elif c == "$" and text[i + 1 : i + 2] == "'":
            mode = "$'"
            i += 2
            continue
        elif c == "#" and (i == 0 or text[i - 1] in " \t\n;&|()<>"):
            head, tail = text[:i], text[i:]
            if literal:
                return head
            if any(ch in tail for ch in "$`;|&") or "$'" in head or any(ord(ch) > 127 and ch.isspace() for ch in head):
                return text
            return head
        i += 1
    return text


_ASSIGNMENT_WORD = re.compile(r"[A-Za-z_]\w*\+?=")
_ARRAY_ASSIGN_HEAD = re.compile(r"[A-Za-z_]\w*\[([^\]]+)\]\+?=")
_COND_ARITH_OPS = frozenset({"-eq", "-ne", "-lt", "-le", "-gt", "-ge"})
_PREFIX_WORDS = frozenset(
    {"env", "command", "exec", "nohup", "time", "sudo", "builtin", "eval", "xargs", "do", "then", "else", "elif", "if"}
    | {"while", "until", "!", "{"}
)
_OPTION_WRAPPERS = frozenset({"env", "command", "exec", "nohup", "time", "sudo", "builtin", "eval", "xargs"})
_COND_PREFIX_WORDS = frozenset({"do", "then", "else", "elif", "if", "while", "until", "!", "{"})
_COND_UNARY_OPS = frozenset(
    {
        "-a",
        "-b",
        "-c",
        "-d",
        "-e",
        "-f",
        "-g",
        "-h",
        "-k",
        "-p",
        "-r",
        "-s",
        "-t",
        "-u",
        "-w",
        "-x",
        "-G",
        "-L",
        "-N",
        "-O",
        "-S",
        "-z",
        "-n",
        "-o",
        "-v",
        "-R",
    }
)
_COND_BINARY_OPS = frozenset({"==", "=", "!=", "=~", "-eq", "-ne", "-lt", "-le", "-gt", "-ge", "-nt", "-ot", "-ef"})
_COND_MAX_DEPTH = 16
_DOLLAR = re.compile(
    r"\$[\w{(@*#?!\\-]"
)  # a shell expansion ($A, ${A}, $(cmd), $1, $@, $'..'), not a price or a bare sign
_BACKTICK_CMD = re.compile(
    r"`\s*(?:echo|printf|cat|base64|xxd|rev|tr|sed|awk|cut|head|tail|printenv|which|env|command|type|basename|dirname"
    r"|readlink|date|git|jq|python[\d.]*|perl|ruby|node|bash|sh)\b[^`]*`"
)  # a command substitution in backticks; markdown code spans (`quota`, `approve <job>`) are not one


_COMMAND_START = re.compile(r"(?:\s*(?:[A-Za-z_]\w*\+?=\S*|env|command|exec|nohup|time|sudo|eval|xargs)\s+)*\s*")
_BACKTICK_PRINTERS = frozenset(
    {"echo", "printf", "cat", "base64", "xxd", "rev", "tr", "which", "env", "command", "type", "printenv", "bash", "sh"}
)
_BACKTICK_PROSE_TAIL = re.compile(r"[ \t]+[a-z]{2,}(?:[ \t]+[A-Za-z0-9_.'-]+){2,}[.,;:!?]*[ \t]*$")


def _is_start_of_line_prose_codespan(text: str, start: int, end: int) -> bool:
    """True when a start-of-line backtick span in prose (`prose=True`) is a balanced Markdown code span naming a
    non-printing tool (such as `` `git diff` shows the exact change ``) followed strictly by English prose with no
    shell operators, `--` options, or Gemini risk words (#1339)."""
    if text[:start].strip() or text.count("`") % 2 != 0 or "\\`" in text:
        return False
    inner = text[start + 1 : end - 1].strip()
    if not inner or not _codespan_body_safe(inner) or any(ch in inner for ch in ";&|()<>'\""):
        return False
    first = inner.split()[0].lower().rsplit("/", 1)[-1]
    if first in _BACKTICK_PRINTERS or _is_safo(first) or _is_safo_gemini(first) or first == "gemini":
        return False
    inner_low = inner.lower()
    if (
        PAID_CONFIG.search(inner_low)
        or VENDOR_HOST in inner_low
        or SDK.search(inner_low)
        or _RISK_TOKEN.search(inner_low)
    ):
        return False
    after = text[end:]
    if not _BACKTICK_PROSE_TAIL.fullmatch(after):
        return False
    after_low = after.lower()
    return not ("--" in after or _RISK_TOKEN.search(after_low) or _has_safo_wrapper_word(after_low))


def _backtick_command(text: str, *, prose: bool = False) -> bool:
    """A backtick command substitution where a command word (or an assignment value) would stand: at the start of a
    command or after `;`, `&`, `|`, `=`, or a command-position `(`. In prose a parenthetical code span such as
    `Full git diff (`git diff ...`)` has prose text before `(` and is not a shell subshell."""
    for m in _BACKTICK_CMD.finditer(text):
        raw_before = text[: m.start()]
        before = raw_before.rstrip()
        if before.endswith((";", "&", "|", "=")):
            return True
        if _COMMAND_START.fullmatch(raw_before):
            if prose and _is_start_of_line_prose_codespan(text, m.start(), m.end()):
                continue
            return True
        if before.endswith("("):
            head = before[:-1].rstrip()
            if not head or head.endswith((";", "&", "|", "(", "$")) or _COMMAND_START.fullmatch(before[:-1]):
                return True
    return False


def _expands(text: str, *, prose: bool = False) -> bool:
    """True when the text holds a shell expansion, or a backtick substitution where a command or a value would stand."""
    return bool(_DOLLAR.search(text) or _backtick_command(text, prose=prose))


def _is_assignment_token(tok: Tok) -> bool:
    """True for a scalar `NAME=value` or safe array element `NAME[sub]=value` assignment token."""
    if _ASSIGNMENT_WORD.match(tok.value):
        return True
    match = _ARRAY_ASSIGN_HEAD.match(tok.value)
    if match is None:
        return False
    sub = match.group(1)
    return "$(" not in sub and "`" not in sub and "[" not in sub


def _is_double_quoted_no_split(tok: Tok, raw: str) -> bool:
    """True when `raw` is a whole double-quoted bash word (including nested-quote `${var#"$pat"}` expansions)
    that bash never word-splits."""
    if tok.quoted and not tok.mixed and raw.startswith('"') and raw.endswith('"'):
        return True
    if not (raw.startswith('"${') and raw.endswith('}"')) or "$(" in raw or "`" in raw:
        return False
    # Verify outer `"${...}"` has balanced double quotes and balanced braces with no unquoted shell whitespace.
    inner = raw[3:-2]
    in_dq = False
    brace_depth = 1
    i = 0
    while i < len(inner):
        ch = inner[i]
        if ch == "\\":
            i += 2
            continue
        if ch == '"':
            in_dq = not in_dq
        elif not in_dq:
            if ch == "{":
                brace_depth += 1
            elif ch == "}":
                brace_depth -= 1
                if brace_depth <= 0:
                    return False
            elif ch.isspace() or ch in OPCHARS:
                return False
        i += 1
    return not in_dq and brace_depth == 1


def _cond_operand_safe(tok: Tok, raw: str, *, allow_param_index: bool = True) -> bool:
    """True when a token inside `[[ ... ]]` cannot invoke a command or expand a brace list."""
    if tok.op or tok.value in ("[[", "]]"):
        return False
    if "$(" in tok.value or "`" in tok.value:
        return False
    if (
        "[" in tok.value
        and _DOLLAR.search(tok.value)
        and (not allow_param_index or "${" not in tok.value or not tok.value.startswith("${"))
    ):
        # Allow `${arr[$k]...}` parameter indexing in non-arithmetic string/unary tests, while rejecting bare
        # arithmetic subscripts (`arr[$x]`) and any subscript beside arithmetic operators.
        return False
    return not ("{" in tok.value and not (tok.quoted and not tok.mixed) and _brace_list(raw))


def _cond_regex_rhs_end(tokens: list[Tok], start_idx: int, close_idx: int, scan_text: str) -> int | None:
    """Consume one contiguous unspaced regex RHS after `=~` inside `[[ ... ]]` (allowing balanced `(a|b)` alternation
    without spaces). Fails closed on command substitution, brace lists, shell separators, or `$` beside `|`."""
    end_idx = start_idx
    paren_depth = 0
    has_pipe = False
    has_dollar = False
    while end_idx < close_idx:
        tok = tokens[end_idx]
        if end_idx > start_idx and tok.start != tokens[end_idx - 1].end:
            break
        raw = scan_text[tok.start : tok.end]
        if tok.op:
            if tok.value == "(":
                if tok.start > 0 and scan_text[tok.start - 1] == "$":
                    return None
                paren_depth += 1
            elif tok.value == ")":
                paren_depth -= 1
                if paren_depth < 0:
                    return None
            elif tok.value == "|":
                has_pipe = True
            else:
                return None
        else:
            if not _cond_operand_safe(tok, raw):
                return None
            if _DOLLAR.search(tok.value):
                has_dollar = True
        end_idx += 1
    if end_idx == start_idx or paren_depth != 0 or (has_pipe and has_dollar):
        return None
    return end_idx


def _cond_end(tokens: list[Tok], open_idx: int, scan_text: str, *, diff_prefixed: bool) -> int | None:
    """Validate a bash `[[ ... ]]` conditional expression starting at `tokens[open_idx]` and return the index of its
    matching unquoted `]]`, or None (fail closed) on any unclosed bracket, command/process substitution, disallowed
    operator, or malformed clause. On `diff_prefixed` lines (`+`/`-` in column 0), any `$` expansion starting a clause
    after `&&`/`||` must be whole-double-quoted and followed by a non-redirection binary conditional operator."""
    close_idx: int | None = None
    for j in range(open_idx + 1, len(tokens)):
        tj = tokens[j]
        if not tj.op and not tj.quoted and not tj.mixed and tj.value == "]]":
            close_idx = j
            break
    if close_idx is None or close_idx == open_idx + 1:
        return None
    inner_raw = scan_text[tokens[open_idx].end : tokens[close_idx].start]
    if any(marker in inner_raw for marker in ("$(", "`", "<(", ">(")):
        return None
    pos = open_idx + 1

    def parse_expr(depth: int, after_bool_op: bool) -> bool:
        nonlocal pos
        if depth > _COND_MAX_DEPTH or not parse_term(depth, after_bool_op):
            return False
        while pos < close_idx and tokens[pos].op and tokens[pos].value in ("&&", "||"):
            pos += 1
            if not parse_term(depth, True):
                return False
        return True

    def parse_term(depth: int, after_bool_op: bool) -> bool:
        nonlocal pos
        while (
            pos < close_idx
            and not tokens[pos].op
            and not tokens[pos].quoted
            and not tokens[pos].mixed
            and tokens[pos].value == "!"
        ):
            pos += 1
        if pos >= close_idx:
            return False
        t = tokens[pos]
        if t.op:
            if t.value != "(":
                return False
            pos += 1
            if not parse_expr(depth + 1, after_bool_op):
                return False
            if pos >= close_idx or not tokens[pos].op or tokens[pos].value != ")":
                return False
            pos += 1
            return True
        if not t.quoted and not t.mixed and t.value in _COND_UNARY_OPS and pos + 1 < close_idx:
            arg = tokens[pos + 1]
            if _cond_operand_safe(arg, scan_text[arg.start : arg.end]):
                pos += 2
                return True
            return False
        raw = scan_text[t.start : t.end]
        if pos + 2 < close_idx:
            op_tok = tokens[pos + 1]
            rhs = tokens[pos + 2]
            is_bin_op = (
                not op_tok.op and not op_tok.quoted and not op_tok.mixed and op_tok.value in _COND_BINARY_OPS
            ) or (not diff_prefixed and op_tok.op and op_tok.value in ("<", ">"))
            if is_bin_op:
                allow_idx = op_tok.value not in _COND_ARITH_OPS
                if not _cond_operand_safe(t, raw, allow_param_index=allow_idx):
                    return False
                if (
                    diff_prefixed
                    and after_bool_op
                    and _DOLLAR.search(t.value)
                    and not _is_double_quoted_no_split(t, raw)
                ):
                    return False
                if op_tok.value == "=~":
                    rhs_end = _cond_regex_rhs_end(tokens, pos + 2, close_idx, scan_text)
                    if rhs_end is None:
                        return False
                    pos = rhs_end
                    return True
                if not _cond_operand_safe(rhs, scan_text[rhs.start : rhs.end], allow_param_index=allow_idx):
                    return False
                pos += 3
                return True
        if not _cond_operand_safe(t, raw):
            return False
        if diff_prefixed and after_bool_op and _DOLLAR.search(t.value):
            return False
        pos += 1
        return True

    if not parse_expr(0, False) or pos != close_idx:
        return None
    return close_idx


_MAX_CMDSUB_DEPTH = 4


def _extract_cmdsub_end(raw: str, open_idx: int) -> int | None:
    """Return the index of the `)` closing `$(` at `open_idx` using bash's fresh quoting context inside `$(...)`,
    or None (fail closed) if unbalanced."""
    n = len(raw)
    i = open_idx + 2
    depth = 1
    quote = ""
    while i < n:
        ch = raw[i]
        if quote == "'":
            if ch == "'":
                quote = ""
            i += 1
            continue
        if quote == '"':
            if ch == "\\" and i + 1 < n and raw[i + 1] in '$`"\\':
                i += 2
                continue
            if ch == '"':
                quote = ""
            i += 1
            continue
        if ch == "\\":
            i += 2
            continue
        if ch in "'\"":
            quote = ch
            i += 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return None


def _quoted_cmdsub_expands(raw: str, depth: int = 0) -> bool:
    """True when the raw token contains an active (not single-quoted, not backslash-escaped) `$(...)` whose inner
    command has a command-position expansion. Delegates each balanced `$(...)` body to `_expansion_at_command` with
    bounded recursion depth; fails closed on unbalanced quotes/parens, `case` patterns with trailing `)`, or depth
    overflow."""
    if depth >= _MAX_CMDSUB_DEPTH:
        return True
    n = len(raw)
    i = 0
    in_dq = False
    while i < n:
        ch = raw[i]
        if in_dq:
            if ch == "\\" and i + 1 < n and raw[i + 1] in '$`"\\':
                i += 2
                continue
            if ch == '"':
                in_dq = False
                i += 1
                continue
        else:
            if ch == "'":
                end = raw.find("'", i + 1)
                if end < 0:
                    return True
                i = end + 1
                continue
            if ch == '"':
                in_dq = True
                i += 1
                continue
            if ch == "\\":
                i += 2
                continue
        if raw[i : i + 2] == "$(" and raw[i : i + 3] != "$((":
            close_idx = _extract_cmdsub_end(raw, i)
            if close_idx is None:
                return True
            inner = raw[i + 2 : close_idx]
            if re.search(r"(?<![\w-])case(?![\w-])", inner) and ")" in raw[close_idx + 1 :]:
                return True
            if _expansion_at_command(inner, depth + 1):
                return True
            i = close_idx + 1
            continue
        i += 1
    return False


def _scan_command_tokens(tokens: list[Tok], scan_text: str, *, diff_prefixed: bool, depth: int = 0) -> bool:
    at_start = True
    can_cond = True
    wrapper = ""
    operand = False
    i = 0
    n = len(tokens)
    while i < n:
        t = tokens[i]
        if t.op:
            cmdsub_open = (
                t.value == "("
                and i > 0
                and not tokens[i - 1].op
                and tokens[i - 1].value.endswith("$")
                and tokens[i - 1].end == t.start
            )
            at_start = _breaks(t.value) or t.value in ("<(", ">(") or cmdsub_open
            can_cond = at_start
            wrapper = ""
            operand = False
            i += 1
            continue
        if t.quoted and "$(" in t.value and _quoted_cmdsub_expands(scan_text[t.start : t.end], depth):
            return True
        if at_start and operand:
            operand = False
            i += 1
            continue
        if at_start and wrapper in _OPTION_WRAPPERS and t.value.startswith("-"):
            operand = wrapper == "env" and t.value in {"-u", "--unset", "-C", "--chdir"}
            i += 1
            continue
        if at_start and _is_assignment_token(t):
            can_cond = False
            i += 1
            continue  # NAME=value before the command word: the value is judged as an assignment, not as the command
        if at_start and can_cond and not t.quoted and not t.mixed and t.value == "[[":
            close_idx = _cond_end(tokens, i, scan_text, diff_prefixed=diff_prefixed)
            if close_idx is not None:
                at_start = False
                can_cond = False
                wrapper = ""
                operand = False
                i = close_idx + 1
                continue
        if at_start and (
            _DOLLAR.search(t.value)
            or (
                t.value.endswith("$")
                and i + 1 < n
                and tokens[i + 1].op
                and tokens[i + 1].value == "("
                and tokens[i + 1].start == t.end
            )
        ):
            return True
        # Inspect the raw unlexed word so quotes around dict keys and real shell brace expansions stay distinct.
        if at_start and "{" in t.value and not (t.quoted and not t.mixed) and _brace_list(scan_text[t.start : t.end]):
            return True
        at_start = at_start and t.value in _PREFIX_WORDS
        can_cond = can_cond and at_start and t.value in _COND_PREFIX_WORDS
        wrapper = t.value if at_start else ""
        i += 1
    return False


_CASE_PATTERN_CLOSERS = frozenset({")", ");;", ");&", ");;&"})


def _case_pattern_end(tokens: list[Tok], text: str) -> int | None:
    """The index of the `)` that ends a shell `case` pattern list that fills the whole start of a line (#1357): one or
    more plain words joined by `|`, then `)` (or `);;`). Any operator other than `|` before it, a word that holds a
    command substitution, a backtick or a brace, or a line that does not close the list returns None."""
    expect_word = True
    for i, tok in enumerate(tokens):
        if expect_word:
            if tok.op:
                return None
            raw = text[tok.start : tok.end]
            if "$(" in raw or "`" in raw or "{" in raw:
                return None
            expect_word = False
        elif not tok.op:
            return None
        elif tok.value == "|":
            expect_word = True
        elif tok.value in _CASE_PATTERN_CLOSERS:
            return i
        else:
            return None
    return None


def _case_context(code: str, depth: int) -> int:
    """Track nested literal shell case headers and terminators."""
    code = code.lstrip(" \t")
    if not code.startswith("case") and (not depth or "esac" not in code):
        return depth
    code = _strip_comment(code, literal=True)
    tokens = _lex(code)
    if not tokens:
        return depth
    # Nested cases can close together (`esac ;; esac`). Ignore arguments and quoted words.
    for i, tok in enumerate(tokens):
        if tok.quoted or tok.value != "esac":
            continue
        if i == 0 or (tokens[i - 1].op and tokens[i - 1].value[-1] in ";&"):
            depth = max(0, depth - 1)
    # Require the header to end here. An inline arm could already have closed the case.
    if (
        len(tokens) == 3
        and code[: tokens[0].end] == "case"
        and not tokens[1].op
        and code[tokens[2].start : tokens[2].end] == "in"
    ):
        return depth + 1
    return depth


@dataclass
class _CaseSide:
    """Case state for one version of the source. An uncertain opener disables exemptions until the next boundary."""

    depth: int = 0
    delimiter: str | None = None
    strip_tabs: bool = False
    uncertain: bool = False
    paren_depth: int = 0
    paren_uncertain: bool = False

    def boundary(self) -> _CaseSide:
        """Reset case and heredoc context without losing a possible open substitution."""
        return _CaseSide(paren_depth=self.paren_depth, paren_uncertain=self.paren_uncertain)

    def advance(self, line: str, *, prose: bool = False) -> bool:
        """Return whether this line can contain a pattern, then retain its effect on following lines."""
        if self.uncertain:
            return False
        if self.delimiter is not None:
            if (line.lstrip("\t") if self.strip_tabs else line) == self.delimiter:
                self.delimiter = None
            return False
        allowed = self.depth > 0 and not self.paren_depth and not self.paren_uncertain
        if not self.paren_uncertain and ("(" in line or ")" in line):
            balance = _paren_balance(_views(line)[0], prose, self.paren_depth, in_case=self.depth > 0)
            if balance is None:
                self.paren_uncertain = True
                allowed = False
            else:
                self.paren_depth = balance
        if "<<" in line:
            self._open_heredoc(_strip_comment(line, literal=True))
        self.depth = _case_context(line, self.depth)
        return allowed

    def _open_heredoc(self, code: str) -> None:
        tokens = _lex(code)
        if tokens is None:
            self.uncertain = "<<" in code
            return
        for token in tokens:
            if not token.op or "<<" not in token.value or token.value == "<<<":
                continue
            # Multiple redirects and compound operators are outside the subset we can follow.
            if self.delimiter is not None or token.value != "<<":
                self.uncertain = True
                return
            self.strip_tabs = code.startswith("-", token.end)
            rest = code[token.end + int(self.strip_tabs) :].lstrip(" \t")
            words = _lex(rest)
            if not words or words[0].op or rest.startswith("#"):
                self.uncertain = True
                return
            word = words[0]
            raw = rest[: word.end]
            if word.end > len(rest) or "$'" in raw or '$"' in raw or "$(" in rest or "`" in raw:
                self.uncertain = True
                return
            self.delimiter = word.value


def _paren_balance(text: str, prose: bool, depth: int = 0, *, in_case: bool = False) -> int | None:
    """Track open shell parentheses across lines (#1357). A plain word followed by an opening
    parenthesis in prose opens nothing. Return None when a closer could belong to a case pattern
    or when the lexer cannot read a possible opener."""
    text = _strip_comment(text)
    tokens = _lex(text)
    if tokens is None and prose:
        neutralized = _neutralize_prose_apostrophes(text)
        if neutralized is not None:
            text = neutralized[0]
            tokens = _lex(text)
    if tokens is None:
        return None
    # A case arm's delimiter cannot close a substitution opened on a previous line.
    pattern_end = _case_pattern_end(tokens, text) if in_case else None
    opened = False
    prev: Tok | None = None
    for index, tok in enumerate(tokens):
        if tok.op:
            for pos, char in enumerate(tok.value):
                if char == "(":
                    after_word = prev is not None and not prev.op and pos == 0
                    dollar = after_word and prev is not None and prev.value.endswith("$") and prev.end == tok.start
                    redirect = pos > 0 and tok.value[pos - 1] in "<>"
                    diff_mark = after_word and prev is not None and prev.value in ("+", "-")
                    if not after_word or dollar or redirect or diff_mark:
                        depth += 1
                        opened = True
                elif char == ")" and depth and index != pattern_end:
                    depth -= 1
        prev = tok
    if opened and any(not t.op and t.value.lower() == "case" for t in tokens):
        return None
    return depth


def _expansion_at_command(
    text: str, depth: int = 0, *, prose: bool = False, case_ok: bool = False, in_hunk: bool = False
) -> bool:
    """True when a command word (the first word of a command, after an operator, or after env/command/exec...) holds a
    shell expansion, an ANSI-C word or a command substitution, so what runs is not what is written. A line the lexer
    cannot read that holds one is unreadable, so True as well. A shell comment is not code. `case_ok` (#1357) is set
    only after a visible `case ... in` with no tracked open parenthesis. Accept plain patterns outside a diff
    and patterns with a change marker on the corresponding side inside a hunk."""
    if depth >= _MAX_CMDSUB_DEPTH:
        return True
    text = _strip_comment(text)
    scan_text = text
    tokens = _lex(text)
    if tokens is None:
        if prose:
            neutralized = _neutralize_prose_apostrophes(text)
            if neutralized is not None:
                cleaned, _ = neutralized
                clean_tokens = _lex(cleaned)
                if clean_tokens is not None:
                    tokens = clean_tokens
                    scan_text = cleaned
        if tokens is None:
            # Unbalanced quotes are unreadable. Retry without quote delimiters so the
            # same command-position scan can conservatively inspect brace lists.
            repaired = text.replace("'", "").replace('"', "")
            tokens = _lex(repaired)
            if tokens is None:
                return _expands(text, prose=prose) or _brace_list(text)
            if _expands(text, prose=prose):
                return True
            scan_text = repaired
    if _backtick_command(text, prose=prose):
        return True
    if depth == 0 and len(scan_text) >= 2 and scan_text[0] in "+-" and scan_text[1] != scan_text[0]:
        rest = scan_text[1:]
        rest_tokens = _lex(rest)
        if rest_tokens is not None:
            if (
                len(rest_tokens) == 1
                and not rest_tokens[0].op
                and _is_assignment_token(rest_tokens[0])
                and not (
                    rest_tokens[0].quoted
                    and "$(" in rest_tokens[0].value
                    and _quoted_cmdsub_expands(rest[rest_tokens[0].start : rest_tokens[0].end], depth)
                )
            ):
                return False
            k = 0
            while (
                k < len(rest_tokens)
                and not rest_tokens[k].op
                and not rest_tokens[k].quoted
                and not rest_tokens[k].mixed
                and rest_tokens[k].value in _COND_PREFIX_WORDS
            ):
                k += 1
            if (
                k < len(rest_tokens)
                and not rest_tokens[k].op
                and not rest_tokens[k].quoted
                and not rest_tokens[k].mixed
                and rest_tokens[k].value == "[["
                and _cond_end(rest_tokens, k, rest, diff_prefixed=True) is not None
            ):
                return _scan_command_tokens(rest_tokens, rest, diff_prefixed=True, depth=depth)
            if case_ok and in_hunk:
                closer = _case_pattern_end(rest_tokens, rest)
                if closer is not None:
                    return _scan_command_tokens(rest_tokens[closer + 1 :], rest, diff_prefixed=True, depth=depth)
    if case_ok and not in_hunk and not scan_text.startswith(("+", "-")):
        closer = _case_pattern_end(tokens, scan_text)
        if closer is not None:
            tokens = tokens[closer + 1 :]
    return _scan_command_tokens(tokens, scan_text, diff_prefixed=False, depth=depth)


_GEMINI_OPTION = re.compile(r"--paid|--approval|--cap(?![\w-])|--max-usd|--job(?![\w-])")
# The brace rule's signal: exact option tokens only, so `--paidly` beside a brace list is not a risk.
_EXACT_OPTION = re.compile(r"(?<![\w-])--(?:paid|approval|cap|max-usd|job)(?![\w-])")
_RISK_OPTION = re.compile(
    r"(?<![\w-])--paid(?![\w-])|(?<![\w-])--approval(?![\w-])|(?<![\w-])--cap(?![\w-])|(?<![\w-])approve(?![\w-])"
)  # exact tokens: --cap-add is not one, and approve is a word of its own


_RISK_FLAG = re.compile(
    r"(?<![\w-])--paid(?![\w-])|(?<![\w-])--approval(?![\w-])|(?<![\w-])--cap(?![\w-])|(?<![\w-])approve(?=\s+-)"
)  # the flags that are unambiguous in prose: `approve` counts only when an option follows it
_BRACE_FRAGMENTS = ("--", "appro", "cap", "paid")


def _brace_list_scan(word: str, *, ignore_compact_dict: bool) -> bool:
    """Single-pass scanner backing `_brace_list` and `_brace_list_prose`."""
    if "{" not in word:
        return False
    # Each frame is [kind, has_sep, has_range, has_space, glued_left, dict_ok, item_state]
    # kind: 0 = ${...}, 1 = {...}; item_state: 0 = expect key, 1 = expect ':', 2 = expect value, 3 = value seen
    frames: list[list[int]] = []
    n = len(word)
    no_close_sq = False
    no_close_dq = False
    i = 0
    while i < n:
        c = word[i]
        if c == "\\":
            if frames and frames[-1][0]:
                frames[-1][5] = 0
            i += 2
            continue
        if c == "'" and not no_close_sq:
            end = word.find("'", i + 1)
            if end == -1:
                no_close_sq = True
                if frames and frames[-1][0]:
                    frames[-1][5] = 0
                i += 1
                continue
            if frames and frames[-1][0]:
                top = frames[-1]
                if top[6] == 0:
                    top[6] = 1
                elif top[6] == 2:
                    top[6] = 3
                else:
                    top[5] = 0
            i = end + 1
            continue
        if c == '"' and not no_close_dq:
            j = i + 1
            has_shell = False
            while j < n:
                d = word[j]
                if d == "\\":
                    j += 2
                    continue
                if d == '"':
                    break
                if d in "$`":
                    has_shell = True
                j += 1
            if j >= n:
                no_close_dq = True
                if frames and frames[-1][0]:
                    frames[-1][5] = 0
                i += 1
                continue
            if frames and frames[-1][0]:
                top = frames[-1]
                if has_shell:
                    top[5] = 0
                elif top[6] == 0:
                    top[6] = 1
                elif top[6] == 2:
                    top[6] = 3
                else:
                    top[5] = 0
            i = j + 1
            continue
        if c in " \t\n\r":
            for idx in range(len(frames) - 1, -1, -1):
                frame = frames[idx]
                if frame[0] == 0 or frame[3]:
                    break
                frame[3] = 1
            i += 1
            continue
        if c == "{":
            if len(frames) >= 64:
                return True
            if i > 0 and word[i - 1] == "$":
                if frames and frames[-1][0]:
                    frames[-1][5] = 0
                frames.append([0, 0, 0, 0, 0, 0, 0])
            else:
                glued_left = 1 if (i > 0 and word[i - 1] not in _DICT_LEFT_OK) else 0
                frames.append([1, 0, 0, 0, glued_left, 0 if glued_left else 1, 0])
            i += 1
            continue
        if c == "}" and frames:
            frame = frames.pop()
            if frame[0]:
                if frame[1] and not frame[3]:
                    if not ignore_compact_dict:
                        return True
                    nxt = word[i + 1] if i + 1 < n else ""
                    nested_dict_close = (
                        nxt == "}" and bool(frames) and frames[-1][0] and frames[-1][5] and frames[-1][6] == 2
                    )
                    glued_right = not (nxt == "" or nxt in _DICT_RIGHT_OK or nested_dict_close)
                    is_dict = bool(frame[5] and frame[6] == 3 and not frame[2] and not frame[4] and not glued_right)
                    if not is_dict:
                        return True
                if frames and frames[-1][0]:
                    parent = frames[-1]
                    if parent[6] == 2 and frame[5] and frame[6] in (0, 3):
                        parent[6] = 3
                    else:
                        parent[5] = 0
            i += 1
            continue
        if frames and frames[-1][0]:
            top = frames[-1]
            if c == ",":
                top[1] = 1
                if top[6] == 3:
                    top[6] = 0
                else:
                    top[5] = 0
            elif c == "." and word[i + 1 : i + 2] == ".":
                top[1] = 1
                top[2] = 1
                top[5] = 0
                i += 2
                continue
            elif c == ":":
                if top[6] == 1:
                    top[6] = 2
                else:
                    top[5] = 0
            elif c in "$`":
                top[5] = 0
            elif top[6] == 0:
                if c.isdigit():
                    while i + 1 < n and word[i + 1].isdigit():
                        i += 1
                    top[6] = 1
                else:
                    top[5] = 0
            elif top[6] == 1:
                top[5] = 0
            elif top[6] in (2, 3):
                if c in _DICT_VALUE_CHARS:
                    top[6] = 3
                else:
                    top[5] = 0
        i += 1
    return False


def _brace_list(word: str) -> bool:
    """Whether the word holds a brace expansion bash would perform (`{a,b}` or `{x..y}`, nested too). A `${...}` is a
    frame of its own, so a comma inside it never makes the braces around it a list and its `}` never closes one.
    Unquoted whitespace inside `{...}` prevents bash brace expansion, so spaced Python dict literals
    (`{"a": 1, "b": 2}`) return False, while unspaced dict-shaped words (`{"a":1,"b":2}`) return True because bash
    brace-expands them into `a:1` and `b:2`. Any unquoted `..` inside `{...}` is treated conservatively (fail-closed)
    as a sequence expression. One linear pass over the text, no string built; more than 64 levels deep fails closed."""
    return _brace_list_scan(word, ignore_compact_dict=False)


def _brace_list_prose(word: str) -> bool:
    """For non-command positions: True when `_brace_list(word)` holds and the expansion is not solely standalone
    compact `key:value` Python/JSON dict literals (whose bash-expanded words all retain `:` and cannot spell a
    protected wrapper command or `--` option)."""
    return _brace_list(word) and _brace_list_scan(word, ignore_compact_dict=True)


def _has_brace_word(norm: str) -> bool:
    """A word on the line that bash may brace-expand: an unquoted brace list, or a partly quoted word that holds a
    real brace list. A whole-quoted string is not expanded by the shell; in non-command position, standalone compact
    `key:value` dict literals are excluded because their expanded tokens retain `:`."""
    text = _strip_comment(norm)
    tokens = _lex(text)
    if tokens is None:
        return "{" in norm and _brace_list(norm)
    cmd_brace = "{" in text and _expansion_at_command(text)
    check = _brace_list if cmd_brace else _brace_list_prose
    return any(
        not t.op
        and "{" in t.value
        and not (t.quoted and not t.mixed)  # a word that is one quoted string is not brace-expanded
        and check(text[t.start : t.end])
        for t in tokens
    )


def _brace_word_risk(low: str) -> bool:
    """For text with no lines (an oversized event): a brace expansion in a word that holds `--`, `appro`, `cap` or
    `paid`, so a risk token could be spelled by it. A word longer than LINE_CAP that holds a brace counts."""
    return any(
        "{" in word and any(f in word for f in _BRACE_FRAGMENTS) and (len(word) > LINE_CAP or _brace_list_prose(word))
        for word in low.split()
    )


def _expansion_past_first_word(norm: str) -> bool:
    """Any expansion after the first word of a command (NAME=value words before it are skipped): a wrapper such as
    `env -u X $BIN ...` hides the real command behind options, so no wrapper is named and none is tracked."""
    text = _strip_comment(norm)
    if _backtick_command(text):
        return True
    tokens = _lex(text)
    if tokens is None:
        return _expands(text)
    seen_command = False
    for t in tokens:
        if t.op:
            seen_command = seen_command and not _breaks(t.value)
        elif not seen_command:
            seen_command = not _ASSIGNMENT_WORD.match(t.value)
        elif _DOLLAR.search(t.value):
            return True
    return False


def _risk_line(norm: str, low: str) -> bool:
    """A Gemini-risk token on a line whose command is made by an expansion: no Gemini word needs to be on the page.
    Nothing is enumerated or built: a brace expansion on the line may spell a token, so it counts as one; an expansion
    anywhere after the first word counts when the line carries an unambiguous flag; a line longer than LINE_CAP is
    judged by the same marks without being read further."""
    code = _strip_comment(norm)
    if "{" in code and _EXACT_OPTION.search(_strip(code).lower()):
        if _brace_list(code) if _expansion_at_command(code) else _brace_list_prose(code):
            return True
        if _SHELL_C.search(low) or re.search(r"(?<![\w-])eval\b", low):
            for t in _lex(code) or ():
                if (
                    t.quoted
                    and "{" in t.value
                    and (_brace_list(t.value) if _expansion_at_command(t.value) else _brace_list_prose(t.value))
                ):
                    return True
    if _GEMINI_WORD.search(_strip_dot_gemini_paths(_strip(code).lower())) and _brace_word_risk(code.lower()):
        return True
    if len(norm) > LINE_CAP:
        return bool(
            (("$" in norm or "`" in norm) and (_RISK_OPTION.search(low) or "{" in norm))
            or ((_RISK_OPTION.search(low) or _brace_word_risk(low)) and _expansion_at_command(norm))
        )
    word = bool(_RISK_OPTION.search(low))
    brace = _has_brace_word(norm)
    if not brace and not _expands(norm):
        return False
    if (word or (brace and (_expands(norm) or _brace_word_risk(low)))) and _expansion_at_command(norm):
        return True
    if (_RISK_FLAG.search(low) or brace) and _expansion_past_first_word(norm):
        return True
    return word and bool(_SHELL_C.search(low) and _DOLLAR.search(norm))


# The adjacency rule (#1059), for the text of an Agent prompt. No context is read (no fence, quote marker, bullet,
# lead-in or prompt matters): a line counts when a word built at run time (an expansion, a brace list, a command
# substitution, a backtick span, a spliced quote) is IMMEDIATELY followed on the same line, past whitespace, quotes and
# the shell separators, by a risk option or a risk action word. A risk word BEFORE the built word does not count.
# Kept as pattern TEXT, not compiled module attributes: it is not a detector of the Gemini surface itself.
_SIMPLE_EXPANSION = r"\$(?:[A-Za-z_]\w*|[0-9@*#?!$-])"
_BRACE_BODY = r"""\{((?:[^{}\s'"\\]|\\[^\n]|'[^']*'|"[^"\\]*(?:\\.[^"\\]*)*")*)\}"""
_WORD_RUN = r"[\w./-]+"
_EXPANSION_CLOSE = {"(": ")", "{": "}", "[": "]", "'": "'"}
_ADJACENT_SEPARATORS = r"[\s|;&()<>`'\"]"
_ADJACENT_BODY = (
    r"(?:--(?:paid|approval|max-usd)(?![\w-])|--(?:cap|job)(?![\w-])"
    r"|(?<![\w-])(?:ask|approve|paid-dryrun|paid)(?![\w-]))"
)
_ADJACENT_RISK = _ADJACENT_SEPARATORS + "*" + _ADJACENT_BODY


_RISK_OPTION_TEXT = r"(?<![\w-])(?:--(?:paid|approval|max-usd)(?![\w-])|--(?:cap|job)(?![\w-]))"
_RISK_ACTION_TEXT = r"(?<![\w-])(?:ask|approve|paid-dryrun|paid)(?![\w-])"
# a `--` word that is itself spliced or built (a quote pair, a backslash, an expansion), so it may spell a risk option
_SPLICED_OPTION_TEXT = r"(?<![\w-])--[^\s]*(?:''|\"\"|\\|\$|`|\{)"
# #1177: a comment terminator or one simple regex atom with a literal end anchor.
# Bound the class body and keep shell expansions and quote splices out of it.
_ANCHORED_REGEX_TEXT = r"--(?:>(?:\\s[*+?]?)?|(?:\.|\[\^?(?:[-A-Za-z0-9_>]|\\[nrt]){1,64}\])[*+?]?)\$[.,;:)\]]*"
# #1335: a bounded CLI-flag ERE pattern whose only `$` is a regex end anchor `|$)` (never `$VAR`, quotes, or braces).
_CLI_FLAG_REGEX_TEXT = (
    r"--[a-zA-Z0-9][a-zA-Z0-9_-]{0,40}"
    r"(?:\((?:[a-zA-Z0-9_=:-]|\[\[:[a-z]{1,12}:\]\]|\|){1,120}(?:\|\$)?\)[*+?]?){1,3}[.,;:)\]]*"
)
# Three more cases, all on one line (#1059): a risk OPTION anywhere after a built word (`$BIN job.md --paid`); a built
# or spliced `--` word after one; and a risk option or action INSIDE a built word (`$(approve)`, `$(which x --paid)`;
# a backtick span counts for an option only, since `ask` in backticks is ordinary prose). A bare risk ACTION after a
# built word counts only when adjacent. Residuals, stated and not read: arithmetic `$((..))` and process substitution
# `<(..)` forms, and a risk word on another physical line than the built word. Everything that names the provider
# (safo, gemini, the broker client, the vendor host, an SDK, the paid config) is still caught by the other rules.


def _built_spans(text: str) -> list[tuple[int, int, int]]:
    """Keep overlapping expansions and splices, using the maximal word for each splice.

    Shorter suffixes at the same splice have the same end and lie in the same shell word,
    so they cannot change adjacency or whether the splice is outside an option.
    """
    spans: list[tuple[int, int, int]] = []
    # Keep every short opener even when quoting or truncation prevents a full match.
    simple = re.compile(_SIMPLE_EXPANSION)
    for dollar in re.finditer(r"\$", text):
        i = dollar.start()
        if text[i + 1 : i + 2] in _EXPANSION_CLOSE:
            spans.append((i, i + 2, 1))
        elif match := simple.match(text, i):
            spans.append((i, match.end(), 0))

    # Save the surrounding quote on entry to a nested expansion. Plain groups
    # consume a closer too, but have no dollar offset to emit.
    stack: list[tuple[str, int | None, str]] = []
    # A bare case pattern can close $(...) early. Keep the precise matches
    # and cover through the last extra ')' once per line, even across $(date).
    outer: int | None = None
    extra_end = 0
    outer_quote = ""
    quote = ""
    i = 0
    while i < len(text):
        char = text[i]
        if char == "\n" and outer is not None:
            if extra_end:
                spans.append((outer, extra_end, 0))
            outer = None
            extra_end = 0
            outer_quote = ""
        if char == "\\" and quote != "'":
            i += 1 if text[i + 1 : i + 2] == "\n" or (not stack and outer_quote == "'") else 2
            continue
        if quote and char == quote:
            quote = ""
        elif not quote and stack and char == stack[-1][0]:
            _, start, quote = stack.pop()
            if start is not None:
                spans.append((start, i + 1, 0))
                if char == ")" and not stack and outer is None:
                    outer = start
        elif stack and stack[-1][0] == "'":
            # ANSI-C strings honor escapes but never start nested expansions.
            i += 1
            continue
        elif char == "$" and quote != "'" and (closer := _EXPANSION_CLOSE.get(text[i + 1 : i + 2])):
            if not quote or closer != "'":
                stack.append((closer, i, quote))
                quote = ""
                i += 1
        elif not quote and stack:
            expected = stack[-1][0]
            if char in "'\"":
                quote = char
            elif _EXPANSION_CLOSE.get(char) == expected:
                stack.append((expected, None, ""))
        elif not stack and outer is not None:
            if char == outer_quote:
                outer_quote = ""
            elif not outer_quote and char in "'\"":
                outer_quote = char
            elif not outer_quote and char == ")":
                extra_end = i + 1
        i += 1
    if outer is not None and extra_end:
        spans.append((outer, extra_end, 0))

    cmd_brace = "{" in text and _expansion_at_command(text)
    check_brace = _brace_list if cmd_brace else _brace_list_prose
    for match in re.finditer(_BRACE_BODY, text):
        if "," in match[1] or ".." in match[1]:
            lo = max(0, match.start() - 1)
            hi = min(len(text), match.end() + 1)
            if check_brace(text[lo:hi]):
                spans.append((match.start(), match.end(), 2))

    # Index each run once, including runs shared by two consecutive splices.
    starts: dict[int, int] = {}
    ends: dict[int, int] = {}
    for run in re.finditer(_WORD_RUN, text):
        starts[run.end()] = run.start()
        ends[run.start()] = run.end()
    for marker in re.finditer(r"""['"\\]""", text):
        i = marker.start()
        if text[i] == "\\":
            if i in starts:
                spans.append((starts[i], ends.get(i + 1, i + 1), 4))
        elif text[i + 1 : i + 2] == text[i]:
            spans.append((starts.get(i, i), ends.get(i + 2, i + 2), 3))
    ticks = [i for i, c in enumerate(text) if c == "`"]
    spans.extend((ticks[i], ticks[i + 1] + 1, -1) for i in range(0, len(ticks) - 1, 2))
    return spans


def _dequoted(text: str) -> str:
    """The text as the shell joins it: empty `${}`, `$''` and `$""` dropped, then every quote and backslash removed, so
    a risk option split by quotes or a backslash (`--pa"i"d`, `--p\\aid`) reads as the option (#1059)."""
    return re.sub(r"['\"\\]", "", re.sub(r"\$\{\}|\$''|\$\"\"", "", text))


# an expansion that can sit inside a word; `$'..'` and `$".."` are handled first, as their literal text
_GLUED_WORDS = rf"\$[{{(]|{_SIMPLE_EXPANSION}|`[^`]*`|{_BRACE_BODY}"
_WILD = "\0"  # stands for whatever a glued expansion may expand to (including nothing)
_BENIGN_RANGE_SPAN = re.compile(r"`([A-Za-z0-9#][A-Za-z0-9_.#]{0,23})`-`([A-Za-z0-9#][A-Za-z0-9_.#]{0,23})`")
_BENIGN_ANCHOR_SPAN = re.compile(r"`([A-Za-z0-9#][A-Za-z0-9_.#-]{0,63})`")
_RANGE_LEFT_OK = frozenset(" \t([:")
_RANGE_RIGHT_OK = frozenset(" \t.,;:!?)]")


def _is_benign_range_token(tok: str) -> bool:
    """True for a short Markdown code-span range endpoint carrying at least one digit (`ASI01`, `F1`, `v1`, `#1`),
    never a risk action, wrapper, or shell runner (#1329)."""
    if not any("0" <= c <= "9" for c in tok):
        return False
    low = tok.lower()
    if low in _ACTION_WORDS or low in _RUNNERS or low == "gemini":
        return False
    return not (_is_safo(tok) or _is_safo_gemini(tok) or _NETWORK_TOOL.fullmatch(low) is not None)


def _is_benign_codespan_anchor(span_text: str) -> bool:
    """True for a single-token Markdown code span (`OWASP_AGENTIC`, `SAFO#1303`) with no spaces, paths, shell
    metacharacters, quotes, or command/wrapper names (#1329)."""
    match = _BENIGN_ANCHOR_SPAN.fullmatch(span_text)
    if match is None:
        return False
    inner = match.group(1)
    low = inner.lower()
    if low in _RUNNERS or low in _ACTION_WORDS or low == "gemini":
        return False
    return not (_is_safo(inner) or _is_safo_gemini(inner) or _NETWORK_TOOL.fullmatch(low) is not None)


def _preceded_by_benign_anchor(text: str, start: int) -> bool:
    """True when `text[:start]` (skipping whitespace and opening prose parens/brackets) ends with a benign
    single-token Markdown code span in the original un-dequoted text."""
    idx = start - 1
    while idx >= 0 and text[idx] in " \t([":
        idx -= 1
    if idx < 0 or text[idx] != "`":
        return False
    open_idx = text.rfind("`", 0, idx)
    if open_idx < 0:
        return False
    if open_idx > 0 and text[open_idx - 1] not in " \t([:-":
        return False
    return _is_benign_codespan_anchor(text[open_idx : idx + 1])


def _collapsed(text: str, *, keep_benign_ranges: bool = False) -> str:
    """The line as the shell may assemble a word from it (#1059): `$'..'` and `$".."` become their literal text, every
    other expansion glued to a word (a letter, digit, underscore or dash directly beside it, quotes skipped) becomes a
    wildcard, then every quote and backslash goes. A standalone expansion is kept as it is."""
    text = re.sub(r"\$'([^']*)'|\$\"([^\"]*)\"", lambda m: m.group(1) or m.group(2) or "", text)

    size = len(text)

    def glue(start: int, end: int) -> str:
        # quotes around the expansion are skipped: `"$BIN" x` stands alone, `a"$X"sk` is glued to its word
        # #1177: walk by offset, never copying the prefix or suffix of the line for each match.
        left = start - 1
        while left >= 0 and text[left] in "'\"\\":
            left -= 1
        right = end
        while right < size and text[right] in "'\"\\":
            # A closing quote followed by a Python/C string escape (`\n`, `\r`, `\t`) at word end is a
            # line/tab separator in embedded code literals (`"$VAR"\n'`), not a shell letter glued to `$VAR`.
            if (
                text[right] == "\\"
                and right > end
                and text[right - 1] in "'\""
                and right + 1 < size
                and text[right + 1] in "nrt"
                and (right + 2 >= size or not (text[right + 2].isalnum() or text[right + 2] in "_-"))
            ):
                right = size
                break
            right += 1
        before = text[left] if left >= 0 else ""
        after = text[right] if right < size else ""
        if any(c and (c.isalnum() or c in "_-") for c in (before, after)):
            return _WILD
        return text[start:end]

    # Preserve the first-closer behavior. Successful searches consume their
    # entire match, and beyond the last closer we never search the suffix.
    last = {c: text.rfind(c) for c in ")}"}
    words = re.compile(_GLUED_WORDS)
    parts: list[str] = []
    pos = 0
    while match := words.search(text, pos):
        start, end = match.span()
        parts.append(text[pos:start])
        if keep_benign_ranges and text[start] == "`":
            range_match = _BENIGN_RANGE_SPAN.match(text, start)
            if (
                range_match is not None
                and (start == 0 or text[start - 1] in _RANGE_LEFT_OK)
                and (range_match.end() == size or text[range_match.end()] in _RANGE_RIGHT_OK)
                and _is_benign_range_token(range_match.group(1))
                and _is_benign_range_token(range_match.group(2))
                and _preceded_by_benign_anchor(text, start)
            ):
                parts.append(text[start : range_match.end()])
                pos = range_match.end()
                continue
        if text.startswith(("$(", "${"), start):
            closer = _EXPANSION_CLOSE[text[start + 1]]
            if last[closer] < end:
                parts.append(text[start:end])
                pos = end
                continue
            end = text.index(closer, end) + 1
        elif text[start] == "{" and "," not in match[1] and ".." not in match[1]:
            parts.append("{")
            pos = start + 1  # still inspect expansions inside a non-list
            continue
        parts.append(glue(start, end))
        pos = end
    parts.append(text[pos:])
    return _dequoted("".join(parts))


_ACTION_WORDS = ("ask", "approve", "paid", "paid-dryrun")
_ACTION_WORD_RUN = r"[\w\0-]+"


def _separator_ends(text: str) -> list[int]:
    """For each offset, where the run of separators starting there ends (the offset itself when none), in one pass."""
    ends = list(range(len(text) + 1))
    for run in re.finditer(_ADJACENT_SEPARATORS + "+", text):
        ends[run.start() : run.end()] = [run.end()] * (run.end() - run.start())
    return ends


def _action_at(text: str, pos: int) -> bool:
    """Whether a risk action word, or a word that may expand to one (its wildcards read as any letters), starts at
    offset `pos`."""
    token = re.compile(_ACTION_WORD_RUN).match(text, pos)
    if token is None:
        return False
    # adjacent wildcards match the same words as one, so merge them (keeps the shape small and the match fast)
    parts = re.sub(_WILD + "+", _WILD, token.group(0)).split(_WILD)
    if sum(len(part) for part in parts) > 12:
        return False
    shape = re.compile("[A-Za-z-]*".join(re.escape(part) for part in parts), re.IGNORECASE)
    return any(shape.fullmatch(word) for word in _ACTION_WORDS)


def _action_after(text: str, end: int) -> bool:
    """Whether a risk action word, or a word that may expand to one (its wildcards read as any letters), directly
    follows offset `end`, past whitespace, quotes and the shell separators."""
    return _action_at(text, _separator_ends(text)[end])


def _codespan_body_safe(text: str) -> bool:
    """True when a Markdown code-span body holds no shell wild/expansion/escape/splice markers."""
    if any(ch in SHELL_WILD for ch in text) or "\\" in text or "''" in text or '""' in text:
        return False
    return not ("--" in text and ("'" in text or '"' in text))


def _unwrap_slash_codespan_option(norm: str, start: int, text: str) -> str | None:
    """When `text` (`--...`) begins inside an opened Markdown code span and is slash-joined to one or more
    benign Markdown code spans (`--help`/`-h`, `-c`/`--ext-diff`/`--output`, `foo --bar`/`baz --qux`), return
    only the leading option token (`--help`). Fail closed (return None) if the opening span prefix, head,
    any slash-joined span, or trailing suffix holds shell wildcards, expansions, escapes, splices, unclosed
    ticks, or non-punctuation characters."""
    open_idx = norm.rfind("`", 0, start)
    if open_idx < 0:
        return None
    span_prefix = norm[open_idx + 1 : start]
    if not _codespan_body_safe(span_prefix):
        return None
    tick = text.find("`")
    if tick < 2:
        return None
    head = text[:tick]
    if not head.startswith("--") or not _codespan_body_safe(head):
        return None
    pos = start + tick + 1
    seen = 0
    while norm.startswith("/`", pos):
        close_idx = norm.find("`", pos + 2)
        if close_idx < 0:
            return None
        inner = norm[pos + 2 : close_idx]
        if not inner or not _codespan_body_safe(inner):
            return None
        seen += 1
        pos = close_idx + 1
    if seen == 0:
        return None
    while pos < len(norm) and not norm[pos].isspace():
        if norm[pos] not in ".,;:!?)]":
            return None
        pos += 1
    return head


_LONE_DOC_OPTION_SPAN = re.compile(r"`--(?:cap|job)`", re.IGNORECASE)
_HARD_RISK_OPTION_TEXT = re.compile(r"(?<![\w-])--(?:paid|approval|max-usd)(?![\w-])", re.IGNORECASE)
_LITERAL_VALUE_OPT = re.compile(r"^--([a-zA-Z0-9][a-zA-Z0-9_-]{0,40})=(.*)$")
_PROSE_BEFORE_SPAN = re.compile(r"^[ \t]*(?:[-*+][ \t]+)?[A-Z][a-z]{1,20}[ \t]+$")
_PROSE_AFTER_ACTION = re.compile(r"^[ \t]+[a-z]{2,}(?:[ \t]+[A-Za-z0-9_.'-]+)*[.,;:!?]*[ \t]*$")


def _is_benign_prose_backtick_action(text: str, start: int, end: int, pos: int, *, balanced_ticks: bool) -> bool:
    """True when a balanced non-runner Markdown code span mid-sentence is followed by a bare English action word
    (`ask`/`approve`/`paid`) and continuing lowercase English prose (e.g., ``Does `safo-eval diff` approve changes?``),
    never a shell runner (`which`, `echo`, `safo`) or `--` option (#1339)."""
    if not balanced_ticks or text.startswith("--", pos):
        return False
    sep = text[end:pos]
    if not sep or any(c not in " \t" for c in sep):
        return False
    if not _PROSE_BEFORE_SPAN.match(text[:start]):
        return False
    inner = text[start + 1 : end - 1].strip()
    if not inner or not _codespan_body_safe(inner) or any(ch in inner for ch in ";&|()<>'\""):
        return False
    first = inner.split()[0].lower()
    if "/" in first or first in _RUNNERS or first in _BACKTICK_PRINTERS or _is_safo(first) or _is_safo_gemini(first):
        return False
    if first == "gemini":
        return False
    action_end = pos
    while action_end < len(text) and (text[action_end].isalpha() or text[action_end] == "-"):
        action_end += 1
    return _PROSE_AFTER_ACTION.fullmatch(text[action_end:]) is not None


def _all_options_are_lone_doc_spans(norm: str, spans: list[tuple[int, int, int]]) -> bool:
    """True when every risk option on a backtick-only line is a standalone lone `` `--cap` `` or `` `--job` ``
    documentation code span, with balanced unescaped ticks, zero `--paid`/`--approval`/`--max-usd`, and zero shell
    runners inside any code span (#1339)."""
    if not spans or any(kind != -1 for _, _, kind in spans):
        return False
    if "\\`" in norm or norm.count("`") % 2 != 0:
        return False
    if _HARD_RISK_OPTION_TEXT.search(norm) or _HARD_RISK_OPTION_TEXT.search(_dequoted(norm)):
        return False
    for s, e, _ in spans:
        inner = norm[s + 1 : e - 1].strip()
        if not inner or not _codespan_body_safe(inner):
            return False
        first = inner.split()[0].lower()
        if first in _RUNNERS or first in _BACKTICK_PRINTERS or _is_safo(first) or _is_safo_gemini(first):
            return False
    masked = _LONE_DOC_OPTION_SPAN.sub("DOCOPT", norm)
    risk_re = re.compile(_RISK_OPTION_TEXT, re.IGNORECASE)
    return not (risk_re.search(masked) or risk_re.search(_dequoted(masked)))


def _adjacent_length(norm: str) -> int:
    """The length of a built word that makes the line a risk line, or 0 (#1059). Judged from the line alone, so a quote
    marker, a list bullet, a fence or a lead-in cannot hide it. Only a length is returned, never any text."""
    spans = sorted(set(_built_spans(norm)))
    if not spans:
        return 0
    flags = re.IGNORECASE
    body = re.compile(_ADJACENT_BODY, flags)
    risk_option = re.compile(_RISK_OPTION_TEXT, flags)
    action = re.compile(_RISK_ACTION_TEXT, flags)
    has_escaped_tick = "\\`" in norm
    total_ticks = norm.count("`")
    balanced_ticks = not has_escaped_tick and total_ticks % 2 == 0
    doc_only_options = _all_options_are_lone_doc_spans(norm, spans)

    def option(text: str) -> bool:
        """A risk option in the text as written or with every quote and backslash removed (`--pa"i"d` is `--paid`)."""
        return bool(risk_option.search(text) or risk_option.search(_dequoted(text)))

    # #1177: a separator run is skipped once per offset and each end is judged once. Among the spans that share an
    # end and a kind of check, the first in order (the earliest start) holds every later one as a suffix, so it
    # matches whenever any of them would; the later ones are never sliced or searched again.
    def adjacent_at(text: str) -> Callable[[int, int, bool], bool]:
        sep_ends = _separator_ends(text)
        seen: dict[int, bool] = {}

        def adjacent(start: int, end: int, backtick: bool = False) -> bool:
            pos = sep_ends[end]
            if pos not in seen:
                seen[pos] = body.match(text, pos) is not None
            if not seen[pos]:
                return False
            if backtick:
                sep = text[end:pos]
                # A Markdown code span followed by a parenthetical prose aside (`foo` (approve ...)) cannot
                # invoke a shell command (`(` after a word without `;|&` is a bash syntax error); `--` options
                # stay caught below.
                if "(" in sep and not any(c in sep for c in ";|&") and not text.startswith("--", pos):
                    return False
                if _is_benign_prose_backtick_action(text, start, end, pos, balanced_ticks=balanced_ticks):
                    return False
            return True

        return adjacent

    adjacent = adjacent_at(norm)
    # In start order, a previously searched outer span covers every nested
    # search of the same kind. Still check adjacency at each distinct end.
    searched_until = {False: 0, True: 0}
    for start, end, kind in spans:
        if adjacent(start, end, kind == -1):
            return max(1, end - start)
        if kind == -1 or norm.startswith(("$(", "${", "$[", "$'", "{"), start):
            options_only = kind == -1
            if end <= searched_until[options_only]:
                continue
            searched_until[options_only] = end
            inner = norm[start:end]
            if kind == -1 and doc_only_options and _LONE_DOC_OPTION_SPAN.fullmatch(inner):
                continue
            if option(inner) or (kind != -1 and action.search(inner)):
                return max(1, end - start)
    # the same adjacency on the dequoted line, for an action split by quotes (`$BIN as"k"`); adjacency only
    plain = _dequoted(norm)
    if plain != norm:
        adjacent_plain = adjacent_at(plain)
        for start, end, kind in sorted(set(_built_spans(plain))):
            if adjacent_plain(start, end, kind == -1):
                return max(1, end - start)
    # an action word that expansions glued inside it build (`a$'s'k`, `a${E}sk`, `as$X`): the collapsed view, adjacency
    collapsed = _collapsed(norm)
    if collapsed != plain:
        sep_ends = _separator_ends(collapsed)
        actions: dict[int, bool] = {}
        benign_tick_hit = False
        for start, end, kind in sorted(set(_built_spans(collapsed))):
            pos = sep_ends[end]
            if pos not in actions:
                actions[pos] = _action_at(collapsed, pos)
            if actions[pos]:
                if (
                    kind == -1
                    and not has_escaped_tick
                    and total_ticks % 2 == 0
                    and _is_benign_codespan_anchor(collapsed[start:end])
                ):
                    benign_tick_hit = True
                    continue
                return max(1, end - start)
        if benign_tick_hit:
            collapsed_prose = _collapsed(norm, keep_benign_ranges=True)
            sep_ends_prose = _separator_ends(collapsed_prose)
            actions_prose: dict[int, bool] = {}
            for start, end, _ in sorted(set(_built_spans(collapsed_prose))):
                pos = sep_ends_prose[end]
                if pos not in actions_prose:
                    actions_prose[pos] = _action_at(collapsed_prose, pos)
                if actions_prose[pos]:
                    return max(1, end - start)
    # order-free: a risk option anywhere on the line, before or after a built word (`set -- --paid; "$BIN" "$@"`)
    start, end, _ = min(spans, key=lambda span: span[1])
    if not doc_only_options and option(norm):
        return max(1, end - start)
    # a built or spliced `--` word is a possible option, but only beside a built word that is not that word itself
    bold_label = (
        re.match(r"\s*(?:[-*+] )?\*\*`", norm)
        if total_ticks % 2 == 0 and all(kind == -1 for _, _, kind in spans)
        else None
    )
    ticks_before = 0
    cursor = 0
    for word in re.finditer(r"(?<![\w-])--\S*", norm):
        text = word.group(0)
        ticks_before += norm.count("`", cursor, word.start())
        cursor = word.start()
        # #1115: a single trailing backtick that closes a code span opened earlier on the line (`agy --help`) is
        # Markdown, not a splice; a backtick anywhere else in the word still counts. An escaped backtick opens no span.
        # Fail closed: any backslash right before any backtick on the line (escaped or an escaped backslash) keeps it.
        opened = not has_escaped_tick and ticks_before % 2 == 1
        # Sentence punctuation or closing brackets may follow the closing backtick (`agy --help`, (`--root`)).
        # Guard against real subshell command substitution (`$BIN --pa`) by refusing closing )/] when the span
        # before the option contains shell expansion/wild characters.
        # A bold Markdown label (at line start or mid-line balanced **`--flag`**) may end with a code span.
        if opened and total_ticks % 2 == 0 and all(kind == -1 for _, _, kind in spans):
            open_idx = norm.rfind("`", 0, word.start())
            if (
                bold_label
                and "**" not in norm[bold_label.end() : word.start()]
                and re.fullmatch(r"--[a-zA-Z0-9-]+`:?\*\*", text)
                and _codespan_body_safe(norm[open_idx + 1 : word.start()])
            ):
                text = text[:-2]
            elif (
                open_idx >= 2
                and norm[open_idx - 2 : open_idx] == "**"
                and re.fullmatch(r"--[a-zA-Z0-9-]+`:?\*\*[.,;:!?)\]]*", text)
                and _codespan_body_safe(norm[open_idx + 1 : word.start()])
            ):
                text = text[: text.index("`") + 1]
        closing = re.fullmatch(r"(--[^`]*)`([.,;:!?)\]]*)", text)
        if closing is None and opened and total_ticks % 2 == 0 and all(kind == -1 for _, _, kind in spans):
            # A semicolon can separate a closed span from a numeric prose result with no space.
            # Restrict to lines with no shell expansion/brace/splice spans and require a command word before `--`.
            result_closing = re.fullmatch(r"(--[^`]*)`(;[0-9]+[A-Za-z]*[.,;:!?)\]]*)", text)
            if result_closing is not None:
                open_idx = norm.rfind("`", 0, word.start())
                span_prefix = norm[open_idx + 1 : word.start()]
                if span_prefix.strip() and _codespan_body_safe(span_prefix + result_closing.group(1)):
                    closing = result_closing
        if closing and opened:
            open_idx = norm.rfind("`", 0, word.start())
            span_prefix = norm[open_idx + 1 : word.start()] if open_idx >= 0 else ""
            has_bracket = ")" in closing.group(2) or "]" in closing.group(2)
            if not (has_bracket and any(ch in SHELL_WILD for ch in span_prefix)):
                text = closing.group(1)
        elif opened and total_ticks % 2 == 0 and "`/`" in text:
            unwrapped = _unwrap_slash_codespan_option(norm, word.start(), text)
            if unwrapped is not None:
                text = unwrapped
        if re.fullmatch(_ANCHORED_REGEX_TEXT, text) or re.fullmatch(_CLI_FLAG_REGEX_TEXT, text):
            continue
        # Plain non-risk `--flag=<val>` where the option name itself is literal and `<val>` has no shell expansions,
        # quote splices, escapes, or bash brace lists (e.g., `--format="{id}"`) cannot spell a risk option (#1339).
        val_opt = _LITERAL_VALUE_OPT.fullmatch(text)
        if val_opt is not None:
            flag_name = val_opt.group(1).lower()
            flag_val = val_opt.group(2)
            if (
                flag_name not in ("paid", "approval", "cap", "max-usd", "job")
                and not any(tok in flag_val for tok in ("$", "`", "\\", "''", '""'))
                and not _brace_list(flag_val)
            ):
                continue
        if not re.search(_SPLICED_OPTION_TEXT, text):
            continue
        for s, e, _ in spans:
            if e <= word.start() or s >= word.end():
                return max(1, e - s)
    return 0


_SURFACE_WORDS = ("gemini", "safo", "genai", "generativelanguage", "googleapis", "google", "prd_paid")
_LITERAL_VALUE = re.compile(r"[A-Za-z0-9_.:+,@%-]*(?=\s|$)")  # no slash: a path could end in a surface word
_WHOLE_REFERENCE = re.compile(r"\$[A-Za-z_]\w*")
_DECLARE_OPTION = re.compile(
    r"\s+((?:[-+][A-Za-z]+\s+)*)([A-Za-z_]\w*)(?=[=\s]|$)"
)  # what must follow a declaring word: options, then a name; anything else is not parsed, so nothing is resolved
_PROSE_STARTERS = frozenset(  # English sentence starters only; no word here names a program
    {"the", "this", "that", "these", "those", "note", "notes", "fix", "describe", "document", "explain", "update"}
    | {"add", "remove", "check", "review", "when", "any", "all", "each", "every", "there"}
    | {"here", "what", "why", "how", "our", "we", "please", "also", "after", "before", "keep", "never", "always"}
    | {"only", "it", "its"}
)
_ALIAS_WORD = re.compile(r"(?<![\w-])alias(?![\w-])")
_DECLARE_WORD = re.compile(r"(?<![\w-])(?:declare|local|typeset|export|readonly)(?![\w-])")
_PIECES = re.compile(r"[^a-z0-9_]+")
_STOPWORDS = frozenset(
    {"the", "a", "an", "is", "are", "to", "of", "in", "for", "that", "this", "it", "as", "by", "with", "or", "and"}
    | {"from", "when", "not", "be", "on", "at", "if", "so", "no", "any", "all", "then", "than"}
)
_PLAIN_REFERENCE = re.compile(r"\$[A-Za-z_]\w*")
_LIST_MARKER = re.compile(r"[-*+]|\d{1,3}[.)]")
_RUNNERS = frozenset(
    {"safo", "gemini", "python", "python3", "node", "nodejs", "npx", "uvx", "uv", "pipx", "bash", "sh", "zsh", "dash"}
    | {"ksh", "env", "sudo", "command", "exec", "nohup", "time", "xargs", "eval", "curl", "wget", "go", "deno", "bun"}
    | {"ruby", "perl", "php", "npm", "pnpm", "yarn", "source", "alias", "export", "declare", "local", "readonly"}
    | {"echo", "printf", "cat", "tee", "sed", "awk", "find", "flock", "ssh", "su", "doas", "watch", "parallel", "make"}
    | {"nice", "timeout", "stdbuf", "setsid", "ionice", "chroot", "taskset", "strace", "git", "gh", "docker", "podman"}
    | {"builtin", "do", "then", "else", "elif", "if", "while", "until", "csh", "tcsh", "fish", "pwsh", "lua"}
)


# Bound the decimal fields before conversion. Omitted counts mean one, explicit zeros stay zero.
_HUNK_HEADER = re.compile(r"^@@ -[0-9]{1,20}(?:,([0-9]{1,20}))? \+[0-9]{1,20}(?:,([0-9]{1,20}))? @@(?:[ \t]|$)")
_RISK_VALUE_WORDS = ("ask", "approve", "paid")


def _benign_variables(stripped: list[str]) -> set[str]:
    """The assigned names whose every value in the brief is a plain literal that cannot be a piece of the Gemini
    surface (#1010): no quote, escape or expansion in any value, and no value that is, or holds, a fragment of
    gemini, safo, the vendor host, an SDK, the paid config, or a risky action word (a value that is a substring of one
    could be joined into it). A name set by printf -v, a loop, read, an array or a quoted or expanded value is never
    in the set. A strong surface fragment (>= 4 chars or full surface word) in any value empties the set for all names;
    a short (1-3 char) fragment taints only the specific variable holding it so unrelated numeric/plain variables like
    `count=3` are not wiped by `flag="-s"` (#1339). A name not in the set is unresolved."""
    bad: set[str] = set()
    names: set[str] = set()
    for text in stripped:
        if _HUNK_HEADER.match(text):
            continue
        for pattern in (_PRINTF_NAME, _LOOP_NAME, _READ_NAME):
            bad.update(m.group(1) for m in pattern.finditer(text))
        norm = re.sub(r"[\\'\"]", "", text)
        if _DECLARE_WORD.search(norm) and (norm != text or "$" in text):
            return set()  # a declaring word spelled with a quote, an escape or an expansion: nothing is resolved
        for word in _DECLARE_WORD.finditer(norm):
            parsed = _DECLARE_OPTION.match(norm, word.end())
            if parsed is None or "n" in parsed.group(1):
                return set()  # a form not fully parsed, or any nameref option: nothing is resolved
            bad.add(parsed.group(2))
        for m in _ASSIGNED.finditer(text):
            var_name = m.group(1)
            names.add(var_name)
            if _LITERAL_VALUE.match(text, m.end()) is None:
                bad.add(var_name)
            rest = text[m.end() :].split(None, 1)
            raw = rest[0].lower() if rest else ""  # quoted or not, every value is checked for surface fragments
            pieces = [piece for piece in (raw, *_PIECES.split(raw)) if piece]
            for value in pieces:
                if any(word in value or (len(value) >= 4 and value in word) for word in _SURFACE_WORDS):
                    return set()
                if any(value in word for word in _SURFACE_WORDS) or any(
                    value in word or word in value for word in _RISK_VALUE_WORDS
                ):
                    bad.add(var_name)
    return names - bad


def _plain_references(text: str) -> list[str] | None:
    """The names of the variables the line expands, when every expansion in it is a plain `$name` (no braces, no
    substitution, no backtick, no special parameter); None otherwise."""
    if "`" in text or text.count("$") != len(_PLAIN_REFERENCE.findall(text)):
        return None
    if any("$" in word and _WHOLE_REFERENCE.fullmatch(word) is None for word in text.split()):
        return None  # an expansion glued to other text is not the whole word: nothing resolves it
    return [m.group(0)[1:] for m in _PLAIN_REFERENCE.finditer(text)]


def _is_prose(words: list[Tok], callables: frozenset[str]) -> bool:
    """True when the words read as a sentence about Gemini and not a command that runs it (#1010). Fail closed, by an
    allowlist of English: after list markers and assignments the first word must be capitalized and one of the
    sentence-starting words in _PROSE_STARTERS (a trailing colon or comma allowed), with no quote, expansion or
    escape; a word that is not on the list is a command candidate, whatever it is. There are at least four words, one
    an English function word, a lower-case first word never qualifies, and no word is the wrapper. Any doubt is False,
    which keeps the line a candidate command."""
    items = [t for t in words if not t.op]
    while items and (_LIST_MARKER.fullmatch(items[0].value) or _ASSIGNMENT_WORD.match(items[0].value)):
        items = items[1:]
    if len(items) < 4 or any(_is_safo(t.value) or _is_safo_gemini(t.value) for t in items):
        return False
    first = items[0]
    word = first.value.rstrip(":,")
    if word.lower() in callables:
        return False  # the brief defines this word as a function or an alias: it is a command, whatever it looks like
    if first.quoted or "$" in first.value or "`" in first.value or _has_concealing_escape(first.value.lower()):
        return False
    if re.fullmatch(r"[A-Z][a-z]+", word) is None or word.lower() not in _PROSE_STARTERS:
        return False
    if word.lower() in _RUNNERS or _NETWORK_TOOL.fullmatch(word.lower()) is not None:
        return False  # a second, independent gate: a program or wrapper name never starts prose
    return any(t.value.lower().strip(".,:;!?") in _STOPWORDS for t in items)


def _defined_callables(stripped: list[str]) -> frozenset[str]:
    """Every word the brief defines as a function (`name()` or `function name`) or an alias, lower-cased (#1010). Each
    line with an `alias` word is lexed: every operand after it (past `--` and option tokens) names an alias, taken
    before any `=` with quotes removed, so one command can define several. An `alias` word in a line the lexer cannot
    read, or one with a quote or escape inside the word, fails closed: every prose starter counts as defined."""
    found: set[str] = set()
    for text in stripped:
        found.update(re.sub(r"\(\)|function|\s", "", m.group(0)).lower() for m in _FUNCTION.finditer(text))
        if not _ALIAS_WORD.search(re.sub(r"[\\'\"]", "", text)):
            continue
        scan_text = text
        tokens = _lex(scan_text)
        if tokens is None:
            neutralized = _neutralize_prose_apostrophes(scan_text)
            if neutralized is not None:
                cleaned, _ = neutralized
                clean_tokens = _lex(cleaned)
                if clean_tokens is not None:
                    scan_text = cleaned
                    tokens = clean_tokens
        if tokens is None:
            return frozenset(found | _PROSE_STARTERS)
        in_alias = False
        at_start = True
        skip = False  # the word after a redirection operator is its target, not a command word
        for index, t in enumerate(tokens):
            if t.op:
                in_alias = False
                if _breaks(t.value):
                    at_start = True
                elif "<" in t.value or ">" in t.value:
                    skip = True  # a redirection keeps the command-start position; `(` and `)` keep it too
                continue
            if skip:
                skip = False
                continue
            raw = scan_text[t.start : t.end]
            if t.mixed and re.sub(r"[\\'\"]", "", raw).lower() == "alias":
                return frozenset(found | _PROSE_STARTERS)  # an alias word spelled with a quote or escape
            if _core(t.value) == "alias" and not t.mixed:
                if at_start:
                    in_alias, at_start = True, False
                    continue
                tail = []
                for u in tokens[index + 1 :]:
                    if u.op:
                        break
                    tail.append(u.value)
                if any("=" in word for word in tail):
                    return frozenset(found | _PROSE_STARTERS)  # an alias definition not at a recognized start
                continue
            if in_alias:
                if not t.value.startswith("-"):
                    found.add(t.value.partition("=")[0].strip().lower())
                continue
            keeps = t.value in _PREFIX_WORDS or _ASSIGNMENT_WORD.match(t.value) is not None or t.value.startswith("-")
            at_start = at_start and keeps
    return frozenset(found)


def _runs_defined_callable(text: str, callables: frozenset[str]) -> bool:
    """True when a command word of the line (the first word of a command, past assignments) is a function or alias the
    brief defines, compared case-insensitively. A line the lexer cannot read counts as running one (fail closed)."""
    tokens = _lex(text)
    if tokens is None:
        return True
    at_start = True
    for t in tokens:
        if t.op:
            at_start = _breaks(t.value)
        elif at_start and not _ASSIGNMENT_WORD.match(t.value):
            if _core(t.value) in callables:
                return True
            at_start = False
    return False


def _prose_line(text: str, low: str, callables: frozenset[str]) -> bool:
    """A whole line that is prose about Gemini: readable, no Gemini option, and `_is_prose` (#1010)."""
    tokens = _lex(text)
    return tokens is not None and not _GEMINI_OPTION.search(low) and _is_prose(tokens, callables)


def _gemini_expansion(text: str, low: str, names: set[str], callables: frozenset[str]) -> bool:
    """A command segment that holds the word `gemini` (or the vendor host, an SDK or the paid config) and, in that same
    segment, a variable the brief assigns or any other expansion. A segment ends at `; | & ( ) < >`, so an expansion in
    another command is not counted, however near. When the lexer cannot read the line, the whole line is the segment."""
    marker = bool(PAID_CONFIG.search(low) or VENDOR_HOST in low or SDK.search(low))
    tokens = _lex(text)
    if tokens is None:
        return (
            marker or bool(re.search(r"(?<![\w/.-])gemini(?![\w/.-])|\bsafo-gemini\b", _strip_dot_gemini_paths(low)))
        ) and (_expands(text) or any(m.group(1) in names for m in _REFERENCE.finditer(text)))
    segments: dict[int, list[Tok]] = {}
    segment = 0
    for t in tokens:
        if t.op:
            if _breaks(t.value):
                segment += 1
            continue
        segments.setdefault(segment, []).append(t)
    for words in segments.values():
        cmd_base = _core(words[0].value).rsplit("/", 1)[-1] if words else ""
        has_trailing = [False] * len(words)
        seen_act = False
        for idx in range(len(words) - 1, -1, -1):
            has_trailing[idx] = seen_act
            wval = words[idx].value
            if _core(wval) in ACTIONS or wval.startswith(("-", "$", "`")) or _GEMINI_OPTION.search(wval.lower()):
                seen_act = True
        has_gemini_word = cmd_base == ".gemini"
        seen_bad = False
        for idx, t in enumerate(words):
            if not has_gemini_word:
                if _is_safo_gemini(t.value):
                    has_gemini_word = True
                elif _core(t.value).rsplit("/", 1)[-1] == "gemini":
                    fam_idx = idx + 1
                    has_gen = False
                    if (
                        fam_idx < len(words)
                        and not words[fam_idx].quoted
                        and not words[fam_idx].mixed
                        and words[fam_idx].value == "4"
                    ):
                        fam_idx += 1
                        has_gen = True
                    is_agy_label = (
                        idx > 0
                        and not seen_bad
                        and not has_trailing[idx]
                        and not t.quoted
                        and not t.mixed
                        and _core(t.value) == "gemini"
                        and fam_idx < len(words)
                        and not words[fam_idx].quoted
                        and not words[fam_idx].mixed
                        and _core(words[fam_idx].value) in _AGY_GEMINI_FAMILY
                        and not (has_gen and _core(words[fam_idx].value) == "ultra")
                        and _core(words[idx - 1].value) in _AGY_LABEL_LEADIN_WORDS
                    )
                    if is_agy_label:
                        nxt = fam_idx + 1
                        if nxt < len(words) and _core(words[nxt].value) in _AGY_GEMINI_EFFORT:
                            nxt += 1
                        if nxt < len(words) and words[nxt].value.startswith("-"):
                            is_agy_label = False
                    if not is_agy_label:
                        has_gemini_word = True
            if _is_safo(t.value) or _core(t.value).rsplit("/", 1)[-1] in _SHELL_PREFIX_WORDS or "=" in t.value:
                seen_bad = True
        if not (marker or has_gemini_word):
            continue
        if not marker and _is_prose(words, callables):
            continue  # #1010: a sentence that names Gemini is not a command that runs it
        for t in words:
            if _DOLLAR.search(t.value) or any(m.group(1) in names for m in _REFERENCE.finditer(t.value)):
                return True
    return marker and _expands(text)


def _prose_action_sentence(text: str, low: str, callables: frozenset[str]) -> bool:
    """True when `text` is an English prose sentence (capitalized alphabetic first word + English stopword, >= 4
    words, no shell operators, no `--` Gemini options, no `safo`/`gemini` command word, and first word not a runner or
    defined callable), including imperative English prose like `Ask the owner before changing $mode.` (#1339)."""
    if _GEMINI_OPTION.search(low) or _has_safo_wrapper_word(low) or _has_gemini_word(low):
        return False
    tokens = _lex(text)
    if tokens is None or any(t.op for t in tokens):
        return False
    items = [t for t in tokens if not t.op]
    while items and _LIST_MARKER.fullmatch(items[0].value):
        items = items[1:]
    if len(items) < 4:
        return False
    first = items[0]
    word = first.value.rstrip(":,")
    if first.quoted or "$" in first.value or "`" in first.value or _has_concealing_escape(first.value.lower()):
        return False
    if re.fullmatch(r"[A-Z][a-z]+", word) is None:
        return False
    low_word = word.lower()
    if low_word in callables or low_word in _RUNNERS or _NETWORK_TOOL.fullmatch(low_word) is not None:
        return False
    return any(t.value.lower().strip(".,:;!?") in _STOPWORDS for t in items)


def _flows(lines: list[str], tick: Callable[[], None], prose: bool = False) -> list[Construct]:
    """The constructs that hide where a command comes from. Time is checked once per line; nothing is expanded.
    `prose` is True only for the text of an Agent prompt (#1059). The one line rule that needs no Gemini word on the
    page is then the adjacency rule (`_adjacent_length`): a word built at run time immediately followed by a risk
    option or action, on any line, whatever surrounds it. A `$HOME`, a backtick or a regex inside a sentence is not
    that. Every rule that names the provider, the broker client, the paid config, the vendor host or the SDK applies
    as before."""
    found: list[Construct] = []
    stripped: list[str] = []
    names: set[str] = set()
    unread: set[int] = set()  # 1-based numbers of the lines skipped for length; each may have left a `(` open
    for line in lines:
        tick()
        if prose and len(line) > LINE_CAP:
            stripped.append("")  # Preserve line numbers until _findings reports the cap.
            unread.add(len(stripped))
            continue
        text = _strip_comment(line)
        stripped.append(text)
        if _HUNK_HEADER.match(text):
            continue
        for pattern in (_ASSIGNED, _PRINTF_NAME, _LOOP_NAME, _READ_NAME):
            names.update(m.group(1) for m in pattern.finditer(text))
    if len(names) > MAX_VARIABLES:
        return [("more variables than can be followed", 1, "always")]
    benign = _benign_variables(stripped)
    callables = _defined_callables(stripped)
    # Plain shell lines update both sides. Only a hunk gives a leading + or - its diff meaning.
    old, new = _CaseSide(), _CaseSide()
    old_left = new_left = 0
    for number, text in enumerate(stripped, 1):
        line = lines[number - 1]
        case_ok = False
        in_hunk = False  # Describes this line, including the last line of a hunk.
        if number in unread:
            if old_left or new_left:
                old, new = old.boundary(), new.boundary()
                old_left = new_left = 0
            old.paren_uncertain = new.paren_uncertain = True
        elif line.lstrip().startswith(("```", "~~~")) or line.startswith(("diff --git ", "@@")):
            old, new = old.boundary(), new.boundary()
            header = _HUNK_HEADER.match(line)
            old_left, new_left = (int(header[1] or 1), int(header[2] or 1)) if header else (0, 0)
        else:
            if old_left or new_left:
                if line == r"\ No newline at end of file":
                    continue
                takes_old = line.startswith(("-", " "))
                takes_new = line.startswith(("+", " "))
                if (takes_old or takes_new) and old_left >= takes_old and new_left >= takes_new:
                    in_hunk = True
                    old_left -= takes_old
                    new_left -= takes_new
                    old_ok = not takes_old or old.advance(line[1:], prose=prose)
                    new_ok = not takes_new or new.advance(line[1:], prose=prose)
                    case_ok = old_ok and new_ok
                else:
                    old_left = new_left = 0
                if not (old_left or new_left):
                    old, new = old.boundary(), new.boundary()
            if not in_hunk:
                # Both sides must advance, even when the first one cannot grant an exemption.
                old_ok = old.advance(line, prose=prose)
                new_ok = new.advance(line, prose=prose)
                case_ok = old_ok and new_ok
        if not text.strip():
            continue
        views = _views(text)
        low = views[2]
        value = [m.group(1) for m in _REFERENCE.finditer(text)]
        refers = any(name in names for name in value)
        plain = _plain_references(text)
        resolved = bool(plain) and all(name in benign for name in plain or [])  # #1010: only plain literals assigned
        gemini_line = bool(_RISK_TOKEN.search(low))
        if _FUNCTION.search(low):
            found.append(("a function", number, "standalone"))
        for label, pattern in _STANDALONE:
            if pattern.search(low):
                found.append((label, number, "standalone"))
        for m in _ASSIGNED.finditer(text):
            rest = text[m.end() : m.end() + 2]
            if rest.startswith("(") and not rest.startswith("(("):
                found.append(("an array", number, "standalone"))
            elif _expands(text[m.end() :].split(None, 1)[0] if text[m.end() :].strip() else "", prose=prose):
                found.append(("an assignment from an expansion", number, "standalone"))
        at_command = _expansion_at_command(views[0], prose=prose, case_ok=case_ok, in_hunk=in_hunk)
        if (_adjacent_length(views[0]) > 0) if prose else _risk_line(views[0], low):
            found.append((RISK_LINE, number, "always"))
        concealed = _has_concealing_escape(text.lower(), allow_control_bytes=prose)
        expands = _expands(text, prose=prose)
        option = bool(_GEMINI_OPTION.search(low))
        # independent checks: every one that holds is recorded, and the brief-wide gating picks what counts
        if at_command and ((refers and not resolved) or concealed):
            found.append(("a variable or escape sequence that is the command", number, "flow"))
        if at_command and not resolved:
            # A partial diff may omit both the opener and the assignment. Treat this ambiguous command
            # like an assigned variable on a SAFO surface even when the provider name is outside the hunk.
            ambiguous = False
            if not (case_ok and in_hunk) and views[0].startswith(("+", "-")) and ")" in views[0]:
                rest = views[0][1:]
                tokens = _lex(rest)
                ambiguous = tokens is not None and _case_pattern_end(tokens, rest) is not None
            found.append(("an expansion that is the command", number, "flow" if ambiguous else "weak"))
        if (
            callables
            and not _is_co_authored_by_gemini(text)
            and _has_gemini_word(low)
            and _runs_defined_callable(text, callables)
        ):
            found.append(("a function or alias the brief defines, run on a line that names Gemini", number, "always"))
        if _gemini_expansion(text, low, names, callables):
            found.append(("a variable or expansion on a line that names Gemini", number, "flow"))
        if refers and gemini_line and not (resolved and not option and _prose_action_sentence(text, low, callables)):
            found.append(("a variable in a Gemini command line", number, "flow"))
        if expands and option:
            found.append(("an expansion in a Gemini command line", number, "weak"))
        if concealed and (
            gemini_line
            or option
            or (_GEMINI_WORD.search(_strip_dot_gemini_paths(low)) and not _prose_line(text, low, callables))
        ):
            found.append(("an escape sequence on a Gemini line", number, "flow"))
    return found


RISK_LINE = "a Gemini option or action on a line whose command is built by an expansion"


def _length_note(lines: list[str], number: int) -> str:
    """` (a token of N characters)` for the built word the adjacency rule matched on line `number` (#1059). Only the
    length is named, never any text of the brief, so a denial can neither disclose nor re-trigger anything."""
    if not 1 <= number <= len(lines) or len(lines[number - 1]) > LINE_CAP:
        return ""
    size = _adjacent_length(_views(lines[number - 1])[0])
    return f" (a token of {size} characters)" if size else ""


def _findings(
    prompt: str,
    check: ApprovalCheck | None,
    terms: TermsSource,
    deadline: float | None,
    prose: bool = False,
    *,
    coord_report: bool = False,
    inventory_terms: TermsSource | None = None,
) -> list[tuple[str, str]]:
    def tick() -> None:
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError("the Gemini check ran out of time")

    tick()
    if len(prompt) > TOTAL_CAP:
        return list(_FAIL_CLOSED)
    joined = _join(prompt)
    lines = joined.splitlines()
    whole = "\n".join(_views(line)[2] for line in lines)
    gemini_whole = "\n".join("" if _is_co_authored_by_gemini(line) else _views(line)[2] for line in lines)
    sdk_whole = "\n".join(
        "" if (coord_report and _is_readonly_sdk_inventory_line(line)) else _views(line)[2] for line in lines
    )
    safo_stripped_whole = _strip_non_wrapper_safo(whole)
    runtime_scan = _has_gemini_word(gemini_whole) and bool(
        re.search(r"(?<![\w-])(?:ask|approve|paid-dryrun|paid)(?![\w-])|--paid", safo_stripped_whole)
    )
    steps: list[Step] = []
    flags: dict[str, int] = {}
    materials: list[str] = []
    budget = [MAX_CANDIDATES]
    constructs = _flows(lines, tick, prose)
    has_safo = bool(_SAFO_BARE_WORD.search(safo_stripped_whole))
    named = bool(has_safo and _has_gemini_word(gemini_whole))
    surface = bool(
        has_safo
        or _has_gemini_word(gemini_whole)
        or PAID_CONFIG.search(whole)
        or VENDOR_HOST in whole
        or SDK.search(sdk_whole)
        or _has_concealing_escape(joined.lower(), allow_control_bytes=prose)
    )
    weak_on = named
    standalone_on = named and bool(_PAID_TOKEN.search(safo_stripped_whole))
    for name, number, kind in constructs:
        if (
            kind == "always"
            or (kind == "flow" and surface)
            or (kind == "weak" and weak_on)
            or (kind == "standalone" and standalone_on)
        ):
            note = _length_note(lines, number) if prose and name == RISK_LINE else ""
            steps.append(
                Step(
                    unreadable=True,
                    line=number,
                    why=f"the brief uses {name}{note}, so it cannot be read as one command; "
                    "a Gemini command built from variables, escapes or substitutions is blocked by design: write one "
                    "plain command",
                )
            )
            break
    for number, line in enumerate(lines, 1):
        tick()
        if len(line) > LINE_CAP:
            if relevant(line, prose, deadline):
                steps.append(
                    Step(
                        unreadable=True,
                        line=number,
                        why=f"the line is longer than {LINE_CAP} characters, so it was not read; "
                        "put it on a shorter line",
                    )
                )
                if "generativelanguage" in line.lower() or "genai" in line.lower():
                    flags.setdefault("vendor", number)
            continue
        _scan_line(number, line, steps, flags, materials, budget, runtime_scan, prose, coord_report=coord_report)
    _scan_broker_module(lines, steps, tick)
    if "vendor" in flags:
        steps.append(
            Step(
                unreadable=True,
                line=flags["vendor"],
                why="the vendor API or its SDK is named, which bypasses the gates",
            )
        )
    if "paid" in flags and not any(t.paid or t.unreadable for t in steps):
        steps.append(
            Step(paid=True, line=flags["paid"], why="the paid secret-store config is named", matched=MATCH_CONFIG)
        )
    if not steps:
        if coord_report and "inventory_sdk" in flags:
            tick()
            inv_reasons: list[str] = []
            if has_secret_shape(prompt):
                inv_reasons.append(
                    "the brief holds something shaped like a secret or a private key; remove it before any Gemini step"
                )
            inv_terms = terms if inventory_terms is None else inventory_terms
            if inv_terms:
                tick()
                try:
                    loaded = inv_terms() if callable(inv_terms) else inv_terms
                except Exception:
                    inv_reasons.append("the private terms could not be loaded; fix the terms file")
                    loaded = ()
                if loaded:
                    left = (deadline - time.monotonic()) if deadline is not None else TERMS_SECONDS_DEFAULT
                    limit = min(max(left - 0.2, TERMS_MIN_SECONDS), TERMS_SECONDS_DEFAULT)
                    try:
                        if private_term_hit(loaded, [joined, whole], limit):
                            inv_reasons.append(
                                "the brief matches one of the private terms; remove it before any Gemini step"
                            )
                    except TermsCheckError:
                        inv_reasons.append(TERMS_CHECK_FAILED)
            if inv_reasons:
                return [(GEMINI_MATERIAL, "; ".join(dict.fromkeys(inv_reasons)))]
        return []
    tick()
    reasons: dict[str, list[str]] = {}

    def add(rule: str, why: str) -> None:
        reasons.setdefault(rule, []).append(why)

    sends = any(step.sends or step.unreadable for step in steps)
    if "vendor" in flags:
        add(
            GEMINI_MATERIAL,
            f"line {flags['vendor']}: call Gemini only through the wrapper, never the vendor API or its SDK directly",
        )
    if sends:
        if not materials or any(m != "public" for m in materials):
            add(
                GEMINI_MATERIAL,
                "a Gemini step needs a material line that declares the material public (see docs/gemini.md); private "
                "or sensitive material never goes to it; add the line, or remove the Gemini step",
            )
        if has_secret_shape(prompt):
            add(
                GEMINI_MATERIAL,
                "the brief holds something shaped like a secret or a private key; remove it before any Gemini step",
            )
        if terms:
            tick()
            try:
                loaded = terms() if callable(terms) else terms
            except Exception:  # any failure blocks; the exception text is never put in a message
                add(GEMINI_MATERIAL, "the private terms could not be loaded; fix the terms file")
                loaded = ()
            if loaded:
                left = (deadline - time.monotonic()) if deadline is not None else TERMS_SECONDS_DEFAULT
                limit = min(max(left - 0.2, TERMS_MIN_SECONDS), TERMS_SECONDS_DEFAULT)
                try:
                    if private_term_hit(loaded, [joined, whole], limit):
                        add(
                            GEMINI_MATERIAL,
                            "the brief matches one of the private terms; remove it before any Gemini step",
                        )
                except TermsCheckError:
                    add(GEMINI_MATERIAL, TERMS_CHECK_FAILED)
    for step in steps[: MAX_CANDIDATES + 5]:
        tick()
        if step.paid or step.unreadable:
            problem = _paid_problem(step, check)
            if problem:
                add(GEMINI_PAID, problem)
    return [(rule, "; ".join(dict.fromkeys(why[:6]))) for rule, why in reasons.items()]


def _scan_broker_module(lines: list[str], steps: list[Step], tick: Callable[[], None]) -> None:
    """A brief that runs the broker client module directly is a paid step, like one that writes `safo gemini paid`."""
    views: list[str] = []
    for line in lines:
        tick()
        _, _, low, pre_low, _ = _views(line)  # a long line too: the route detector refuses it when a hint is in it
        views.extend((low, pre_low))
    if broker_module_route(views, tick):
        steps.append(Step(paid=True, matched=MATCH_MODULE))


# -- shell commands (#209) ---------------------------------------------------------------------------------------------
# A cheap, fail-closed check on one Bash command. It names no value and resolves nothing: it looks for the vendor API
# host, its SDK, the key variable name and the secret-store project and config names (all shown in docs/gemini-keys.md
# and examples/gemini.example.yaml), and for words built from escapes or an expansion beside a network or secret tool.
# The wrapper `safo gemini ...` holds the real gates. There is no exemption: a command that names them is denied
# whatever it is called or runs from. The classes are fixed text: a denial never repeats a word of the command.
SHELL_VENDOR = "the vendor API host or SDK"
SHELL_KEY = "the key variable name"
SHELL_STORE = "the secret-store project or config name"
SHELL_BUILT = "a word built from escapes beside a network or secret tool"
SHELL_TOOL = "a secret tool run with a shell expansion"
SHELL_BROKER_MODULE = "the broker client module run directly"
SHELL_UNVERIFIED = "a command that could not be checked in time"
SHELL_CAP = 64 * 1024  # a command longer than this is denied unread: no normalization runs on it
_SHELL_KEY = re.compile(r"gemini[\W_]*api[\W_]*key")
_SHELL_PROJECT = re.compile(r"(?<![\w-])image-gen(?![\w-])")
_SHELL_CONFIG = re.compile(r"(?<![\w-])prd(?![\w-])")
_SECRET_TOOL = re.compile(r"(?<![\w.-])doppler(?![\w-])")
_NETWORK_TOOL = re.compile(
    r"(?<![\w.-])(?:curl|wget|nc|ncat|socat|openssl|ssh|telnet|python[\d.]*|node|nodejs|perl|ruby|php|go|deno|bun"
    r"|httpie|http|https|aria2c|lwp-request|powershell|pwsh)(?![\w-])"
)


_GREP_WORDS = frozenset({"grep", "egrep", "fgrep", "rg", "zgrep"})
_PLAIN_GREP_WORDS = frozenset({"grep", "egrep", "fgrep", "zgrep"})
_NAME_WORD = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}", re.ASCII)
_PLAIN_OUTER = re.compile(r"(?:[A-Za-z0-9_./=:@%+,-]+|'[^']*')(?: +(?:[A-Za-z0-9_./=:@%+,-]+|'[^']*'))*")
_NESTED_SHELLS = frozenset({"bash", "sh", "dash", "zsh"})
_SCRIPT_REFUSED = re.compile(r"\$\(|\$\{|`|\\|(?<![\w-])(?:eval|source|exec)(?![\w-])|(?<![\w.\-/])[A-Za-z_]\w*\+?=")


_GREP_SHORT = frozenset("EPFGivnwcxlLsqHhIaz")  # no -o and nothing else that prints or rewrites matched text
_GREP_RECURSIVE = frozenset("rR")  # for rg these mean replace, so they are refused there
_GREP_LONG = frozenset(
    {"--recursive", "--ignore-case", "--count", "--line-number", "--files-with-matches", "--extended-regexp"}
    | {"--perl-regexp", "--fixed-strings", "--no-messages", "--quiet", "--word-regexp", "--invert-match"}
    | {"--with-filename", "--no-filename", "--files-without-match", "--text", "--"}
)
_LATER_GREP = frozenset({"grep", "egrep", "fgrep"})
_FILTER_SHORT = {  # the plain filters allowed after the grep, and the only short options each may take
    "wc": "lwcm", "head": "", "tail": "", "uniq": "cdui", "nl": "", "cat": "n",
    "echo": "", "true": "", "cd": "", "ls": "1al",
}  # fmt: skip
_PLAIN_OPERAND = re.compile(r"[A-Za-z0-9_./:@%+,=~-]+")
_NUMBER_OPTION = re.compile(r"-\d{1,4}")


def _options_allowed(words: list[Tok], start: int, short: frozenset[str], long: frozenset[str], rg: bool) -> bool:
    """Every token is judged by its VALUE after quote removal: one whose value starts with `-` must be a bare word on
    the option lists (a quoted or half-quoted one is refused outright), and `rg` never takes -r or -R."""
    for t in words[start:]:
        value = t.value
        if not value.startswith("-") or value == "-":
            continue  # an operand: a pattern or a path
        if t.quoted or t.mixed:
            return False
        if value.startswith("--"):
            if value not in long:
                return False
        elif not all(c in short or (c in _GREP_RECURSIVE and not rg and short is _GREP_SHORT) for c in value[1:]):
            return False
    return True


def _grep_prints_only_whole_lines(words: list[Tok], command: str) -> bool:
    """True when every option of the grep command (`git grep` included) is on the short list that only selects or
    counts lines: no `-o`, `--only-matching`, `-O`, rg `--pre` or replacement, or any option the list does not name."""
    start = 2 if words[0].value == "git" else 1
    return _options_allowed(words, start, _GREP_SHORT, _GREP_LONG, words[0].value == "rg")


def _plain_filter_after(words: list[Tok], command: str) -> bool:
    """A command after the grep that only counts or cuts lines (wc, head, tail, uniq, nl, cat, echo, true, cd, ls, or a
    plain grep): its options and operands are checked too, and no operand may name a runner or a network tool."""
    first = words[0]
    if first.quoted or first.mixed:
        return False
    if first.value in _LATER_GREP:
        if not _options_allowed(words, 1, _GREP_SHORT, _GREP_LONG, False):
            return False
    elif first.value in _FILTER_SHORT:
        letters = frozenset(_FILTER_SHORT[first.value])
        for t in words[1:]:
            numeric = _NUMBER_OPTION.fullmatch(t.value) or (first.value in ("head", "tail") and t.value == "-n")
            option = t.value.startswith("-") and t.value != "-" and not numeric
            bad = t.quoted or t.mixed or t.value.startswith("--") or not all(c in letters for c in t.value[1:])
            if option and bad:
                return False
    else:
        return False
    for t in words[1:]:
        if t.value.startswith("-"):
            continue
        if first.value not in _LATER_GREP and _PLAIN_OPERAND.fullmatch(t.value) is None:
            return False
        if t.value in _RUNNERS or _NETWORK_TOOL.fullmatch(t.value) is not None:
            return False
    return True


_WRAPPER_WORDS = _PREFIX_WORDS | frozenset(
    {"nice", "timeout", "stdbuf", "setsid", "ionice", "flock", "doas", "su", "watch"}
)
_GIT_VALUE_OPTIONS = frozenset(
    {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"}
)


def _grep_option_refused(command: str) -> bool:
    """True when a command of the line is a grep-family command (`grep`, `egrep`, `fgrep`, `zgrep`, `rg` or `git grep`)
    that is not a plain, unwrapped one with options exactly on the lists (#1010). The command word is normalized the
    way the classifier does: assignments and wrapper words (`env`, `sudo`, `command`, `nohup`, ...) with their options
    are stripped and git global options (`-C dir`, `-c kv`, `--no-pager`, `--git-dir=...`) are skipped to reach the
    subcommand. A grep-family command that needed any of that, or whose command word is quoted or has a backslash, is
    refused, and so is a line the lexer cannot read. A long option must be a complete listed name (git accepts
    abbreviations, so a prefix is refused), every short cluster letter must be listed, and a quoted or half-quoted
    option is refused. Runs before any clearing path, so no proof can allow what this refuses."""
    tokens = _lex(command)
    if tokens is None:
        return True
    segments: list[list[Tok]] = [[]]
    for t in tokens:
        if t.op:
            segments.append([])
        else:
            segments[-1].append(t)
    for words in segments:
        wrapped = False
        while words and (_ASSIGNMENT_WORD.match(words[0].value) or words[0].value.lower() in _WRAPPER_WORDS):
            wrapped = wrapped or not _ASSIGNMENT_WORD.match(words[0].value)
            words = words[1:]
            while words and words[0].value.startswith("-"):
                words = words[1:]
        if not words:
            continue
        first = words[0]
        family = first.value in _GREP_WORDS or first.value == "git"
        if (first.quoted or first.mixed) and family:
            return True
        if not family:
            continue
        start = 1
        skipped = False
        if first.value == "git":
            while start < len(words) and words[start].value.startswith("-"):
                skipped = True
                start += 2 if words[start].value in _GIT_VALUE_OPTIONS else 1
            if start >= len(words) or words[start].value != "grep":
                continue
            start += 1
        if wrapped or skipped or not _options_allowed(words, start, _GREP_SHORT, _GREP_LONG, first.value == "rg"):
            return True
    return False


def _escapes_only_in_grep_patterns(command: str) -> bool:
    """True only when every escape sequence (hex, octal, unicode) in the command sits in a quoted argument of a grep
    command (#1010), where it is a pattern and builds no word. Strict: one line, no `$` and no backtick anywhere, only
    the operators `|`, `||`, `&&` and `;`, and a command word that is a plain grep (or `git grep`). The grep may not
    print matched text (no `-o` or any option off the short list), and every command after it must be a plain line
    filter or counter, so the output never reaches a runner, a shell or a network or secret tool. Any other command
    that holds an escape, an escape in an unquoted or half-quoted word, or any doubt is False."""
    if "\n" in command or "$" in command or "`" in command:
        return False
    tokens = _lex(command)
    if tokens is None:
        return False
    segments: list[list[Tok]] = [[]]
    for t in tokens:
        if t.op:
            if t.value not in ("|", "||", "&&", ";"):
                return False
            segments.append([])
        else:
            segments[-1].append(t)
    escaped: set[int] = set()
    for index, words in enumerate(segments):
        if not words:
            return False
        if not any(CONCEAL.search(command[t.start : t.end].lower()) for t in words):
            continue
        first = words[0]
        if first.quoted or first.mixed:
            return False
        if first.value not in _PLAIN_GREP_WORDS:  # git grep and rg are not part of this allowance (#1010)
            return False
        if not _grep_prints_only_whole_lines(words, command):
            return False
        for t in words:
            raw = command[t.start : t.end]
            if CONCEAL.search(raw.lower()) and (t.mixed or not t.quoted or raw[0] not in "'\"" or raw[-1] != raw[0]):
                return False
        escaped.add(index)
    if not escaped:
        return False
    # the WHOLE command is read: every segment, before the first escaped grep and after it, is an escaped grep
    # (checked above) or a plain non-executing command: an interpreter, a test run or anything unlisted is denied
    return all(_plain_filter_after(words, command) for index, words in enumerate(segments) if index not in escaped)


def _runs_shell_script_under_secret_tool(command: str) -> bool:
    """The command names the secret tool and hands a script to a shell, interpreter or `-c` option (#1010)."""
    low = command.lower()
    return bool(_SECRET_TOOL.search(low) and _SHELL_C.search(low))


_INNER_COMMANDS = frozenset({"echo", "test", "wc", "head", "tail"})
_QUOTED_NAME = re.compile(r'"\$[A-Za-z_][A-Za-z0-9_]*"')


def _inner_script_plain(script: str) -> bool:
    """The nested script is one pipeline or `&&` list of plain commands (#1010). Every command word is a bare literal
    on the short list (echo, test, wc, head, tail), never an expansion or a quoted word; the only `$` allowed is a whole
    double-quoted `"$NAME"` argument, which the shell hands to the command as data and never runs. Any other `$`, any
    other operator, a quoted or half-quoted option, or a line the lexer cannot read is False."""
    if "\n" in script or "`" in script:
        return False
    tokens = _lex(script)
    if not tokens:
        return False
    at_start = True
    for t in tokens:
        raw = script[t.start : t.end]
        if t.op:
            if t.value not in ("|", "&&") or at_start:
                return False
            at_start = True
            continue
        if at_start:
            if t.quoted or t.mixed or "$" in raw or t.value not in _INNER_COMMANDS:
                return False
            at_start = False
        elif ("$" in raw and _QUOTED_NAME.fullmatch(raw) is None) or (
            t.value.startswith("-") and (t.quoted or t.mixed)
        ):
            return False
    return not at_start


def _nested_shell_for_other_project(command: str, tick: Callable[[], None]) -> bool:
    """True only for one secret-tool `run` that names a project and a config that are not the Gemini ones and runs one
    nested `bash -c`, `sh -c` (or dash, zsh) whose script is one single-quoted argument (#1010). The script runs in the
    child, so its `$NAME` references are the child's, not the outer command's. Strict: the outer command is plain words
    and single-quoted strings only (no double quote, backslash, expansion, operator or newline); the project and the
    config are named explicitly with the usual options; the script holds no substitution, brace expansion, backslash,
    assignment, eval, source or exec, no escape sequence and no secret-tool word, and passes the strict classification
    itself. Any doubt is False, and the old denial stands."""
    if len(command) > 4000 or _PLAIN_OUTER.fullmatch(command.strip()) is None:
        return False
    try:
        words = shlex.split(command, comments=False, posix=True)
    except ValueError:
        return False
    if len(words) < 8 or not _SECRET_TOOL.fullmatch(words[0]) or words[1] != "run":
        return False
    try:
        sep = words.index("--")
    except ValueError:
        return False
    options: dict[str, str] = {}
    rest = words[2:sep]
    i = 0
    while i < len(rest):
        word = rest[i]
        key, eq, inline = word.partition("=")
        name = {"-p": "project", "--project": "project", "-c": "config", "--config": "config"}.get(key)
        if name is None or name in options:
            return False
        if eq:
            options[name] = inline
            i += 1
        elif i + 1 < len(rest):
            options[name] = rest[i + 1]
            i += 2
        else:
            return False
    project, config = options.get("project", ""), options.get("config", "")
    for value in (project, config):
        if _NAME_WORD.fullmatch(value) is None or _SHELL_PROJECT.search(value) or PAID_CONFIG.search(value):
            return False
        if _SHELL_CONFIG.search(value.lower()):
            return False  # the protected config name is never relaxed: the same check as the strict path
    tail = words[sep + 1 :]
    if len(tail) != 3 or tail[0] not in _NESTED_SHELLS or tail[1] != "-c":
        return False
    script = tail[2]
    low = script.lower()
    if _SCRIPT_REFUSED.search(low) or CONCEAL.search(low):
        return False
    tick()
    if not _inner_script_plain(script):
        return False
    for line in _join(script).splitlines() or [script]:
        views = _views(line)
        if any(_SECRET_TOOL.search(v) for v in (views[2], views[3])):
            return False
    return _classify(script, tick, soft=True) is None


def shell_command_class(command: str, deadline: float | None = None) -> str | None:
    """The fixed phrase class of what makes one Bash command a direct route to the vendor API or its key, or None when
    it is fine. Fails closed: past the deadline it answers SHELL_UNVERIFIED.

    The default is the old denial (#388): the secret tool with a project or config name, an expansion or a backtick, a
    word built from escapes, or a project or config name by itself, anywhere in the command. It is relaxed only on a
    positive proof from `safo.shellproof`: the protected words sit in comments, or the whole command is made of
    allowlisted text commands and they sit in quoted arguments, paths or here-document bodies. The vendor host, the SDK,
    the broker module are never relaxed. The key variable has one narrow exception: literal text in one `gh issue` or
    `gh pr` request (#816). A form the proof does not model keeps the denial."""

    def tick() -> None:
        if deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("the shell check ran out of time")

    if len(command) > SHELL_CAP:
        return SHELL_UNVERIFIED  # before any normalization: the cost of the check never depends on a hostile length
    try:
        tick()
        found = _classify(command, tick, soft=True)
        if found == SHELL_KEY and _gh_key_text(command, tick):
            return None
        if found is None or _classify(command, tick, soft=False) is not None:
            return found
        if _grep_option_refused(command):
            return found  # #1010: a grep-family command with an option off the exact lists is never cleared as data
        if found in (SHELL_STORE, SHELL_TOOL, SHELL_BUILT) and _runs_shell_script_under_secret_tool(command):
            # #1010: a script handed to a shell by the secret tool is never cleared as data by the simple-command
            # proofs below (its command word could be an expansion); only the strict nested-shell check clears it
            return None if _nested_shell_for_other_project(command, tick) else found
        parsed = shellproof.parse(command, tick)  # None: a form the proof does not model, so it proves nothing
        if parsed is not None and parsed.pure():
            return None
        if found in (SHELL_BUILT, SHELL_TOOL) and _simple_line(command) and _shellunits_clears(command, tick):
            return None  # the old words-anywhere answer only narrows: one simple command, no real invocation of a tool
        if found == SHELL_STORE and _store_words_are_data(command, tick):
            return None  # #751: the secret-store words are quoted text, a heredoc body or a name in a data command
        if found == SHELL_BUILT and _escapes_only_in_grep_patterns(command):
            return None  # #1010: the escapes are grep patterns, which build no word
        if found in (SHELL_STORE, SHELL_TOOL) and _nested_shell_for_other_project(command, tick):
            return None  # #1010: a nested shell for another project's key; its $NAME is the child's, not built here
        if parsed is not None and parsed.writes_no_file():
            # the names sit only in comments, which no shell runs: relaxed only when what is left is one simple command
            stripped = parsed.without_comments()
            if _simple_line(stripped) and _classify(stripped, tick, soft=True) is None:
                return None
        return found
    except TimeoutError:
        return SHELL_UNVERIFIED


def _gh_key_text(command: str, tick: Callable[[], None]) -> bool:
    """Prove that every key-name occurrence is literal text in one gh request."""
    # Accept a deliberately small shell grammar. In particular, no joined words,
    # assignments, escapes, expansions, comments, or shell operators are modeled.
    first, separator, rest = command.partition("\n")
    heredoc = re.fullmatch(r"([^\n]+?)[ \t]+<<(['\"])([A-Za-z0-9_]+)\2", first) if separator else None
    line = heredoc.group(1) if heredoc else command
    body = None
    if heredoc:
        if "\r" in rest:
            return False
        lines = rest.split("\n")
        if lines[-1] == "":
            lines.pop()
        delimiter = heredoc.group(3)
        if not lines or lines[-1] != delimiter or delimiter in lines[:-1]:
            return False
        if _SHELL_KEY.search(delimiter.lower()):
            return False  # the delimiter is shell syntax, not request text
        body = "\n".join(lines[:-1])
    token = re.compile(r"[A-Za-z0-9_./:=+-]+|'[^'\n]*'|\"[^\"$`\\\n]*\"")
    words = []
    offset = 0
    while offset < len(line):
        tick()
        offset += len(line[offset:]) - len(line[offset:].lstrip(" \t"))
        if offset == len(line):
            break
        match = token.match(line, offset)
        if match is None:
            return False
        words.append(match.group())
        offset = match.end()
        if offset < len(line) and line[offset] not in " \t":
            return False
    shape = words[:2] in (["gh", "issue"], ["gh", "pr"])
    if len(words) < 3 or not shape or words[2] not in ("create", "comment", "edit"):
        return False
    masked = list(words)
    body_file = False
    number = False
    seen = set()
    i = 3
    while i < len(words):
        word = words[i]
        if word in ("--title", "--body", "-t", "-b"):
            option = {"-t": "--title", "-b": "--body"}.get(word, word)
            if option in seen:
                return False
            seen.add(option)
            i += 1
            if i == len(words) or len(words[i]) < 2 or words[i][0] not in "'\"" or words[i][-1] != words[i][0]:
                return False
            # Mask only the exact ASCII spelling, leaving look-alikes to the
            # existing normalization and hard-class checks.
            masked[i] = re.sub(r"gemini_api_key", "TEXT", words[i], flags=re.IGNORECASE | re.ASCII)
        elif word == "--body-file":
            i += 1
            if i == len(words) or words[i] != "-" or body_file:
                return False
            body_file = True
        elif word in ("--repo", "-R"):
            if "--repo" in seen:
                return False
            seen.add("--repo")
            i += 1
            if i == len(words) or re.fullmatch(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+", words[i]) is None:
                return False
        elif words[2] in ("comment", "edit") and not number and re.fullmatch(r"[0-9]+", word):
            number = True
        else:
            return False
        i += 1
    if bool(heredoc) != body_file:
        return False
    if body is not None:
        body = re.sub(r"gemini_api_key", "TEXT", body, flags=re.IGNORECASE | re.ASCII)
    remaining = " ".join(masked) + ("\n" + body if body is not None else "")
    return _classify(remaining, tick, soft=True) is None


_NOT_SIMPLE_CHARS = frozenset(";&|()`")
# A first word that changes how the rest of the line runs: a reserved word or compound opener, or a command that runs
# another command. Such a line is never one simple command, so it is never narrowed.
_SHADOW_WORDS = frozenset(
    {
        "!", "time", "{", "}", "[[", "if", "then", "else", "elif", "fi", "for", "while", "until", "do", "done", "case",
        "esac", "select", "function", "coproc", "command", "builtin", "exec", "eval", "nohup", "sudo", "env", "xargs",
        "nice", "timeout", "stdbuf", "setsid",
    }
)  # fmt: skip


def _command_word(text: str) -> str | None:
    """The command word of the line: the first word that is neither a redirection nor a plain assignment, in any order
    before it, with quotes and backslashes removed. "" when the line has no command word. None when the line is
    ambiguous (a malformed redirection, an assignment or a command word that holds a redirection operator, or a
    quoted or expanded assignment value): the caller then treats the line as not simple."""
    redirection = re.compile(r"(?:\{[A-Za-z_][A-Za-z0-9_]*\}|\d+)?(?:&>>|&>|>>|>\||<>|>&|<&|<<<|<<-|<<|>|<)")
    assignment = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\+?=")
    words = text.split()
    i = 0
    while i < len(words):
        word = words[i]
        if assignment.match(word):
            if any(c in word for c in "<>'\"\\$`{}()*?[]"):
                return None
            i += 1
            continue
        match = redirection.match(word)
        if match is not None:
            if match.end() == len(word):  # the operator stands alone: its target is the next word
                if i + 1 >= len(words):
                    return None
                i += 2
            else:
                i += 1
            continue
        bare = re.sub(r"[\\'\"]", "", word)
        return None if re.search(r"[<>]", bare) else bare
    return ""


def _redirections_plain(text: str) -> bool:
    """True only when every redirection target is one plain word (letters, digits and `._/+@%:,=~-`). The target is the
    run of non-blank characters after the operator, so a target with a space, a quote, an escape, an expansion, a brace,
    a glob or a newline is ambiguous. A here-document delimiter may be quoted; that quoting only controls the body."""
    redirection = re.compile(r"(?P<fd>\{[A-Za-z_][A-Za-z0-9_]*\}|\d+)?(?P<op>&>>|&>|>>|>\||<>|>&|<&|<<<|<<-|<<|>|<)")
    for match in redirection.finditer(text):
        value = re.match(r"[^ \t\n]*", text[match.end() :].lstrip(" \t"))
        target = value.group(0) if value is not None else ""
        if match.group("op") in ("<<", "<<-"):
            if re.fullmatch(r"(['\"]?)[A-Za-z_][A-Za-z0-9_]*\1", target) is None:
                return False
        elif re.fullmatch(r"[A-Za-z0-9._/+@%:,=~-]+", target) is None:
            return False
    return True


def _shadowed_first_word(text: str) -> bool:
    """True when the command word is a shadow word, or when the command word cannot be read with certainty."""
    command = _command_word(text)
    return command is None or command in _SHADOW_WORDS


def _simple_line(text: str) -> bool:
    """True only when the line is ONE simple command (the precondition for narrowing, #395). Strict: any doubt is False.

    Refused anywhere in the line, quoted or not: a command separator (`;` `&` `|`), the parentheses of a subshell, a
    function or a `$(`, `<(`, `>(` substitution, a backtick, an ANSI-C or locale string `$'` or `$"`, a line
    continuation and a control character. A newline is allowed only as the end of the line of ONE here-document start,
    whose body is the rest of the text and ends with exactly the delimiter line. Any other newline separates
    commands."""
    if "\\\n" in text or "$'" in text or '$"' in text:
        return False
    if any((ord(c) < 32 and c not in "\t\n") or ord(c) == 127 for c in text):
        return False
    # `&` and `|` are allowed only inside the redirection operators `&>`, `&>>`, `>&`, `<&` and `>|`
    if any(c in _NOT_SIMPLE_CHARS for c in re.sub(r"&>>|&>|>&|<&|>\|", "", text)):
        return False
    try:  # fail closed: a line the POSIX splitter cannot read (unbalanced quotes and the like) is not simple
        shlex.split(text, comments=False, posix=True)
    except ValueError:
        return False
    if not _redirections_plain(text):
        return False
    if _shadowed_first_word(text):
        return False
    heredoc_open = re.compile(r"(?<!<)<<(?!<)")
    words = text.split()
    if words and re.fullmatch(
        r"(?:\{[A-Za-z_][A-Za-z0-9_]*\}|\d+)?(?:&>>|&>|>>|>\||<>|>&|<&|<<<|<<-|<<|>|<)", words[-1]
    ):
        return False  # a redirection operator with no target at the end of the line
    head, newline, rest = text.partition("\n")
    if not newline:
        return not heredoc_open.search(text)  # a here-document with no body on its line is never simple
    start = re.search(r"<<-?[ \t]*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1[ \t]*$", head)
    if start is None or len(heredoc_open.findall(head)) != 1:
        return False
    lines = rest.split("\n")
    delimiter = start.group(2)
    return lines[-1] == delimiter and not any(delimiter in line for line in lines[:-1])


def _shellunits_clears(command: str, tick: Callable[[], None]) -> bool:
    """True only when `safo.shellunits` reads the command with certainty and finds no real invocation of a tool (its
    answer is None). Unreadable input, a timeout, any fault and any other answer keep the strict denial."""
    try:
        verdict = shellunits.classify(command, CONCEAL, _NETWORK_TOOL, tick)
    except Exception:  # Unreadable, a timeout or any fault in the reader
        return False
    return verdict is None


def _store_words_are_data(command: str, tick: Callable[[], None]) -> bool:
    """True only for the soft secret-store class (#751), and only when the words are data: the line is ONE simple
    command, no tool is invoked, and the path clears a line only when it is one bare command from the short audited
    read-only set in shellunits.py (READ_ONLY) or one of the three audited git read-only subcommands (GIT_READ_ONLY,
    with --no-pager), with no file output redirect (descriptor copies such as 2>&1 are allowed), no input redirect
    and no pipe or command list; all file output is refused. The words then count only where they are the command
    word or one of its run-time arguments, and here they are not. A shell, an interpreter, a wrapper or the secret
    tool itself keeps the denial. Hard classes never get here: the caller has already ruled them out."""
    try:
        return _simple_line(command) and _shellunits_clears(command, tick) and shellunits.all_data(command, tick)
    except TimeoutError:
        raise
    except Exception:  # any fault in the reader keeps the denial
        return False


_HEREDOC_COMPONENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\Z", re.ASCII)


def _safe_heredoc_destination(raw: str, tick: Callable[[], None]) -> bool:
    """Allow only bounded, literal relative names without inspecting the filesystem."""
    tick()
    if not raw or len(raw) > 200:
        return False
    parts = raw.split("/")
    if len(parts) > 4 or any(not _HEREDOC_COMPONENT.fullmatch(part) or part.endswith(".") for part in parts):
        return False
    return bool(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]*\.(?:md|txt|csv|log|prompt)", parts[-1], re.ASCII))


def _quoted_heredoc_outer(command: str, tick: Callable[[], None]) -> str | None:
    """Prove the limited cat-to-file shape and return its text without the literal body."""
    lines = command.splitlines(keepends=True)
    for index, line in enumerate(lines):
        match = re.fullmatch(r"[ \t]*cat[ \t]+>[^\n]*?<<[ \t]*(['\"])([A-Za-z_][A-Za-z0-9_]*)\1[ \t]*\n", line)
        if not match:
            continue
        end = next((j for j in range(index + 1, len(lines)) if lines[j].rstrip("\n") == match.group(2)), None)
        if end is None or index != 0 or any(line.strip() for line in lines[end + 1 :]):
            return None
        outer = "".join(lines[: index + 1] + lines[end:])
        if (
            "<<" in "".join(lines[:index] + lines[end + 1 :])
            or re.search(r"\$\(|`|[<>]\(", outer)
            or "gemini" in command.lower()
        ):
            return None
        try:
            units = shellunits.parse(outer, shellunits._Counter(), tick)
            owners = [u for u in units if u.heredocs]
            if len(units) != 1 or len(owners) != 1 or len(owners[0].heredocs) != 1:
                return None
            owner = owners[0]
            if (
                not owner.heredocs[0].quoted
                or len(owner.words) != 1
                or owner.words[0].value != "cat"
                or len(owner.redirs) != 1
                or owner.redirs[0][0] != ">"
                or not _safe_heredoc_destination(owner.redirs[0][1].raw, tick)
            ):
                return None
            if sum(u.pipe == owner.pipe for u in units) != 1:
                return None
            destination = owner.redirs[0][1].raw
            start = outer.index(destination, outer.index(">") + 1)
            outer = outer[:start] + outer[start + len(destination) :]
            if _NETWORK_TOOL.search(_strip(outer).lower()) or _SECRET_TOOL.search(_strip(outer).lower()):
                return None
        except TimeoutError:
            raise
        except Exception:
            return None
        return outer
    return None


def _classify(command: str, tick: Callable[[], None], soft: bool) -> str | None:
    """The old classification. `soft=False` leaves out the three classes the proof may relax (a project or config name,
    an expansion beside the secret tool, a word built from escapes), so what it finds is never relaxed."""
    lines = _join(command).splitlines() or [command]
    found: str | None = None
    secret_tool = network = False
    views: list[str] = []
    for line in lines:
        tick()
        _, _, low, pre_low, _pre_raw = _views(line)
        views.extend((low, pre_low))
        for view in (low, pre_low):
            if VENDOR_RE.search(view) or SDK.search(view):
                found = found or SHELL_VENDOR
            if _SHELL_KEY.search(view):
                found = found or SHELL_KEY
            if soft and (PAID_CONFIG.search(view) or _SHELL_PROJECT.search(view)):
                found = found or SHELL_STORE
            secret_tool = secret_tool or bool(_SECRET_TOOL.search(view))
            network = network or bool(_NETWORK_TOOL.search(view))
        if soft and secret_tool and any(_SHELL_CONFIG.search(v) for v in (low, pre_low)):
            found = found or SHELL_STORE
    tick()
    built_command = _quoted_heredoc_outer(command, tick) if soft else None
    built_text = built_command if built_command is not None else command
    built_network = network if built_command is None else bool(_NETWORK_TOOL.search(_strip(built_command).lower()))
    built_secret = secret_tool if built_command is None else bool(_SECRET_TOOL.search(_strip(built_command).lower()))
    built = bool(
        _has_concealing_escape(built_text.lower(), allow_control_bytes=False)
        or _has_concealing_escape(_join(built_text).lower(), allow_control_bytes=False)
    )
    if soft and found is None and built and (built_network or built_secret):
        found = SHELL_BUILT
    if soft and found is None and secret_tool and (_DOLLAR.search(command) or "`" in command):
        found = SHELL_TOOL
    if found is None and broker_module_route(views, tick):
        found = SHELL_BROKER_MODULE
    return found
