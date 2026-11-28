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
PREFILTER: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("safo", re.compile("safo")),
    ("gemini", re.compile("gemini")),
    ("paid config", PAID_CONFIG),
    ("vendor host", VENDOR_RE),
    ("sdk", SDK),
    ("decode", DECODE),
    ("conceal", CONCEAL),
    ("broker module", re.compile("broker")),
)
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
    "paid use exists only through the broker client, which a person runs at a terminal; see the broker documentation; "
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
        return "a paid step states its cap in United States dollars and the cap is at most 2.50 USD"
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
        return f"{where}{PAID_DISABLED}; rule gemini-paid, matched: {found}" if found else f"{where}{PAID_DISABLED}"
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
) -> list[tuple[str, str]]:
    """(rule, reason) for each Gemini rule the brief breaks, at most one entry per rule. Fails closed on a timeout."""
    if not relevant(prompt):
        return []  # nothing in the brief can name Gemini, so there is nothing to time out on
    try:
        return _findings(prompt, check, terms, deadline)
    except TimeoutError:
        return list(_FAIL_CLOSED)


def _join(text: str) -> str:
    return text.replace("\\\r\n", "").replace("\\\n", "")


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


def relevant(text: str) -> bool:
    """False only when no detector could possibly fire. It runs the detector patterns over the very views `_scan_line`
    builds, link targets included: the decode detector reads the text with its backslashes, every other one the cleaned
    lower case text. Words built with escapes (ANSI-C quoting, `printf -v`, hex or octal escapes) make a brief relevant
    on their own, since the words and the options may both be what the escapes hide."""
    concealed = False
    shell_decoder = False
    shell_sink = False
    for line in _join(text).splitlines():
        norm, _, low, pre_low, pre_raw = _views(line)
        raw = norm.lower()
        if _risk_line(norm, low) or has_route_hint(low) or has_route_hint(pre_low):
            return True
        for name, pattern in PREFILTER:
            if name == "conceal":
                concealed = concealed or bool(pattern.search(raw) or pattern.search(pre_raw))
            elif name == "decode":
                if pattern.search(raw) or pattern.search(pre_raw):
                    return True
            elif name == "shell decoder":
                shell_decoder = shell_decoder or bool(pattern.search(raw) or pattern.search(pre_raw))
                if shell_decoder and shell_sink:
                    return True
            elif name == "shell decode sink":
                shell_sink = shell_sink or bool(pattern.search(low) or pattern.search(pre_low))
                if shell_decoder and shell_sink:
                    return True
            elif pattern.search(low) or pattern.search(pre_low):
                return True
    return concealed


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


def _commands(text: str, number: int, steps: list[Step], budget: list[int], depth: int = 0) -> bool:
    """Find `safo ... gemini ... <action>` commands in a line, also inside a quoted shell string (`bash -c '...'`).
    True when at least one command was found."""
    tokens = _lex(text)
    if tokens is None:
        low = text.lower()
        if "safo" in low and "gemini" in low:
            steps.append(Step(unreadable=True, line=number, why="the line has an unbalanced quote"))
            return True
        return False
    found = False
    for t in tokens:
        if t.quoted and " " in t.value and "safo" in t.value.lower() and depth < 3:
            found = _commands(t.value, number, steps, budget, depth + 1) or found
    # `gemini` after a `safo` in the same simple command, however many flags sit between them; a redirection does not
    # end the command, an unquoted `; | & ( )` does
    last_safo = -1
    last_stop = -1
    mixed_since_safo = False
    for g, t in enumerate(tokens):
        if t.op:
            if _breaks(t.value):
                last_stop = g
            continue
        if _is_safo(t.value):
            last_safo = g
            mixed_since_safo = t.mixed
            continue
        mixed_since_safo = mixed_since_safo or t.mixed
        if _core(t.value) != "gemini" or last_safo < 0 or last_safo < last_stop:
            continue
        span: list[str] = []
        problems: list[str] = []
        if mixed_since_safo:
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
) -> None:
    norm, clean, low, pre_low, pre_raw = _views(line)
    found = MATERIAL.match(clean)
    if found:
        materials.append(found.group("value").lower())
        return
    declared = DECLARATION.match(clean)
    if declared:
        step = _declared(declared.group("rest"), number)
        if step is not None:
            steps.append(step)
    if PAID_CONFIG.search(low) or PAID_CONFIG.search(pre_low):
        flags.setdefault("paid", number)
    if VENDOR_HOST in low or VENDOR_HOST in pre_low or SDK.search(low) or SDK.search(pre_low):
        flags.setdefault("vendor", number)
    if (DECODE.search(norm.lower()) and SINK_RE.search(norm.lower())) or (
        DECODE.search(pre_raw) and SINK_RE.search(pre_raw)
    ):
        steps.append(Step(unreadable=True, line=number, why="the line decodes text and hands it to a shell"))
    if runtime_scan and "safo" in low and RUNTIME_FORMS.search(low):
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
    tokens = _lex(norm) or []
    values: list[str] = []
    segments: list[int] = []
    segment = 0
    for t in tokens:
        if t.op:
            if _breaks(t.value):
                segment += 1
            continue
        # a quoted string that holds a command (`printf 'safo gem%s ask'`) is read word by word
        for word in t.value.split() if t.quoted and " " in t.value else [t.value]:
            values.append(word)
            segments.append(segment)
    risky = any(_core(v) in RISKY_ACTIONS for v in values)
    anchored = {segments[i] for i, v in enumerate(values) if _is_safo(v) or _core(v) == "gemini"}
    wild_near = any(
        any(c in v for c in SHELL_WILD) and not MARKDOWN_WORD.match(v) and segments[i] in anchored
        for i, v in enumerate(values)
    )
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
_FUNCTION = re.compile(r"(?<![\w$.\-/])[A-Za-z_]\w*\s*\(\)|(?<![\w-])function\s+[A-Za-z_]\w*")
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
_BM_DYNAMIC = re.compile(r"runpy|importlib|__import__|import_module|run_module|run_path|(?<![\w-])(?:exec|eval)\s*\(")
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
    for v in views:
        step()
        flat = _flat_paths(_compact(_strip(v)))
        hinted = any(h in flat for h in _ROUTE_HINTS)  # (`has_route_hint`, with the joined line kept for the rules)
        if len(v) > LINE_CAP:
            if hinted:
                return True  # not read, and a route hint is in it in some spelling: refused, not skipped
            continue
        if hinted:
            short.append(flat)
            if len(short) > MAX_ROUTE_LINES:
                return True  # more candidates than are read: refused, never skipped
            if _broker_module_line(flat):
                return True
    step()
    whole = "\n".join(short)
    if "broker" in whole and any(_BM_ANY_M.search(v) for v in short):
        return True  # `-m x.y.client`, `-m client` beside the broker: the module by any leading parts
    step()
    if _BM_WORDS[0].search(whole) and _BM_DYNAMIC.search(whole) and (_BM_PY_RE.search(whole) or "runpy" in whole):
        return True  # an import decided at run time, in a command that names safo: the name may be built from parts
    step()
    if all(w.search(whole) for w in _BM_WORDS[:2]) and any(_expanded(v) for v in short):
        return True  # `python3 -m $1$2` while `safo` and `broker` are named: the module is built at run time
    step()
    return "broker" in whole and any(_BM_LOCAL.search(v) for v in short)  # `cd src/safo/broker && python3 client.py`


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


def _strip_comment(text: str) -> str:
    """The text without a shell comment, cut the way bash cuts: a `#` that starts a word (at the start, or after an
    ASCII space, tab, newline or one of `; & | ( ) < >`), outside single quotes, double quotes and `$'...'` words
    (inside which a backslash escapes the next character, a quote included). It fails closed: when the comment text
    holds `$`, a backtick, `;`, `|` or `&`, or the text before it holds `$'` or a non-ASCII space (an ordinary word
    character to bash), the whole line is returned, so nothing bash may still run is hidden."""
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
            if any(ch in tail for ch in "$`;|&") or "$'" in head or any(ord(ch) > 127 and ch.isspace() for ch in head):
                return text
            return head
        i += 1
    return text


_ASSIGNMENT_WORD = re.compile(r"[A-Za-z_]\w*\+?=")
_PREFIX_WORDS = frozenset(
    {"env", "command", "exec", "nohup", "time", "sudo", "builtin", "eval", "xargs", "do", "then", "else", "elif", "if"}
    | {"while", "until", "!", "{"}
)
_DOLLAR = re.compile(
    r"\$[\w{(@*#?!\\-]"
)  # a shell expansion ($A, ${A}, $(cmd), $1, $@, $'..'), not a price or a bare sign
_BACKTICK_CMD = re.compile(
    r"`\s*(?:echo|printf|cat|base64|xxd|rev|tr|sed|awk|cut|head|tail|printenv|which|env|command|type|basename|dirname"
    r"|readlink|date|git|jq|python[\d.]*|perl|ruby|node|bash|sh)\b[^`]*`"
)  # a command substitution in backticks; markdown code spans (`quota`, `approve <job>`) are not one


_COMMAND_START = re.compile(r"(?:\s*(?:[A-Za-z_]\w*\+?=\S*|env|command|exec|nohup|time|sudo|eval|xargs)\s+)*\s*")


def _backtick_command(text: str) -> bool:
    """A backtick command substitution where a command word (or an assignment value) would stand: at the start of a
    command or after `;`, `&`, `|`, `(`, `=`. In prose a code span such as `printf -v` has text before it."""
    for m in _BACKTICK_CMD.finditer(text):
        before = text[: m.start()]
        if before.rstrip().endswith((";", "&", "|", "(", "=")) or _COMMAND_START.fullmatch(before):
            return True
    return False


def _expands(text: str) -> bool:
    """True when the text holds a shell expansion, or a backtick substitution where a command or a value would stand."""
    return bool(_DOLLAR.search(text) or _backtick_command(text))


def _expansion_at_command(text: str) -> bool:
    """True when a command word (the first word of a command, after an operator, or after env/command/exec...) holds a
    shell expansion, an ANSI-C word or a command substitution, so what runs is not what is written. A line the lexer
    cannot read that holds one is unreadable, so True as well. A shell comment is not code."""
    text = _strip_comment(text)
    tokens = _lex(text)
    if tokens is None:
        return _expands(text)
    if _backtick_command(text):
        return True
    at_start = True
    for t in tokens:
        if t.op:
            at_start = _breaks(t.value)
            continue
        if at_start and _ASSIGNMENT_WORD.match(t.value):
            continue  # NAME=value before the command word: the value is judged as an assignment, not as the command
        if at_start and _DOLLAR.search(t.value):
            return True
        at_start = at_start and t.value in _PREFIX_WORDS
    return False


_GEMINI_OPTION = re.compile(r"--paid|--approval|--cap(?![\w-])|--max-usd|--job(?![\w-])")
_RISK_OPTION = re.compile(
    r"(?<![\w-])--paid(?![\w-])|(?<![\w-])--approval(?![\w-])|(?<![\w-])--cap(?![\w-])|(?<![\w-])approve(?![\w-])"
)  # exact tokens: --cap-add is not one, and approve is a word of its own


_RISK_FLAG = re.compile(
    r"(?<![\w-])--paid(?![\w-])|(?<![\w-])--approval(?![\w-])|(?<![\w-])--cap(?![\w-])|(?<![\w-])approve(?=\s+-)"
)  # the flags that are unambiguous in prose: `approve` counts only when an option follows it
_BRACE_FRAGMENTS = ("--", "appro", "cap", "paid")


def _brace_list(word: str) -> bool:
    """Whether the word holds a brace expansion bash would perform (`{a,b}` or `{x..y}`, nested too). A `${...}` is a
    frame of its own, so a comma inside it never makes the braces around it a list and its `}` never closes one. One
    pass over the text, no string built; more than 64 levels deep counts as a brace expansion."""
    frames: list[int] = []  # 0: a ${...}, 1: a list so far, 2: a list that has a separator
    i = 0
    while i < len(word):
        c = word[i]
        if c == "\\":
            i += 2
            continue
        if c == "{":
            if len(frames) >= 64:
                return True
            frames.append(0 if i > 0 and word[i - 1] == "$" else 1)
        elif c == "}" and frames:
            if frames.pop() == 2:
                return True
        elif frames and frames[-1] and (c == "," or (c == "." and word[i + 1 : i + 2] == ".")):
            frames[-1] = 2
        i += 1
    return False


def _has_brace_word(norm: str) -> bool:
    """A word on the line that bash may brace-expand: an unquoted brace list, or any word holding a brace that is only
    partly quoted. A word that is one quoted string is not expanded by the shell."""
    tokens = _lex(_strip_comment(norm))
    if tokens is None:
        return "{" in norm and _brace_list(norm)
    return any(
        not t.op
        and "{" in t.value
        and not (t.quoted and not t.mixed)  # a word that is one quoted string is not brace-expanded
        and (t.mixed or _brace_list(t.value))  # a partly quoted word still may be: any brace in it counts
        for t in tokens
    )


def _brace_word_risk(low: str) -> bool:
    """For text with no lines (an oversized event): a brace expansion in a word that holds `--`, `appro`, `cap` or
    `paid`, so a risk token could be spelled by it. A word longer than LINE_CAP that holds a brace counts."""
    return any(
        "{" in word and any(f in word for f in _BRACE_FRAGMENTS) and (len(word) > LINE_CAP or _brace_list(word))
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
    if len(norm) > LINE_CAP:
        return ("$" in norm or "`" in norm) and bool(_RISK_OPTION.search(low) or "{" in norm)
    if not _expands(norm):
        return False
    word = bool(_RISK_OPTION.search(low))
    brace = _has_brace_word(norm)
    if (word or brace) and _expansion_at_command(norm):
        return True
    if (_RISK_FLAG.search(low) or brace) and _expansion_past_first_word(norm):
        return True
    return word and bool(_SHELL_C.search(low) and _DOLLAR.search(norm))


def _gemini_expansion(text: str, low: str, names: set[str]) -> bool:
    """A command segment that holds the word `gemini` (or the vendor host, an SDK or the paid config) and, in that same
    segment, a variable the brief assigns or any other expansion. A segment ends at `; | & ( ) < >`, so an expansion in
    another command is not counted, however near. When the lexer cannot read the line, the whole line is the segment."""
    marker = bool(PAID_CONFIG.search(low) or VENDOR_HOST in low or SDK.search(low))
    tokens = _lex(text)
    if tokens is None:
        return (marker or bool(re.search(r"(?<![\w/.-])gemini(?![\w/.-])", low))) and (
            _expands(text) or any(m.group(1) in names for m in _REFERENCE.finditer(text))
        )
    segments: dict[int, list[Tok]] = {}
    segment = 0
    for t in tokens:
        if t.op:
            if _breaks(t.value):
                segment += 1
            continue
        segments.setdefault(segment, []).append(t)
    for words in segments.values():
        if not (marker or any(_core(t.value) == "gemini" for t in words)):
            continue
        for t in words:
            if _DOLLAR.search(t.value) or any(m.group(1) in names for m in _REFERENCE.finditer(t.value)):
                return True
    return marker and _expands(text)


def _flows(lines: list[str], tick: Callable[[], None]) -> list[Construct]:
    """The constructs that hide where a command comes from. Time is checked once per line; nothing is expanded."""
    found: list[Construct] = []
    stripped: list[str] = []
    names: set[str] = set()
    for line in lines:
        tick()
        text = _strip_comment(line)
        stripped.append(text)
        for pattern in (_ASSIGNED, _PRINTF_NAME, _LOOP_NAME, _READ_NAME):
            names.update(m.group(1) for m in pattern.finditer(text))
    if len(names) > MAX_VARIABLES:
        return [("more variables than can be followed", 1, "always")]
    for number, text in enumerate(stripped, 1):
        if not text.strip():
            continue
        views = _views(text)
        low = views[2]
        value = [m.group(1) for m in _REFERENCE.finditer(text)]
        refers = any(name in names for name in value)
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
            elif _expands(text[m.end() :].split(None, 1)[0] if text[m.end() :].strip() else ""):
                found.append(("an assignment from an expansion", number, "standalone"))
        at_command = _expansion_at_command(views[0])
        if _risk_line(views[0], low):
            found.append(
                ("a Gemini option or action on a line whose command is built by an expansion", number, "always")
            )
        concealed = bool(CONCEAL.search(text.lower()))
        expands = _expands(text)
        option = bool(_GEMINI_OPTION.search(low))
        # independent checks: every one that holds is recorded, and the brief-wide gating picks what counts
        if at_command and (refers or concealed):
            found.append(("a variable or escape sequence that is the command", number, "flow"))
        if at_command:
            found.append(("an expansion that is the command", number, "weak"))
        if _gemini_expansion(text, low, names):
            found.append(("a variable or expansion on a line that names Gemini", number, "flow"))
        if refers and gemini_line:
            found.append(("a variable in a Gemini command line", number, "flow"))
        if expands and option:
            found.append(("an expansion in a Gemini command line", number, "weak"))
        if concealed and (gemini_line or option or _GEMINI_WORD.search(low)):
            found.append(("an escape sequence on a Gemini line", number, "flow"))
    return found


def _findings(
    prompt: str, check: ApprovalCheck | None, terms: TermsSource, deadline: float | None
) -> list[tuple[str, str]]:
    def tick() -> None:
        if deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("the Gemini check ran out of time")

    tick()
    joined = _join(prompt)
    lines = joined.splitlines()
    whole = "\n".join(_views(line)[2] for line in lines)
    runtime_scan = bool(re.search(r"\bgemini\b", whole)) and bool(
        re.search(r"(?<![\w-])(?:ask|approve|paid-dryrun|paid)(?![\w-])|--paid", whole)
    )
    steps: list[Step] = []
    flags: dict[str, int] = {}
    materials: list[str] = []
    budget = [MAX_CANDIDATES]
    constructs = _flows(lines, tick)
    named = bool(re.search(r"\bsafo\b", whole) and re.search(r"\bgemini\b", whole))
    surface = bool(
        re.search(r"\b(?:safo|gemini)\b", whole)
        or PAID_CONFIG.search(whole)
        or VENDOR_HOST in whole
        or SDK.search(whole)
        or CONCEAL.search(joined.lower())
    )
    weak_on = named
    standalone_on = named and bool(_PAID_TOKEN.search(whole))
    for name, number, kind in constructs:
        if (
            kind == "always"
            or (kind == "flow" and surface)
            or (kind == "weak" and weak_on)
            or (kind == "standalone" and standalone_on)
        ):
            steps.append(
                Step(
                    unreadable=True,
                    line=number,
                    why=f"the brief uses {name}, so it cannot be read as one command; a Gemini command built from "
                    "variables, escapes or substitutions is blocked by design: write one plain command",
                )
            )
            break
    for number, line in enumerate(lines, 1):
        tick()
        if len(line) > LINE_CAP:
            if relevant(line):
                steps.append(
                    Step(
                        unreadable=True,
                        line=number,
                        why=f"the line is longer than {LINE_CAP} characters and mentions Gemini, so it was not read; "
                        "put it on a shorter line",
                    )
                )
                if "generativelanguage" in line.lower() or "genai" in line.lower():
                    flags.setdefault("vendor", number)
            continue
        _scan_line(number, line, steps, flags, materials, budget, runtime_scan)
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
SHELL_DECODED = "encoded content and a possible execution target in one command"
SHELL_TOOL = "a secret tool run with a shell expansion"
SHELL_BROKER_MODULE = "the broker client module run directly"
SHELL_UNVERIFIED = "a command that could not be checked in time"
SHELL_CAP = 64 * 1024  # a command longer than this is denied unread: no normalization runs on it
_SHELL_KEY = re.compile(r"gemini[\W_]*api[\W_]*key")
_SHELL_PROJECT = re.compile(r"(?<![\w-])image-gen(?![\w-])")
_SHELL_CONFIG = re.compile(r"(?<![\w-])prd(?![\w-])")
_SECRET_TOOL = re.compile(r"(?<![\w.-])doppler(?![\w-])")
_EXECUTING_NETWORK_TOOLS = frozenset(
    {
        "bun",
        "deno",
        "go",
        "nc",
        "ncat",
        "node",
        "nodejs",
        "perl",
        "php",
        "powershell",
        "pwsh",
        "ruby",
        "socat",
        "ssh",
        "telnet",
    }
)
_NETWORK_TOOL_NAMES = _EXECUTING_NETWORK_TOOLS | frozenset(
    {"aria2c", "curl", "http", "httpie", "https", "lwp-request", "openssl", "wget"}
)
_NETWORK_TOOL = re.compile(
    rf"(?<![\w.-])(?:{'|'.join(sorted(map(re.escape, _NETWORK_TOOL_NAMES)))}|python[\d.]*)(?![\w-])"
)
_SHELL_DECODER = re.compile(
    r"\b(?:base64|b64decode|unhexlify|fromhex|atob|openssl|xxd|basenc|uudecode|decode(?=\s*\())\b"
    r"|\bpack\s*\(\s*['\"]H\*|\\(?:x[0-9a-fA-F]{2}|[0-7]{3})",
    re.IGNORECASE,
)
MAX_SHELL_DECODERS = 32
_DECODE_COMMANDS = frozenset({"base64", "basenc", "openssl", "xxd", "uudecode", "printf", "echo"})
_SHELL_DECODER_NAME = rf"\b(?:{'|'.join(sorted(map(re.escape, _DECODE_COMMANDS)))})\b"
_INLINE_INTERPRETERS = frozenset({"python", "perl", "ruby", "node", "nodejs", "php"})
_INLINE_DECODER_PREFILTER = re.compile(
    r"(?:^|[;&|()\n]\s*)(?:[^\s;&|()]+/)?(?:python[\d.]*\s+[^;&|()\n]*-[^-\s]*c"
    r"|(?:perl|ruby|node|nodejs)[\d.]*\s+[^;&|()\n]*-[^-\s]*[eE]|php[\d.]*\s+[^;&|()\n]*-[^-\s]*r)",
    re.IGNORECASE,
)
_STRING_DECODER = r"\b(?:base64|b64decode|unhexlify|fromhex|atob|xxd|uudecode)\b|\bdecode\s*\(|\bpack\s*\(\s*['\"]H\*"
_DECODE_DATA_COMMANDS = _DECODE_COMMANDS | frozenset(
    {
        "cat",
        "cd",
        "cp",
        "cut",
        "date",
        "false",
        "grep",
        "head",
        "id",
        "ls",
        "mkdir",
        "mv",
        "pwd",
        "read",
        "rm",
        "sleep",
        "tail",
        "tee",
        "test",
        "touch",
        "tr",
        "true",
        "uniq",
        "wc",
    }
)
_DYNAMIC_SHELL_MARKER = re.compile(r"[$`'\"\\*?\[\]{}~]|[<>]\(|<<")
_COMMAND_ASSIGNMENT = r"(?:^|[;&|()\n]\s*)[A-Za-z_]\w*\+?="
_DECODE_SINKS = _EXECUTING_NETWORK_TOOLS | frozenset(
    {
        ".",
        "ash",
        "at",
        "awk",
        "bash",
        "batch",
        "builtin",
        "busybox",
        "cc",
        "cmake",
        "command",
        "coproc",
        "crontab",
        "csh",
        "dash",
        "env",
        "eval",
        "exec",
        "expect",
        "fish",
        "gawk",
        "gcc",
        "groovy",
        "java",
        "jshell",
        "julia",
        "ksh",
        "lua",
        "luajit",
        "make",
        "mawk",
        "mksh",
        "nawk",
        "npm",
        "npx",
        "pip",
        "python",
        "r",
        "rc",
        "rscript",
        "scala",
        "screen",
        "script",
        "sh",
        "source",
        "tcc",
        "tclsh",
        "tcsh",
        "time",
        "tmux",
        "trap",
        "uv",
        "watch",
        "wish",
        "xargs",
        "zsh",
    }
)
_SHELL_DECODE_SINK = re.compile(
    rf"(?:\b(?:{'|'.join(sorted(map(re.escape, _DECODE_SINKS - {'.'})))})[\d.]*(?![\w-])|(?<!\S)\.(?=\s))",
    re.IGNORECASE,
)
PREFILTER += (("shell decoder", _SHELL_DECODER), ("shell decode sink", _SHELL_DECODE_SINK))


def _decoder_word(unit: shellunits.Unit, index: int, tick: Callable[[], None]) -> bool:
    value = unit.words[index].value
    if value is None:
        return False
    command = value.rsplit("/", 1)[-1].lower()
    if command not in _DECODE_COMMANDS:
        command = re.sub(r"\d+(?:\.\d+)*$", "", command)
    if command not in _DECODE_COMMANDS and command not in _INLINE_INTERPRETERS:
        return False
    if command in {"base64", "basenc", "openssl", "xxd", "uudecode"}:
        return True
    has_c = False
    has_e = False
    has_percent_b = False
    dynamic_argument = False
    for word in unit.words[index + 1 :]:
        tick()
        dynamic_argument = dynamic_argument or word.value is None
        if word.value is not None and word.value.startswith("-") and not word.value.startswith("--"):
            flags = word.value[1:].lower()
            has_c = has_c or "c" in flags
            has_e = has_e or "e" in flags
        if word.value is not None:
            has_percent_b = has_percent_b or re.search(r"%(?:[-+ #0]*\d*(?:\.\d+)?)?b", word.value) is not None
    arguments = unit.words[index + 1 :]
    escaped_arguments: list[bool] = []
    for word in arguments:
        tick()
        text = word.value if word.value is not None else word.raw
        escaped_arguments.append(re.search(r"\\[^\n]", text) is not None)
    if command == "printf":
        format_index = 0
        while format_index < len(arguments):
            value = arguments[format_index].value
            if value == "-v" and format_index + 1 < len(arguments):
                format_index += 2
                continue
            if value == "--":
                format_index += 1
                break
            if value is not None and value.startswith("-"):
                format_index += 1
                continue
            break
        format_escaped = format_index < len(escaped_arguments) and escaped_arguments[format_index]
        percent_b_argument_escaped = has_percent_b and any(escaped_arguments[format_index + 1 :])
        return format_escaped or percent_b_argument_escaped or (has_percent_b and dynamic_argument)
    if command == "echo":
        return has_e and (any(escaped_arguments) or dynamic_argument)
    inline_flag = has_c if command == "python" else has_e
    if command == "php":
        inline_flag = any(
            word.value is not None and word.value.startswith("-") and "r" in word.value[1:]
            for word in unit.words[index + 1 :]
        )
    return inline_flag


def _makes_executable(unit: shellunits.Unit) -> bool:
    """Whether chmod/install in this unit requests any executable mode."""
    values = [word.value for word in unit.words]
    if not values or any(value is None for value in values):
        return False
    words = [value for value in values if value is not None]
    names = [word.rsplit("/", 1)[-1].lower() for word in words]
    if "chmod" in names:
        index = names.index("chmod")
        return any(re.search(r"(?:^|[ugoa,+-])\+[^ ]*x|^[0-7]*[1357][0-7]*$", word) for word in words[index + 1 :])
    if "install" not in names:
        return False
    index = names.index("install")
    modes = [words[pos + 1] for pos in range(index + 1, len(words) - 1) if words[pos] in {"-m", "--mode"}]
    modes.extend(word.split("=", 1)[1] for word in words[index + 1 :] if word.startswith("--mode="))
    if not modes:
        return True  # install's default mode is executable
    return any(re.fullmatch(r"[0-7]*[1357][0-7]*", mode) is not None or "x" in mode for mode in modes)


def _decoded_to_shell(command: str, tick: Callable[[], None]) -> bool:
    """True when a decoder and a possible execution sink occur anywhere in the submitted command."""
    has_continuation = "\\\n" in command
    try:
        joined = shellunits._join_continuations(command)
    except shellunits.Unreadable:
        joined = command
    stripped = _strip(joined)
    decoder_prefilter = (
        _SHELL_DECODER.search(joined) is not None
        or _SHELL_DECODER.search(stripped) is not None
        or _INLINE_DECODER_PREFILTER.search(stripped) is not None
    )
    prefilter_sink = _SHELL_DECODE_SINK.search(joined) is not None or _SHELL_DECODE_SINK.search(stripped) is not None
    word_building_syntax = (
        _DYNAMIC_SHELL_MARKER.search(command) is not None
        or re.search(_COMMAND_ASSIGNMENT, command) is not None
        or any(ord(char) < 32 or ord(char) > 126 for char in command)
    )
    dynamic = _DYNAMIC_SHELL_MARKER.search(joined) is not None
    if not decoder_prefilter and not word_building_syntax:
        return False
    try:
        counter = shellunits._Counter()
        units = shellunits.parse(command, counter, tick)
        for unit in units:
            tick()
            for heredoc in unit.heredocs:
                tick()
                units.extend(shellunits.parse(heredoc.body, counter, tick, 1))
    except shellunits.Unreadable:
        possible_decoder = decoder_prefilter or has_continuation or word_building_syntax
        return possible_decoder and (prefilter_sink or dynamic)
    decoders = 0
    decoder = False
    sink = False
    static_sink = False
    dynamic_command = False
    dynamic_units: set[int] = set()
    inline_decoder_units: set[int] = set()
    dynamic_inline_code_units: set[int] = set()
    decoder_units: set[int] = set()
    for unit in units:
        tick()
        if any(word.value is None for word in unit.words):
            dynamic_units.add(id(unit))
        command_words = list(unit.words)
        while command_words and re.match(r"[A-Za-z_]\w*\+?=", command_words[0].raw):
            tick()
            command_words = command_words[1:]
        if not command_words or command_words[0].value == "":
            sink = True
        for index, word in enumerate(unit.words):
            tick()
            if re.search(r"\$'[^']*\\[^\n]", word.raw) is not None:
                decoder = True
                decoders += 1
                decoder_units.add(id(unit))
            if word.value is None:
                continue
            name = word.value.rsplit("/", 1)[-1].lower()
            unversioned = re.sub(r"\d+(?:\.\d+)*$", "", name)
            decoder_word = _decoder_word(unit, index, tick)
            if decoder_word and unversioned in _INLINE_INTERPRETERS:
                inline_decoder_units.add(id(unit))
                if any(part.value is None for part in unit.words[index + 1 :]):
                    dynamic_inline_code_units.add(id(unit))
                values = " ".join(part.value if part.value is not None else part.raw for part in unit.words)
                if re.search(_STRING_DECODER, values, re.IGNORECASE) is not None:
                    sink = True
            elif name in _DECODE_SINKS or unversioned in _DECODE_SINKS:
                sink = True
                static_sink = True
            if _SHELL_DECODER.search(word.value) is not None or decoder_word:
                decoder = True
                decoders += 1
                decoder_units.add(id(unit))
            if decoders > MAX_SHELL_DECODERS:
                return True
            if decoder and sink:
                return True
        if decoder and sink:
            return True
        if _makes_executable(unit):
            sink = True
    dynamic_pipe = any(
        sum(id(unit) in dynamic_units for unit in units if unit.pipe == pipe) > 1
        for pipe in {unit.pipe for unit in units}
    )
    dynamic_command_units = dynamic_units - inline_decoder_units - decoder_units
    dynamic_command = bool(dynamic_command_units) and (decoder or static_sink or dynamic_pipe)
    if dynamic_command:
        sink = True
        decoder = decoder or static_sink or dynamic_pipe
    try:
        effects: list[shellunits.Eff] = []
        for unit in units:
            shellunits.effective(unit, counter, tick, 0, effects)
    except shellunits.Unreadable:
        return decoder and (sink or prefilter_sink or dynamic)
    non_data_units = {
        id(effect.unit)
        for effect in effects
        if (re.sub(r"\d+(?:\.\d+)*$", "", effect.cmd.lower()) or effect.cmd.lower())
        not in _DECODE_DATA_COMMANDS | _INLINE_INTERPRETERS
    }
    for effect_index, effect in enumerate(effects):
        tick()
        name = effect.cmd.lower()
        if name not in _DECODE_DATA_COMMANDS and name not in _INLINE_INTERPRETERS:
            name = re.sub(r"\d+(?:\.\d+)*$", "", name)
        if not name:
            continue
        command_paths = [
            word.value
            for word in effect.unit.words
            if word.value is not None and "/" in word.value and word.value.rsplit("/", 1)[-1] == effect.cmd
        ]
        if command_paths or _makes_executable(effect.unit):
            sink = True
        if id(effect.unit) in inline_decoder_units and name in _INLINE_INTERPRETERS:
            other_decoder = bool(decoder_units - {id(effect.unit)})
            shares_pipe = any(
                other.unit.pipe == effect.unit.pipe and other.unit is not effect.unit for other in effects
            )
            reads_stdin = bool(
                effect.unit.heredocs
                or effect.unit.herestrings
                or any(op.startswith("<") for op, _word in effect.unit.redirs)
                or any(prior.unit.pipe == effect.unit.pipe for prior in effects[:effect_index])
            )
            dynamic_code_beside_execution = id(effect.unit) in dynamic_inline_code_units and (
                other_decoder or shares_pipe or reads_stdin or bool(non_data_units)
            )
            if dynamic_code_beside_execution:
                sink = True
            if not dynamic_code_beside_execution and not other_decoder and not reads_stdin and not non_data_units:
                continue
        if name not in _DECODE_DATA_COMMANDS:
            sink = True
    return decoder and sink


def shell_command_class(command: str, deadline: float | None = None) -> str | None:
    """The fixed phrase class of what makes one Bash command a direct route to the vendor API or its key, or None when
    it is fine. Fails closed: past the deadline it answers SHELL_UNVERIFIED.

    A decoder and a possible execution target anywhere in the same command is always SHELL_DECODED, independent of
    protected words.
    The default is the old denial (#388): the secret tool with a project or config name, an expansion or a backtick, a
    word built from escapes, or a project or config name by itself, anywhere in the command. It is relaxed only on a
    positive proof from `safo.shellproof`: the protected words sit in comments, or the whole command is made of
    allowlisted text commands and they sit in quoted arguments, paths or here-document bodies. The vendor host, the SDK,
    the key variable and the broker module are never relaxed. A form the proof does not model keeps the denial."""

    def tick() -> None:
        if deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("the shell check ran out of time")

    if len(command) > SHELL_CAP:
        return SHELL_UNVERIFIED  # before any normalization: the cost of the check never depends on a hostile length
    try:
        tick()
        fixed = _classify(command, tick, soft=False)
        if fixed == SHELL_BROKER_MODULE:
            return fixed
        if _decoded_to_shell(command, tick):
            return SHELL_DECODED
        found = _classify(command, tick, soft=True)
        if found is None or _classify(command, tick, soft=False) is not None:
            return found
        parsed = shellproof.parse(command, tick)  # None: a form the proof does not model, so it proves nothing
        if parsed is not None and parsed.pure():
            return None
        if found in (SHELL_BUILT, SHELL_TOOL) and _simple_line(command) and _shellunits_clears(command, tick):
            return None  # the old words-anywhere answer only narrows: one simple command, no real invocation of a tool
        if parsed is not None and parsed.writes_no_file():
            # the names sit only in comments, which no shell runs: relaxed only when what is left is one simple command
            stripped = parsed.without_comments()
            if _simple_line(stripped) and _classify(stripped, tick, soft=True) is None:
                return None
        return found
    except TimeoutError:
        return SHELL_UNVERIFIED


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
    built = bool(CONCEAL.search(command.lower()) or CONCEAL.search(_join(command).lower()))
    if soft and found is None and built and (network or secret_tool):
        found = SHELL_BUILT
    if soft and found is None and secret_tool and (_DOLLAR.search(command) or "`" in command):
        found = SHELL_TOOL
    if found is None and broker_module_route(views, tick):
        found = SHELL_BROKER_MODULE
    return found
