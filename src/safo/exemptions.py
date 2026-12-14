# SPDX-License-Identifier: Apache-2.0
"""Owner-signed exemptions for the dispatch guard (#1084): the narrow way to say "this one false positive is fine".

The file is `~/.config/safo/exemptions.yaml` (`$SAFO_EXEMPTIONS` names another absolute path). Each entry
exempts ONE guard rule for ONE scope (an exact brief digest, an issue reference, or a literal substring of the brief)
until a date at most 30 days ahead. An entry counts only when it carries an OpenSSH signature by an enrolled approval
key, made over every field of the entry. The code that adds entries (`safo exempt add`) needs a terminal and a key
touch, and the guard verifies the signature each time it honors an entry, so a file edited by anything else grants
nothing.

Fail closed, never silent: a file that cannot be read or does not parse exempts nothing and says so; an entry that is
expired, unsigned, badly signed, for an unknown rule or for a rule that can never be exempted is ignored and logged.
No message made here carries a value from the file, only fixed words and positions.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import hashlib
import os
import re
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from safo import hooks
from safo.errors import ConfigError
from safo.guardlog import RULE_IDS, config_dir

PURPOSE = "safo-exemption-v1"
FILE_NAME = "exemptions.yaml"
ENV_PATH = "SAFO_EXEMPTIONS"
MAX_FILE_BYTES = 262_144
MAX_ENTRIES = 64
MAX_SUBSTRING = 200
MAX_REASON = 300
MAX_DAYS = 30
SIGNATURE_BYTES = 4096
MATCH_KINDS = ("digest", "issue", "substring")
TOP_KEYS = {"version", "exemptions"}
ENTRY_KEYS = {"rule", "match", "value", "reason", "expires", "created", "created_by", "signature"}
REQUIRED_KEYS = ENTRY_KEYS - {"signature"}
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_CREATOR = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")

# Rules that no entry can ever exempt: the guard's always-block set (paid use of the vendor API, private material for
# the free tier, an unavailable or missing approval) plus the two rules that stand in for an approval check: the
# maintainer's recorded OK for a gated model, and a model the guard cannot name (which might be a gated one).
NEVER_EXEMPT = (*hooks.ALWAYS_BLOCK, hooks.APPROVAL, hooks.UNKNOWN_MODEL)
EXEMPTABLE = tuple(rule for rule in RULE_IDS if rule not in NEVER_EXEMPT)

NOTICE_INVALID = (
    "SAFO exemptions: the exemptions file is unreadable or invalid, so no exemption applies (run safo exempt list)"
)
NOTICE_IGNORED = "SAFO exemptions: {} entr{} in the exemptions file ignored (run safo exempt list)"
NOTICE_EXEMPTED = "SAFO exemptions: rule {} allowed by an owner-signed exemption"
FILE_WRITE_DENIAL = (
    "safo exemptions: this call would change the owner's guard exemptions file; only the owner changes it, at a "
    "terminal, with safo exempt, so the call is denied"
)
DENIAL_CODE = "exemption-write"  # the guard diagnostic of that denial


class ExemptionFileError(ValueError):
    """The file as a whole cannot be trusted; the message is fixed text, never a value from the file."""


@dataclasses.dataclass(frozen=True)
class Entry:
    rule: str
    match: str
    value: str
    reason: str
    expires: dt.date
    created: dt.date
    created_by: str
    signature: str
    position: int

    def payload(self) -> str:
        from safo import geminisign

        return geminisign.canonical(
            {
                "version": 1,
                "purpose": PURPOSE,
                "rule": self.rule,
                "match": self.match,
                "value": self.value,
                "reason": self.reason,
                "expires": self.expires.isoformat(),
                "created": self.created.isoformat(),
                "created_by": self.created_by,
            }
        )

    @property
    def ident(self) -> str:
        return hashlib.sha256(self.payload().encode("ascii")).hexdigest()[:12]


@dataclasses.dataclass(frozen=True)
class Loaded:
    entries: tuple[Entry, ...] = ()  # the entries that may apply (their signatures are still unchecked)
    everything: tuple[Entry, ...] = ()  # every entry that parsed, ignored ones too (for list and remove)
    ignored: tuple[tuple[int, str], ...] = ()  # (position, fixed reason) of each entry left out of `entries`
    file_problem: str = ""  # file-level: nothing applies
    present: bool = False

    @property
    def problems(self) -> tuple[str, ...]:
        return tuple(f"entry {number}: {why}, ignored" for number, why in self.ignored)


def default_path(env: Mapping[str, str]) -> Path | None:
    given = env.get(ENV_PATH, "")
    if given:
        path = Path(given)
        return path if path.is_absolute() and "\x00" not in given else None
    folder = config_dir(env)
    return folder / FILE_NAME if folder else None


def _date(value: object) -> dt.date:
    if type(value) is dt.date:
        return value
    if type(value) is not str or _DATE.fullmatch(value) is None:
        raise ExemptionFileError("a date is not an ISO date (YYYY-MM-DD)")
    try:
        return dt.date.fromisoformat(value)
    except ValueError:
        raise ExemptionFileError("a date is not a real date") from None


def _text(value: object, name: str, limit: int, *, allow_empty: bool = False) -> str:
    if type(value) is not str or len(value) > limit or (not value and not allow_empty):
        raise ExemptionFileError(f"{name} is missing, not text, empty or too long")
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ExemptionFileError(f"{name} holds a control character")
    return value


def _parse_entry(raw: object, position: int) -> Entry:
    if type(raw) is not dict:
        raise ExemptionFileError(f"entry {position} is not a mapping")
    extra = set(raw) - ENTRY_KEYS
    if extra:
        raise ExemptionFileError(f"entry {position} has an unknown key")
    missing = REQUIRED_KEYS - set(raw)
    if missing:
        raise ExemptionFileError(f"entry {position} lacks a required key (expires is required)")
    signature = raw.get("signature", "")
    if type(signature) is not str or len(signature) > SIGNATURE_BYTES:
        raise ExemptionFileError(f"entry {position}: the signature is not text or is too long")
    match = raw["match"]
    if match not in MATCH_KINDS:
        raise ExemptionFileError(f"entry {position}: match must be digest, issue or substring")
    value = _text(raw["value"], f"entry {position}: value", MAX_SUBSTRING)
    if match == "digest" and _HEX64.fullmatch(value) is None:
        raise ExemptionFileError(f"entry {position}: a digest is 64 lowercase hex characters")
    if match == "issue":
        from safo import tracking

        if tracking.GITHUB_REF.fullmatch(value) is None:
            raise ExemptionFileError(f"entry {position}: an issue is OWNER/REPO#N")
    if match == "substring" and not value.strip():
        raise ExemptionFileError(f"entry {position}: a substring is not blank")
    rule = _text(raw["rule"], f"entry {position}: rule", 64)
    creator = _text(raw["created_by"], f"entry {position}: created_by", 64)
    if _CREATOR.fullmatch(creator) is None:
        raise ExemptionFileError(f"entry {position}: created_by is one plain lowercase name")
    return Entry(
        rule=rule,
        match=match,
        value=value,
        reason=_text(raw["reason"], f"entry {position}: reason", MAX_REASON),
        expires=_date(raw["expires"]),
        created=_date(raw["created"]),
        created_by=creator,
        signature=signature,
        position=position,
    )


def parse(text: str, today: dt.date) -> Loaded:
    """Entries from the file's text. A structural problem anywhere raises nothing: it returns `file_problem`, and no
    entry applies. A problem with one entry's meaning (expired, unknown or never-exempt rule, dated too far ahead)
    drops that entry and is listed in `problems`; signatures are checked later, only for an entry that could apply."""
    from safo.schema import _safe_load

    try:
        data = _safe_load(text, "exemptions file")
    except ConfigError:
        return Loaded(
            file_problem="the file is not valid YAML, or repeats a key, or uses an alias or anchor", present=True
        )
    if type(data) is not dict or set(data) != TOP_KEYS or data["version"] != 1 or type(data["version"]) is not int:
        return Loaded(file_problem="the top level must be exactly version: 1 and exemptions: [...]", present=True)
    rows = data["exemptions"]
    if type(rows) is not list or len(rows) > MAX_ENTRIES:
        return Loaded(file_problem=f"exemptions must be a list of at most {MAX_ENTRIES} entries", present=True)
    entries: list[Entry] = []
    ignored: list[tuple[int, str]] = []
    try:
        parsed = [_parse_entry(row, number) for number, row in enumerate(rows, 1)]
    except ExemptionFileError as err:
        return Loaded(file_problem=str(err), present=True)
    keys = [(e.rule, e.match, e.value) for e in parsed]
    if len(set(keys)) != len(keys):
        return Loaded(file_problem="two entries repeat the same rule, match and value", present=True)
    for entry in parsed:
        why = problem_with(entry, today)
        if why:
            ignored.append((entry.position, why))
        else:
            entries.append(entry)
    return Loaded(tuple(entries), tuple(parsed), tuple(ignored), "", True)


def problem_with(entry: Entry, today: dt.date) -> str:
    """Why an entry that parsed cannot apply today, in fixed words, or "" when nothing is wrong with it."""
    if entry.rule not in RULE_IDS:
        return "unknown rule"
    if entry.rule in NEVER_EXEMPT:
        return "this rule can never be exempted"
    if entry.created > today:
        return "created in the future"
    if entry.expires < entry.created:
        return "expires before it was created"
    if entry.expires < today:
        return "expired"
    if entry.expires > today + dt.timedelta(days=MAX_DAYS) or entry.expires > entry.created + dt.timedelta(
        days=MAX_DAYS
    ):
        return f"expires more than {MAX_DAYS} days ahead"
    if not entry.signature:
        return "unsigned"
    return ""


def _read_file(path: Path) -> bytes:
    from safo.trust import TooLargeError, read_trusted_regular_file

    try:
        return read_trusted_regular_file(path, MAX_FILE_BYTES)
    except TooLargeError:
        raise ExemptionFileError("the file is larger than the size limit") from None
    except (ConfigError, OSError):
        raise ExemptionFileError(
            "the file cannot be read, or is not a regular file owned by you and closed to others"
        ) from None


def load(path: Path | None, today: dt.date) -> Loaded:
    """The whole file's state. An absent file is `present=False` and silent; anything else wrong is a problem."""
    if path is None:
        return Loaded(file_problem="no exemptions path could be worked out", present=True)
    try:
        os.lstat(path)
    except FileNotFoundError:
        return Loaded()
    except OSError:
        return Loaded(file_problem="the file cannot be read", present=True)
    try:
        raw = _read_file(path)
        text = raw.decode("utf-8")
    except ExemptionFileError as err:
        return Loaded(file_problem=str(err), present=True)
    except UnicodeError:
        return Loaded(file_problem="the file is not UTF-8 text", present=True)
    return parse(text, today)


def brief_digest(prompt: str) -> str:
    """The digest an entry's `digest` scope names: SHA-256 of the exact prompt text, UTF-8, as lowercase hex."""
    return hashlib.sha256(prompt.encode("utf-8", "surrogatepass")).hexdigest()


def applies(entry: Entry, prompt: str) -> bool:
    """Whether the entry's scope covers this brief. A literal compare in every case; no pattern is ever compiled."""
    if entry.match == "digest":
        return brief_digest(prompt) == entry.value
    if entry.match == "substring":
        return entry.value in prompt
    from safo import tracking

    ref = tracking.parse(prompt)
    return ref is not None and ref.tracker == "github" and ref.text == entry.value


def signature_ok(
    entry: Entry,
    verify: Callable[..., Any] | None = None,
    *,
    deadline: float | None = None,
    now: dt.datetime | None = None,
) -> bool:
    """True only when an enrolled approval key signed exactly this entry. Every refusal is False; none escapes."""
    from safo import gemini, geminisign

    check = verify or geminisign.verify
    trust = geminisign.Trust(hooks.MODEL_SIGNERS, hooks.MODEL_REVOKED)
    try:
        check(
            trust,
            entry.payload().encode("ascii"),
            entry.signature,
            namespace=geminisign.MODEL_APPROVAL_NAMESPACE,
            **({"deadline": deadline} if deadline is not None else {}),
            **({"now": now} if now is not None else {}),
        )
    except (gemini.RefusedError, OSError, ValueError, UnicodeError):
        return False
    return True


@dataclasses.dataclass(frozen=True)
class Outcome:
    verdict: hooks.Verdict
    exempted: tuple[str, ...] = ()
    notices: tuple[tuple[str, str], ...] = ()  # (visible text, log diagnostic)


def apply(
    verdict: hooks.Verdict,
    prompt: str,
    env: Mapping[str, str],
    today: dt.date,
    *,
    deadline: float | None = None,
    verify: Callable[..., Any] | None = None,
    path: Path | None = None,
) -> Outcome:
    """Remove from `verdict` the rules an owner-signed entry exempts. Does nothing, and costs nothing, for a clean
    verdict. Any rule that can never be exempted leaves the whole verdict alone. Every failure leaves it alone too."""
    rules = verdict.rules
    if not rules:
        return Outcome(verdict)
    if any(rule in NEVER_EXEMPT for rule in rules):
        return Outcome(verdict)
    loaded = load(path if path is not None else default_path(env), today)
    notices: list[tuple[str, str]] = []
    if loaded.file_problem:
        return Outcome(verdict, (), ((NOTICE_INVALID, "exemption-ignored"),))
    if loaded.problems:
        count = len(loaded.problems)
        notices.append((NOTICE_IGNORED.format(count, "y" if count == 1 else "ies"), "exemption-ignored"))
    covered: set[str] = set()
    for rule in rules:
        for entry in loaded.entries:
            if entry.rule != rule or not applies(entry, prompt):
                continue
            if deadline is not None and time.monotonic() >= deadline:
                notices.append(
                    ("SAFO exemptions: ran out of time checking a signature, so none applies", "exemption-ignored")
                )
                return Outcome(verdict, (), tuple(notices))
            if signature_ok(entry, verify, deadline=deadline, now=dt.datetime.now(dt.UTC)):
                covered.add(rule)
                break
            notices.append(
                (f"SAFO exemptions: entry {entry.position} has no valid owner signature, ignored", "exemption-ignored")
            )
    if not covered:
        return Outcome(verdict, (), tuple(notices))
    remaining = [i for i, rule in enumerate(rules) if rule not in covered]
    exempted = tuple(rule for rule in rules if rule in covered)
    if not remaining:
        kept = dataclasses.replace(verdict, rules=(), reasons=())
    elif len(verdict.reasons) == len(rules):
        kept = dataclasses.replace(
            verdict,
            rules=tuple(rules[i] for i in remaining),
            reasons=tuple(verdict.reasons[i] for i in remaining),
        )
    else:
        return Outcome(verdict, (), tuple(notices))  # reasons that do not line up with rules: no partial change
    notices.append((NOTICE_EXEMPTED.format(", ".join(exempted)), "exempted"))
    return Outcome(kept, exempted, tuple(notices))


# -- refusing agent writes to the file -----------------------------------------------------------------------------

WRITE_TOOLS = ("Edit", "Write", "MultiEdit", "NotebookEdit")
_READ_ONLY = re.compile(
    r"(?:cat|head|tail|less|stat|wc|ls)(?: +-[A-Za-z0-9]+(?: +[0-9]+)?)* +"
    r"[^\s;&|<>`$()\\'\"*?\[\]{}~!]*exemptions\.yaml"
)


def _same(candidate: object, target: Path) -> bool:
    if type(candidate) is not str or not candidate or "\x00" in candidate:
        return False
    try:
        return os.path.realpath(os.path.expanduser(candidate)) == os.path.realpath(target)
    except (OSError, ValueError):
        return False


def writes_exemptions(payload: Mapping[str, Any], env: Mapping[str, str]) -> bool:
    """True when this tool call would change the exemptions file. Edit-style tools are judged by the resolved path (a
    symlink to the file counts); a Bash command by its text, with quotes and backslashes removed so that splitting the
    name does not hide it: any command naming the file is refused unless it is one plain read of it. A speed bump for an
    honest agent, not a sandbox: the signature check is what an agent cannot get around."""
    target = default_path(env)
    name = payload.get("tool_name")
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        return False
    if name in WRITE_TOOLS:
        if target is None:
            return False
        return any(_same(tool_input.get(key), target) for key in ("file_path", "notebook_path", "path"))
    if name != hooks.BASH_TOOL:
        return False
    command = tool_input.get("command")
    if not isinstance(command, str):
        return False
    squeezed = re.sub(r"[\"'\\\s]", "", command)
    mentions = FILE_NAME in squeezed or (target is not None and str(target) in squeezed)
    if not mentions:
        return False
    return _READ_ONLY.fullmatch(command.strip()) is None
