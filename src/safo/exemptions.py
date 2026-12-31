# SPDX-License-Identifier: Apache-2.0
"""Owner-signed exemptions for the dispatch guard (#1084): the narrow way to say "this one false positive is fine".

The file is `~/.config/safo/exemptions.yaml` (`$SAFO_EXEMPTIONS` names another absolute path). Each entry
exempts ONE guard rule for ONE scope (an exact brief digest, an issue reference, or a literal substring of the brief)
until a date at most 30 days ahead. The file also holds a manifest: a generation number and the identifiers (full
SHA-256 of every field) of the live entries, signed by an enrolled approval key. An entry counts only when its
identifier is in a manifest whose signature verifies, so a file edited by anything else grants nothing, and an entry
copied back after `remove`, or an older file put back, is not in (or is older than) the current manifest.

State beside the file (`exemptions.state`, JSON, mode 0600) pins the highest generation the guard has seen and lists the
one-shot entries already used. A manifest older than the pin makes the file fail closed.

Fail closed, never silent: a file or state that cannot be read or does not parse exempts nothing and says so; an entry
that is expired, outside the manifest, for an unknown rule or for a rule that can never be exempted is ignored and
logged. No message made here carries a value from the file, only fixed words and positions.
"""

from __future__ import annotations

import ast
import contextlib
import dataclasses
import datetime as dt
import fnmatch
import hashlib
import json
import os
import posixpath
import re
import secrets
import shlex
import stat
import sys
import time
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from safo import hooks
from safo.errors import ConfigError
from safo.geminibrief import GEMINI_MATERIAL, GEMINI_PAID
from safo.guardlog import RULE_IDS, config_dir

PURPOSE = "safo-exemption-v1"
MANIFEST_PURPOSE = "safo-exemption-manifest-v1"
BRIEF_PURPOSE = "safo-exemption-brief-v1"
USE_PURPOSE = "safo-exemption-use-v1"
FILE_NAME = "exemptions.yaml"
ENV_PATH = "SAFO_EXEMPTIONS"
MAX_FILE_BYTES = 262_144
MAX_STATE_BYTES = 262_144
# The key prompt at use runs inside the guard hook, whose host timeout is 20 s (safo.hooks.GUARD_TIMEOUT_SECONDS):
# lookups stop at 17 s, the decision is due at 18 s (written by then or not at all), and a key touch may run to 17 s
# (safo.modes.hooks.touch_point), which leaves a second to check the signature and write the decision. The prompt
# never runs longer than TOUCH_SECONDS, is not started with less than TOUCH_MIN_SECONDS left, and always stops
# TOUCH_MARGIN_SECONDS before the touch deadline. The key scan and every other step before the prompt count against
# the same window.
TOUCH_SECONDS = 15.0
TOUCH_MIN_SECONDS = 5.0
TOUCH_MARGIN_SECONDS = 0.5
MAX_ENTRIES = 64  # live (not yet expired) entries
MAX_ROWS = 256  # every row, expired ones included, until the next add or remove prunes them
MAX_SUBSTRING = 200
MAX_REASON = 300
MAX_DAYS = 30
MAX_GENERATION = 10**9
SIGNATURE_BYTES = 4096
MATCH_KINDS = ("digest", "issue", "substring")
TOP_KEYS = {"version", "exemptions", "manifest"}
ENTRY_KEYS = {"rule", "match", "value", "reason", "expires", "created", "created_by", "nonce"}
MANIFEST_KEYS = {"generation", "idents", "signature"}
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_NONCE = re.compile(r"[0-9a-f]{32}")
_CREATOR = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")

# The two paid-use rules can be exempted for ONE exact brief (a digest scope), and every use needs its own key touch
# (a use token, see find_use_token). Every other rule that nothing may exempt is listed in NEVER_EXEMPT.
DIGEST_ONLY = (GEMINI_PAID, GEMINI_MATERIAL)
# Rules that no entry can ever exempt: the rest of the guard's always-block set (an unavailable or missing approval),
# plus the rules that stand in for an approval check: the maintainer's recorded OK for a gated model, a model the
# guard cannot name (which might be a gated one), and a missing model (which may be one too).
NEVER_EXEMPT = tuple(
    dict.fromkeys(
        (
            *(rule for rule in hooks.ALWAYS_BLOCK if rule not in DIGEST_ONLY),
            hooks.APPROVAL,
            hooks.UNKNOWN_MODEL,
            hooks.NO_MODEL,
        )
    )
)
EXEMPTABLE = tuple(rule for rule in RULE_IDS if rule not in NEVER_EXEMPT)

EXPIRED = "expired"
NOTICE_INVALID = (
    "SAFO exemptions: the exemptions file is unreadable or invalid, so no exemption applies (run safo exempt list)"
)
NOTICE_STATE = (
    "SAFO exemptions: the exemptions state file is unreadable or invalid, so no exemption applies "
    "(run safo exempt list)"
)
NOTICE_ROLLED_BACK = (
    "SAFO exemptions: the exemptions file is older than one the guard has already seen (rolled back or restored), "
    "so no exemption applies (run safo exempt list)"
)
NOTICE_MANIFEST = "SAFO exemptions: the signed manifest of the exemptions file does not verify, so no exemption applies"
NOTICE_NEEDS_TOUCH = (
    "SAFO exemptions: rule {} has a one-shot exemption for this dispatch, which needs a fresh key touch at the "
    "moment it is used; none was given (no prompt could be shown, it was cancelled, or it timed out), so it does not "
    "apply"
)
NOTICE_IGNORED = "SAFO exemptions: {} entr{} in the exemptions file ignored (run safo exempt list)"
NOTICE_EXEMPTED = "SAFO exemptions: rule {} allowed by an owner-signed exemption"
NOTICE_TIME = "SAFO exemptions: ran out of time checking a signature, so none applies"
NOTICE_SAVE = "SAFO exemptions: the exemptions state could not be saved, so no exemption applies"
FILE_WRITE_DENIAL = (
    "safo exemptions: this call would change the owner's guard exemptions files; only the owner changes them, at a "
    "terminal, with safo exempt, so the call is denied"
)
DENIAL_CODE = "exemption-write"  # the guard diagnostic of that denial
BOARD_DENIAL_CODE = "board-config-write"
AGENTS_DENIAL_CODE = "agents-config-write"
REPO_CONFIG_DENIAL_CODE = "repo-config-write"
REPO_ADD_COMMAND = (
    "safo repo add OWNER/REPO --data-class <public|internal|private|sensitive> --stage <development|production>"
)
BOARD_WRITE_DENIAL = (
    "safo config: this call would change the owner's board configuration (board.yaml); direct edits are denied. "
    f"To onboard a repository into board.yaml and agents.yaml with owner approval, run: {REPO_ADD_COMMAND}"
)
AGENTS_WRITE_DENIAL = (
    "safo config: this call would change the owner's agents.yaml policy (data_class and guard rules); direct edits "
    f"are strictly denied. To onboard a repository atomically with owner approval, run: {REPO_ADD_COMMAND}"
)
REPO_CONFIG_WRITE_DENIAL = (
    "safo config: this call would change the owner's repository configuration (agents.yaml and board.yaml); "
    "data_class and guard policy are strictly protected from direct edits, so the call is denied. To onboard a "
    f"repository atomically with owner approval, run: {REPO_ADD_COMMAND}"
)
_REPO_CONFIG_KINDS: dict[str, str] = {
    "board.yaml": "board",
    "agents.yaml": "agents",
    "agents.local.yaml": "agents",
}


@dataclasses.dataclass(frozen=True)
class WriteRefusal:
    """Structured denial for a tool call that would write protected SAFO config or exemption files."""

    code: str
    reason: str
    target_kind: str  # "exemptions" | "board" | "agents" | "repo-config"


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
    nonce: str
    position: int = 0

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
                "nonce": self.nonce,
            }
        )

    @property
    def ident(self) -> str:
        """The full SHA-256 of every signed field: what a manifest lists."""
        return hashlib.sha256(self.payload().encode("ascii")).hexdigest()

    @property
    def short(self) -> str:
        return self.ident[:12]


@dataclasses.dataclass(frozen=True)
class Manifest:
    generation: int
    idents: tuple[str, ...]
    signature: str = ""

    def payload(self) -> str:
        from safo import geminisign

        return geminisign.canonical(
            {
                "version": 1,
                "purpose": MANIFEST_PURPOSE,
                "generation": self.generation,
                "idents": sorted(self.idents),
            }
        )


@dataclasses.dataclass(frozen=True)
class Loaded:
    entries: tuple[Entry, ...] = ()  # the entries that may apply (the manifest signature is still unchecked)
    everything: tuple[Entry, ...] = ()  # every entry that parsed, ignored ones too (for list and remove)
    ignored: tuple[tuple[int, str], ...] = ()  # (position, fixed reason) of each entry left out of `entries`
    file_problem: str = ""  # file-level: nothing applies
    present: bool = False
    manifest: Manifest | None = None

    @property
    def problems(self) -> tuple[str, ...]:
        return tuple(f"entry {number}: {why}, ignored" for number, why in self.ignored)


@dataclasses.dataclass(frozen=True)
class State:
    generation: int = 0
    present: bool = dataclasses.field(default=False, compare=False)  # the state file existed when it was read


def default_path(env: Mapping[str, str]) -> Path | None:
    given = env.get(ENV_PATH, "")
    if given:
        path = Path(given)
        return path if path.is_absolute() and "\x00" not in given else None
    folder = config_dir(env)
    return folder / FILE_NAME if folder else None


def state_path(path: Path) -> Path:
    """`exemptions.state` beside `exemptions.yaml`."""
    return path.with_suffix(".state")


def backup_dir(path: Path) -> Path:
    """`exemptions.bak/` beside `exemptions.yaml`: a 0700 directory of 0600 files."""
    return path.with_suffix(".bak")


def _date(value: object) -> dt.date:
    if type(value) is dt.date:
        return value
    if type(value) is not str or _DATE.fullmatch(value) is None:
        raise ExemptionFileError("a date is not an ISO date (YYYY-MM-DD)")
    try:
        return dt.date.fromisoformat(value)
    except ValueError:
        raise ExemptionFileError("a date is not a real date") from None


_DEFAULT_IGNORABLE = (
    0x034F,
    0x061C,
    0x115F,
    0x1160,
    0x17B4,
    0x17B5,
    0x3164,
    0xFFA0,
    *range(0x180B, 0x1810),
    *range(0xFE00, 0xFE10),
    *range(0xE0100, 0xE01F0),
)


def _hidden(char: str) -> bool:
    """A character that can hide or reorder text on screen: format controls (bidi marks, zero-width and joiners),
    default-ignorable fillers and variation selectors, and the line and paragraph separators (U+0085, U+2028,
    U+2029)."""
    import unicodedata

    return (
        unicodedata.category(char) in ("Cc", "Cf", "Zl", "Zp", "Co", "Cn", "Cs")
        or ord(char) in _DEFAULT_IGNORABLE
        or ord(char) == 0x85
    )


def _text(value: object, name: str, limit: int, *, allow_empty: bool = False) -> str:
    if type(value) is not str or len(value) > limit or (not value and not allow_empty):
        raise ExemptionFileError(f"{name} is missing, not text, empty or too long")
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ExemptionFileError(f"{name} holds a control character")
    if any(_hidden(c) for c in value):
        raise ExemptionFileError(f"{name} holds an invisible, direction-control or line-separator character")
    return value


def _parse_entry(raw: object, position: int) -> Entry:
    if type(raw) is not dict:
        raise ExemptionFileError(f"entry {position} is not a mapping")
    if set(raw) - ENTRY_KEYS:
        raise ExemptionFileError(f"entry {position} has an unknown key")
    if ENTRY_KEYS - set(raw):
        raise ExemptionFileError(f"entry {position} lacks a required key (expires is required)")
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
    nonce = raw["nonce"]
    if type(nonce) is not str or _NONCE.fullmatch(nonce) is None:
        raise ExemptionFileError(f"entry {position}: nonce is 32 lowercase hex characters")
    return Entry(
        rule=rule,
        match=match,
        value=value,
        reason=_text(raw["reason"], f"entry {position}: reason", MAX_REASON),
        expires=_date(raw["expires"]),
        created=_date(raw["created"]),
        created_by=creator,
        nonce=nonce,
        position=position,
    )


def _parse_manifest(raw: object) -> Manifest:
    if type(raw) is not dict or set(raw) != MANIFEST_KEYS:
        raise ExemptionFileError("the manifest must hold exactly generation, idents and signature")
    generation, idents, signature = raw["generation"], raw["idents"], raw["signature"]
    if type(generation) is not int or not 1 <= generation <= MAX_GENERATION:
        raise ExemptionFileError("the manifest generation is not a positive whole number")
    if (
        type(idents) is not list
        or len(idents) > MAX_ROWS
        or any(type(i) is not str or _HEX64.fullmatch(i) is None for i in idents)
        or len(set(idents)) != len(idents)
    ):
        raise ExemptionFileError("the manifest idents are not a list of distinct 64-character hex identifiers")
    if type(signature) is not str or not signature or len(signature) > SIGNATURE_BYTES:
        raise ExemptionFileError("the manifest signature is missing, not text or too long")
    return Manifest(generation, tuple(idents), signature)


def parse(text: str, today: dt.date) -> Loaded:
    """Entries from the file's text. A structural problem anywhere returns `file_problem`, and no entry applies. A
    problem with one entry's meaning (expired, unknown or never-exempt rule, dated too far ahead, not in the manifest)
    drops that entry and is listed in `problems`; the manifest signature is checked later, only when an entry could
    apply."""
    from safo.schema import _safe_load

    try:
        data = _safe_load(text, "exemptions file")
    except (ConfigError, ValueError, UnicodeError):  # an impossible date (2026-13-45) is a ValueError from the loader
        return Loaded(
            file_problem="the file is not valid YAML, or repeats a key, or uses an alias or anchor, or has an "
            "impossible date",
            present=True,
        )
    if (
        type(data) is not dict
        or not {"version", "exemptions"} <= set(data)
        or set(data) - TOP_KEYS
        or type(data["version"]) is not int
        or data["version"] != 1
    ):
        return Loaded(
            file_problem="the top level must be version: 1, exemptions: [...] and the signed manifest", present=True
        )
    rows = data["exemptions"]
    if type(rows) is not list or len(rows) > MAX_ROWS:
        return Loaded(file_problem=f"exemptions must be a list of at most {MAX_ROWS} entries", present=True)
    manifest: Manifest | None = None
    try:
        parsed = [_parse_entry(row, number) for number, row in enumerate(rows, 1)]
        if "manifest" in data:
            manifest = _parse_manifest(data["manifest"])
    except ExemptionFileError as err:
        return Loaded(file_problem=str(err), present=True)
    if sum(1 for e in parsed if e.expires >= today) > MAX_ENTRIES:
        return Loaded(file_problem=f"the file holds more than {MAX_ENTRIES} live entries", present=True)
    if parsed and manifest is None:
        return Loaded(file_problem="entries need a signed manifest, and there is none", present=True)
    keys = [(e.rule, e.match, e.value) for e in parsed]
    if len(set(keys)) != len(keys) or len({e.ident for e in parsed}) != len(parsed):
        return Loaded(file_problem="two entries repeat the same rule, match and value", present=True)
    entries: list[Entry] = []
    ignored: list[tuple[int, str]] = []
    for entry in parsed:
        why = problem_with(entry, today, manifest)
        if why:
            ignored.append((entry.position, why))
        else:
            entries.append(entry)
    return Loaded(tuple(entries), tuple(parsed), tuple(ignored), "", True, manifest)


def problem_with(entry: Entry, today: dt.date, manifest: Manifest | None) -> str:
    """Why an entry that parsed cannot apply today, in fixed words, or "" when nothing is wrong with it."""
    if entry.rule not in RULE_IDS:
        return "unknown rule"
    if entry.rule in NEVER_EXEMPT:
        return "this rule can never be exempted"
    if entry.rule in DIGEST_ONLY and entry.match != "digest":
        return "this rule is exempted for one exact brief only (a digest scope)"
    if entry.created > today:
        return "created in the future"
    if entry.expires < entry.created:
        return "expires before it was created"
    if entry.expires < today:
        return EXPIRED
    if entry.expires > today + dt.timedelta(days=MAX_DAYS) or entry.expires > entry.created + dt.timedelta(
        days=MAX_DAYS
    ):
        return f"expires more than {MAX_DAYS} days ahead"
    if manifest is None or entry.ident not in manifest.idents:
        return "not in the signed manifest"
    return ""


def _read_checked(path: Path, limit: int, what: str) -> bytes:
    from safo.trust import TooLargeError, read_trusted_regular_file

    try:
        return read_trusted_regular_file(path, limit)
    except TooLargeError:
        raise ExemptionFileError(f"the {what} is larger than the size limit") from None
    except (ConfigError, OSError):
        raise ExemptionFileError(
            f"the {what} cannot be read, or is not a regular file owned by you and closed to others"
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
        text = _read_checked(path, MAX_FILE_BYTES, "file").decode("utf-8")
    except ExemptionFileError as err:
        return Loaded(file_problem=str(err), present=True)
    except UnicodeError:
        return Loaded(file_problem="the file is not UTF-8 text", present=True)
    return parse(text, today)


def load_state(path: Path) -> State:
    """The pinned generation (the highest manifest generation seen). An absent state file is the empty state; a
    damaged one raises."""
    from safo.bounded import loads

    try:
        os.lstat(path)
    except FileNotFoundError:
        return State()
    except OSError:
        raise ExemptionFileError("the state file cannot be read") from None
    raw = _read_checked(path, MAX_STATE_BYTES, "state file")
    try:
        data = loads(raw, MAX_STATE_BYTES)
    except (ValueError, UnicodeError):
        raise ExemptionFileError("the state file is not valid JSON") from None
    if (
        type(data) is not dict
        or set(data) != {"version", "generation"}
        or type(data["version"]) is not int
        or data["version"] != 1
        or type(data["generation"]) is not int
        or not 0 <= data["generation"] <= MAX_GENERATION
    ):
        raise ExemptionFileError("the state file has the wrong shape")
    return State(data["generation"], True)


def save_state(path: Path, state: State, *, deadline: float | None = None) -> None:
    from safo.guardlog import write_text

    text = json.dumps({"version": 1, "generation": state.generation}, sort_keys=True)

    def check_deadline() -> None:
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError("exemption state deadline expired")

    check_deadline()  # the lock or the read under it may have blocked
    write_text(path, text + "\n", 0o600, before_replace=check_deadline, check_dir=False)


def needs_state(loaded: Loaded, path: Path | None = None) -> bool:
    """Whether a missing state file must stop every exemption: the file has moved past its first generation, or a
    backup directory exists beside it (an older signed file may be waiting there), so a deleted state file would
    otherwise hide a newer generation or a rollback. (A one-shot entry no longer matters here: its use is proved by a
    key touch and a token, not by anything in the state file.)"""
    manifest = loaded.manifest
    if manifest is None:
        return False
    if path is not None and os.path.lexists(backup_dir(path)):
        return True
    return manifest.generation > 1


def pin(path: Path, generation: int, *, create: bool = False, deadline: float | None = None) -> None:
    """Under a lock: raise the pinned generation to `generation` (never lower it). ExemptionFileError when the state
    is damaged or the pin is already higher than `generation` (a rolled-back file). A missing state file is created
    only when `create` is set (the owner's commands, or a first-generation file)."""
    from safo.guardlog import file_lock

    with file_lock(path.with_name(path.name + ".lock"), check_dir=False):
        current = load_state(path)
        if not current.present and not create:
            raise ExemptionFileError("the state file is missing")
        if generation < current.generation:
            raise ExemptionFileError("the file is older than the pinned generation")
        updated = State(max(current.generation, generation))
        if updated != current or not current.present:
            save_state(path, updated, deadline=deadline)


# -- the key touch at use: one-shot exemptions (asked for by the guard; nothing is written to disk) -------------


def use_payload(*, rule: str, value: str, entry: str, request: str, nonce: str, issued: int) -> str:
    """What a use touch signs, for ONE dispatch: the rule, the scope value, the entry's identifier, the exact request
    digest, a fresh nonce and the time. A different purpose string keeps it apart from an entry, a manifest and a
    model approval."""
    from safo import geminisign

    return geminisign.canonical(
        {
            "version": 1,
            "purpose": USE_PURPOSE,
            "rule": rule,
            "value": value,
            "entry": entry,
            "request": request,
            "nonce": nonce,
            "issued": issued,
        }
    )


class TouchRefused(Exception):
    """The key prompt was not shown, and why (another prompt is showing, no safe place for its lock): a denial."""


def touched(
    entry: Entry,
    request: str,
    now: dt.datetime,
    touch: Callable[[str, str, float], str | None] | None,
    verify: Callable[..., Any] | None = None,
    **kwargs: Any,
) -> str | None:
    """Ask the owner for a key touch that signs THIS dispatch, and check the answer at once, in this process. The
    signature binds the rule, the scope value, the entry, the exact request, a fresh nonce and the time, so it cannot
    be used for anything else, and it is never written anywhere. None when the touch was given and verified; otherwise
    the reason (possibly empty): no way to ask, no time to ask, a refusal, a crash or a signature that does not verify.
    The signature is in its own namespace, so no model approval or manifest signature can stand in for it."""
    if touch is None:
        return ""
    left = TOUCH_SECONDS
    deadline = kwargs.get("deadline")
    if deadline is not None:
        remaining = deadline - time.monotonic()
        if remaining < TOUCH_MIN_SECONDS:
            return "there was too little time left to ask"
        left = min(TOUCH_SECONDS, remaining - TOUCH_MARGIN_SECONDS)
    payload = use_payload(
        rule=entry.rule,
        value=entry.value,
        entry=entry.ident,
        request=request,
        nonce=secrets.token_hex(16),
        issued=int(now.timestamp()),
    )
    label = f"{entry.rule} once digest: {entry.value[:60]} | entry {entry.short} | request {request[:12]}"
    try:
        armor = touch(payload, label, left)
    except TouchRefused as why:
        return str(why)
    except Exception:
        return ""
    if type(armor) is not str or not armor:
        return ""
    from safo import geminisign

    wanted = {k: v for k, v in kwargs.items() if k != "now"}
    ok = signature_ok(
        payload, armor, verify, now=dt.datetime.now(dt.UTC), namespace=geminisign.EXEMPT_USE_NAMESPACE, **wanted
    )
    return None if ok else ""


def brief_digest(prompt: str, model: str = "", subagent_type: str = "") -> str:
    """The digest an entry's `digest` scope names: SHA-256, as lowercase hex, of the prompt, the model and the subagent
    type exactly as the dispatch carries them (an absent field is the empty string), so one digest is one exact
    dispatch. The three are joined as length-prefixed UTF-8, so no text in one can pass for another."""
    parts = (BRIEF_PURPOSE, prompt, model, subagent_type)
    blob = b"".join(len(raw).to_bytes(8, "big") + raw for raw in (p.encode("utf-8", "surrogatepass") for p in parts))
    return hashlib.sha256(blob).hexdigest()


def applies(entry: Entry, prompt: str, model: str = "", subagent_type: str = "") -> bool:
    """Whether the entry's scope covers this brief. A literal compare in every case; no pattern is ever compiled."""
    if entry.match == "digest":
        return brief_digest(prompt, model, subagent_type) == entry.value
    if entry.match == "substring":
        return entry.value in prompt
    from safo import tracking

    ref = tracking.parse(prompt)
    return ref is not None and ref.tracker == "github" and ref.text == entry.value


def signature_ok(
    payload: str,
    armor: str,
    verify: Callable[..., Any] | None = None,
    *,
    deadline: float | None = None,
    now: dt.datetime | None = None,
    namespace: str | None = None,
) -> bool:
    """Require an enrolled hardware key and user presence for both manifests and per-dispatch signatures."""
    from safo import gemini, geminisign

    check = verify or geminisign.verify
    trust = geminisign.Trust(hooks.MODEL_SIGNERS, hooks.MODEL_REVOKED)
    extra: dict[str, Any] = {}
    if deadline is not None:
        extra["deadline"] = deadline
    if now is not None:
        extra["now"] = now
    try:
        signer = check(
            trust,
            payload.encode("ascii"),
            armor,
            namespace=namespace or geminisign.MODEL_APPROVAL_NAMESPACE,
            **extra,
        )
    except (gemini.RefusedError, OSError, ValueError, UnicodeError):
        return False
    # The shared approval roster also permits opted-in software keys. Exemptions never do.
    return (
        isinstance(signer, geminisign.Verified)
        and signer.key_type in geminisign.HARDWARE_TYPES
        and signer.hardware
        and signer.user_present is True
    )


def manifest_ok(manifest: Manifest | None, verify: Callable[..., Any] | None = None, **kwargs: Any) -> bool:
    return manifest is not None and signature_ok(manifest.payload(), manifest.signature, verify, **kwargs)


@dataclasses.dataclass(frozen=True)
class Outcome:
    verdict: hooks.Verdict
    exempted: tuple[str, ...] = ()
    notices: tuple[tuple[str, str], ...] = ()  # (visible text, log diagnostic)


def _fail(verdict: hooks.Verdict, notices: list[tuple[str, str]], text: str) -> Outcome:
    notices.append((text, "exemption-ignored"))
    return Outcome(verdict, (), tuple(notices))


def apply(
    verdict: hooks.Verdict,
    prompt: str,
    env: Mapping[str, str],
    today: dt.date,
    *,
    deadline: float | None = None,
    verify: Callable[..., Any] | None = None,
    path: Path | None = None,
    model: str = "",
    subagent_type: str = "",
    now: dt.datetime | None = None,
    touch: Callable[[str, str, float], str | None] | None = None,
    touch_deadline: float | None = None,
) -> Outcome:
    """Remove from `verdict` the rules an owner-signed entry exempts. Does nothing, and costs nothing, for a clean
    verdict. A rule that can never be exempted, or an approval gate that would deny, leaves the whole verdict alone.
    Every failure leaves it alone too."""
    rules = verdict.rules
    if not rules:
        return Outcome(verdict)
    if verdict.gate_block_deny or verdict.gate_warn_deny or verdict.key_approval_blocking or verdict.policy_invalid:
        return Outcome(verdict)  # the approval gate would deny: nothing here may stand in for it
    if any(rule in NEVER_EXEMPT for rule in rules):
        return Outcome(verdict)
    where = path if path is not None else default_path(env)
    loaded = load(where, today)
    notices: list[tuple[str, str]] = []
    if loaded.file_problem:
        return _fail(verdict, notices, NOTICE_INVALID)
    shown = [
        item for item in loaded.ignored if item[1] != EXPIRED
    ]  # an expired entry is not news: count live ones only
    if shown:
        count = len(shown)
        notices.append((NOTICE_IGNORED.format(count, "y" if count == 1 else "ies"), "exemption-ignored"))
    matches: dict[str, Entry] = {}
    for rule in rules:
        found = next((e for e in loaded.entries if e.rule == rule and applies(e, prompt, model, subagent_type)), None)
        if found is not None:
            matches[rule] = found
    if not matches or where is None or loaded.manifest is None:
        return Outcome(verdict, (), tuple(notices))
    if deadline is not None and time.monotonic() >= deadline:
        return _fail(verdict, notices, NOTICE_TIME)
    kwargs: dict[str, Any] = {"now": dt.datetime.now(dt.UTC)}
    if deadline is not None:
        kwargs["deadline"] = deadline
    if not manifest_ok(loaded.manifest, verify, **kwargs):
        return _fail(verdict, notices, NOTICE_MANIFEST)
    saved = state_path(where)
    try:
        state = load_state(saved)
    except ExemptionFileError:
        return _fail(verdict, notices, NOTICE_STATE)
    if not state.present and needs_state(loaded, where):
        return _fail(verdict, notices, NOTICE_STATE)  # a deleted state file must not reset the pin or a used entry
    if loaded.manifest.generation < state.generation:
        return _fail(verdict, notices, NOTICE_ROLLED_BACK)
    covered = set(matches)
    uncovered = [rule for rule in rules if rule not in covered]
    one_shot = [rule for rule in rules if rule in covered and rule in DIGEST_ONLY]
    if one_shot and uncovered:
        covered -= set(one_shot)  # a dispatch still denied for another rule must not use a token up
        one_shot = []
    if one_shot:
        request = brief_digest(prompt, model, subagent_type)
        at = now or dt.datetime.now(dt.UTC)
        later: dict[str, Any] = {}
        if touch_deadline is not None:
            later["deadline"] = touch_deadline  # a long touch is checked against its own deadline, not the lookups'
        elif "deadline" in kwargs:
            later["deadline"] = kwargs["deadline"]
        for rule in one_shot:  # all or nothing: the first refused touch leaves every one-shot rule denied
            why = touched(matches[rule], request, at, touch, verify, **later)
            if why is not None:
                notices.append((NOTICE_NEEDS_TOUCH.format(rule) + (f" ({why})" if why else ""), "exemption-ignored"))
                covered -= set(one_shot)
                break
    if not covered:
        return Outcome(verdict, (), tuple(notices))
    try:
        pin(
            saved,
            loaded.manifest.generation,
            create=not needs_state(loaded, where),
            deadline=touch_deadline if touch_deadline is not None else deadline,
        )
    except (ExemptionFileError, OSError, TimeoutError):
        return _fail(verdict, notices, NOTICE_SAVE)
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


# -- refusing agent writes to the files ----------------------------------------------------------------------------

WRITE_TOOLS = ("Edit", "Write", "MultiEdit", "NotebookEdit")
# One plain read of one literal path: no glob, variable, redirect or second command can ride along.
_PLAIN_READ = re.compile(
    r"(?:cat|head|tail|less|stat|wc|ls)(?: +-[A-Za-z0-9]+(?: +[0-9]+)?)* +(?:~/)?[^\s;&|<>`$()\\'\"*?\[\]{}~!]+"
)
# Spellings of the config directory or the files in it, found in the command text (quotes, backslashes and spaces
# removed first): a glob or variable segment under .config, and a cd into .config, are refused on their own.
_CONFIG_FILE = re.compile(r"/(?!exemptions)[A-Za-z0-9_][A-Za-z0-9._-]*")
_USER_HOME = re.compile(r"~[^/]")
_PROTECTED_NAMES = (
    FILE_NAME,
    "exemptions.state",
    "exemptions.bak",
)  # the lock files carry these as a prefix
# The text checks below are linear in the command's length (token and substring scans, no nested quantifiers): the
# same code runs on the first megabyte of an oversized event.
_SEGMENT = re.compile(r"[;&|\n]")
_TOKEN = re.compile(r"[^\s;&|]+")
_GLOB_CHARS = "*?[{$"
_CD_WORD = re.compile(r"(?<![\w.-])(?:cd|pushd)\s")


def _glob_under_config(command: str) -> bool:
    """A path token with a glob or variable character after `.config`."""
    if ".config" not in command:
        return False
    for token in set(_TOKEN.findall(command)):
        at = token.find(".config")
        if at >= 0 and any(ch in token[at:] for ch in _GLOB_CHARS):
            return True
    return False


def _cd_into_config(command: str) -> bool:
    """A statement that is a cd or pushd and names `.config`."""
    if ".config" not in command:
        return False
    return any(".config" in seg and _CD_WORD.search(seg) for seg in _SEGMENT.split(command))


_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
_PYTHON_BIN = re.compile(r"python[0-9.]*")
_INDIRECT_COMMANDS = frozenset(
    {
        "eval",
        "xargs",
        "source",
        ".",
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
        "fish",
        "sudo",
        "su",
        "doas",
        "runuser",
        "sg",
        "script",
        "expect",
        "parallel",
        "watch",
        "flock",
        "strace",
        "ltrace",
        "taskset",
        "chrt",
        "prlimit",
        "nsenter",
        "unshare",
        "bwrap",
        "busybox",
    }
)
_RUNNER_COMMANDS = frozenset({"uv", "uvx", "poetry", "pipenv", "pipx"})
_SIMPLE_WRAPPERS = frozenset(
    {
        "command",
        "exec",
        "builtin",
        "nohup",
        "{",
        "!",
        "if",
        "then",
        "elif",
        "else",
        "while",
        "until",
        "do",
        "coproc",
    }
)
_XARGS_VAL_FLAGS = frozenset({"-a", "-d", "-E", "-e", "-I", "-i", "-L", "-l", "-n", "-P", "-s"})
_OPT_WRAPPERS: dict[str, frozenset[str]] = {
    "timeout": frozenset({"-k", "-s", "--kill-after", "--signal"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "ionice": frozenset({"-c", "-n", "-p", "-P", "-u", "--class", "--classdata"}),
    "stdbuf": frozenset({"-i", "-o", "-e", "--input", "--output", "--error"}),
    "time": frozenset({"-f", "-o", "--format", "--output"}),
    "setsid": frozenset(),
}

# Strict header for a single unchained `cat` writing a quoted here-document to one literal path.
# Disallows whitespace, quotes inside unquoted paths, expansions, globs, escapes and chaining so the outer line
# keeps exact 1:1 token semantics when passed to the full command_writes checks.
_HEREDOC_DEST = (
    r"(?:'[^'\s;&|<>`$*?\[\]{}\\\r\n!]+'|\"[^\"\s;&|<>`$*?\[\]{}\\\r\n!]+\"|[^\s;&|<>`$*?\[\]{}\\\r\n!'\"`]+)"
)
_HEREDOC_DELIM = r"<<(-?)[ \t]*(?:'([A-Za-z_][A-Za-z0-9_]*)'|\"([A-Za-z_][A-Za-z0-9_]*)\"|\\([A-Za-z_][A-Za-z0-9_]*))"
_CAT_HEREDOC_REDIR_FIRST = re.compile(
    rf"[ \t]*cat(?=[ \t<>])[ \t]*(>>?)[ \t]*({_HEREDOC_DEST})[ \t]*{_HEREDOC_DELIM}[ \t]*\Z"
)
_CAT_HEREDOC_DELIM_FIRST = re.compile(
    rf"[ \t]*cat(?=[ \t<>])[ \t]*{_HEREDOC_DELIM}[ \t]*(>>?)[ \t]*({_HEREDOC_DEST})[ \t]*\Z"
)
_GH_HEREDOC_TAIL = re.compile(rf"{_HEREDOC_DELIM}[ \t]*\Z")
_GH_HEADER_FORBIDDEN_UNQUOTED = frozenset(";|&<>()$`\\#!*?[]{}")
_GH_HEADER_FORBIDDEN_DQUOTE = frozenset("$`\\!")
_GH_HEREDOC_ALLOWED_SUBCOMMANDS: dict[str, frozenset[str]] = {
    "issue": frozenset({"create", "comment", "edit"}),
    "pr": frozenset({"create", "comment", "edit", "review"}),
    "release": frozenset({"create", "edit"}),
}
_GH_HEREDOC_STDIN_FLAG: dict[str, str] = {
    "issue": "--body-file",
    "pr": "--body-file",
    "release": "--notes-file",
}
_GH_HEREDOC_DISALLOWED_FLAGS: frozenset[str] = frozenset(
    {"--body", "-b", "--notes", "-n", "--editor", "-e", "--web", "-w"}
)
_GH_HEREDOC_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "--repo",
        "-R",
        "--title",
        "-t",
        "--label",
        "-l",
        "--add-label",
        "--remove-label",
        "--assignee",
        "-a",
        "--add-assignee",
        "--remove-assignee",
        "--project",
        "-p",
        "--add-project",
        "--remove-project",
        "--milestone",
        "-m",
        "--base",
        "-B",
        "--head",
        "-H",
        "--reviewer",
        "-r",
        "--template",
        "-T",
        "--target",
        "--recover",
        "--discussion-category",
        "--notes-start-tag",
        "--notes-from-tag",
        "--body-file",
        "--notes-file",
        "-F",
    }
)


def _unquote_gh_token(word: str) -> str:
    """Remove shell single/double quote delimiters from a validated gh header token.

    `_parse_gh_heredoc_header` already rejects unquoted and double-quoted backslashes, so single
    and double quotes delimit literal spans without escape ambiguity.
    """
    out: list[str] = []
    i = 0
    n = len(word)
    while i < n:
        ch = word[i]
        if ch in ("'", '"'):
            end = word.find(ch, i + 1)
            if end < 0:
                return word
            out.append(word[i + 1 : end])
            i = end + 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _has_explicit_gh_stdin_flag(resource: str, args: list[tuple[str, bool]]) -> bool:
    """Return True only when `args` contains one explicit unquoted stdin body/notes-file option (`-`)
    for `resource`, before any `--`, not consumed as the value of another flag, with no quoted
    option-like tokens, and without conflicting body/notes/editor/web flags."""
    long_flag = _GH_HEREDOC_STDIN_FLAG[resource]
    other_file_flag = "--notes-file" if long_flag == "--body-file" else "--body-file"
    stdin_matches = 0
    expect_value = False
    i = 0
    while i < len(args):
        word, has_quote = args[i]
        if expect_value:
            expect_value = False
            i += 1
            continue
        if has_quote:
            # Fail closed on any quoted option-like token (e.g. '--web', --b'ody', --w''eb,
            # --e'ditor', '--', '-b', '-F', --t'itle') while still allowing quoted positional args.
            if _unquote_gh_token(word).startswith("-"):
                return False
            i += 1
            continue
        if word == "--":
            break
        if (
            word in _GH_HEREDOC_DISALLOWED_FLAGS
            or any(word.startswith(f"{flag}=") for flag in _GH_HEREDOC_DISALLOWED_FLAGS)
            or word.startswith(("-b", "-n", "-e", "-w"))
        ):
            return False
        if word == other_file_flag or word.startswith(f"{other_file_flag}="):
            return False
        if word in (long_flag, "-F"):
            if i + 1 >= len(args):
                return False
            val, val_quoted = args[i + 1]
            if val_quoted or val != "-":
                return False
            stdin_matches += 1
            i += 2
            continue
        if word in (f"{long_flag}=-", "-F-"):
            stdin_matches += 1
            i += 1
            continue
        if word.startswith(f"{long_flag}=") or word.startswith("-F"):
            return False
        if word in _GH_HEREDOC_VALUE_FLAGS:
            expect_value = True
        i += 1
    return stdin_matches == 1 and not expect_value


def _parse_gh_heredoc_header(head: str) -> tuple[str, bool, str] | None:
    """Parse a single unchained `gh` header line for an audited API-only text-body subcommand pair
    with an explicit stdin body/notes-file option ending in a quoted stdin here-document.
    Returns `(gh_prefix, strip_tabs, delim)` or None (fail closed)."""
    if any((ord(c) < 32 and c not in " \t") or ord(c) == 127 for c in head):
        return None
    n = len(head)
    i = 0
    while i < n and head[i] in " \t":
        i += 1
    if not head.startswith("gh", i):
        return None
    i += 2
    if i >= n or head[i] not in " \t":
        return None
    tokens: list[tuple[str, bool]] = []
    resource = ""
    while i < n:
        while i < n and head[i] in " \t":
            i += 1
        if i >= n:
            return None
        if head[i : i + 2] == "<<":
            if len(tokens) < 2 or not _has_explicit_gh_stdin_flag(resource, tokens[2:]):
                return None
            tail = _GH_HEREDOC_TAIL.fullmatch(head, i)
            if tail is None:
                return None
            delim = tail.group(2) or tail.group(3) or tail.group(4)
            if not delim:
                return None
            return head[:i].rstrip(" \t"), bool(tail.group(1)), delim
        word_start = i
        has_quote = False
        while i < n and head[i] not in " \t":
            ch = head[i]
            if ch == "'":
                has_quote = True
                end = head.find("'", i + 1)
                if end < 0:
                    return None
                i = end + 1
            elif ch == '"':
                has_quote = True
                i += 1
                while i < n and head[i] != '"':
                    if head[i] in _GH_HEADER_FORBIDDEN_DQUOTE:
                        return None
                    i += 1
                if i >= n:
                    return None
                i += 1
            elif ch == "<" and i + 1 < n and head[i + 1] == "<":
                # Allow `<<` touching a non-numeric arg (e.g. `-<<'EOF'`), but reject fd prefixes like `2<<'EOF'`.
                if not has_quote and head[word_start:i].isdigit():
                    return None
                break
            elif ch in _GH_HEADER_FORBIDDEN_UNQUOTED:
                return None
            else:
                i += 1
        word = head[word_start:i]
        arg_count = len(tokens)
        if arg_count == 0:
            if has_quote or word not in _GH_HEREDOC_ALLOWED_SUBCOMMANDS:
                return None
            resource = word
        elif arg_count == 1 and (has_quote or word not in _GH_HEREDOC_ALLOWED_SUBCOMMANDS[resource]):
            return None
        tokens.append((word, has_quote))
    return None


def _strip_quoted_heredoc_body(command: str) -> str:
    """Return the outer header when `command` is either a single unchained `cat` writing a quoted here-document
    to one literal path, or a single unchained `gh` invocation reading a quoted stdin here-document, and nothing
    follows the closing delimiter. Otherwise return `command` unchanged (fail closed). The returned outer command
    still runs through every path and write check in `command_writes`."""
    if "\n" not in command or "<<" not in command:
        return command
    # Split strictly on ASCII LF: POSIX/bash does not treat CR, VT, FF or Unicode separators as line endings.
    lines = command.split("\n")
    head = lines[0]
    if "\r" in head:
        return command
    redir_first = _CAT_HEREDOC_REDIR_FIRST.fullmatch(head)
    if redir_first is not None:
        outer = f"cat {redir_first.group(1)} {redir_first.group(2)}"
        strip_tabs = bool(redir_first.group(3))
        delim = redir_first.group(4) or redir_first.group(5) or redir_first.group(6)
    else:
        delim_first = _CAT_HEREDOC_DELIM_FIRST.fullmatch(head)
        if delim_first is not None:
            strip_tabs = bool(delim_first.group(1))
            delim = delim_first.group(2) or delim_first.group(3) or delim_first.group(4)
            outer = f"cat {delim_first.group(5)} {delim_first.group(6)}"
        else:
            gh_parsed = _parse_gh_heredoc_header(head)
            if gh_parsed is None:
                return command
            outer, strip_tabs, delim = gh_parsed
    if not delim:
        return command
    end = None
    for idx in range(1, len(lines)):
        candidate = lines[idx].lstrip("\t") if strip_tabs else lines[idx]
        if candidate == delim:
            end = idx
            break
    if end is None:
        return command
    if any(line.strip(" \t") != "" for line in lines[end + 1 :]):
        return command
    return outer


_SHELL_FAST_STOP = re.compile(r"['\"\\`$#\r<>*?\[{]")
_SHELL_STMT_SEP = re.compile(r"[;|&()\n]+")
_SHELL_PLAIN_WORD = re.compile(r"[^ \t]+")
_DQUOTE_SPECIAL = re.compile(r'["\\`$]')
_SHELL_WS_RUN = re.compile(r"[ \t]+")
_SHELL_PLAIN_RUN = re.compile(r"[^'\"\\`$ \t#;&|\n()<>\r*?\[{]+")
_SHELL_WORD_CONT_PLAIN = re.compile(r"[^'\"\\`$ \t;&|\n()<>\r*?\[{]+")
_SHELL_WORD_CONT_DYN = re.compile(r"[^'\"\\`$ \t;&|\n()<>\r]+")


def _split_shell_commands(command: str) -> list[list[tuple[str, bool]]] | None:
    """Split a shell command into statements of `(dequoted_word, is_dynamic)` pairs in one linear pass.
    Returns None (fail closed) on unbalanced quotes, trailing backslash, unquoted CR, command/process substitution,
    ANSI-C `$'...'` quoting, or an unstripped here-document `<<`."""
    if _SHELL_FAST_STOP.search(command) is None:
        fast_commands: list[list[tuple[str, bool]]] = []
        for seg in _SHELL_STMT_SEP.split(command):
            words = _SHELL_PLAIN_WORD.findall(seg)
            if words:
                fast_commands.append([(w, False) for w in words])
        return fast_commands

    commands: list[list[tuple[str, bool]]] = []
    current_cmd: list[tuple[str, bool]] = []
    current_word: list[str] = []
    word_started = False
    word_dynamic = False
    skip_next_word = False
    quote = ""
    i = 0
    n = len(command)

    def flush_word() -> None:
        nonlocal word_started, word_dynamic, skip_next_word
        if word_started:
            if skip_next_word:
                skip_next_word = False
            else:
                current_cmd.append(("".join(current_word), word_dynamic))
            current_word.clear()
            word_started = False
            word_dynamic = False

    def flush_cmd() -> None:
        nonlocal skip_next_word
        flush_word()
        skip_next_word = False
        if current_cmd:
            commands.append(list(current_cmd))
            current_cmd.clear()

    while i < n:
        if quote == "'":
            end = command.find("'", i)
            if end < 0:
                return None
            if end > i:
                current_word.append(command[i:end])
            quote = ""
            i = end + 1
            continue
        if quote == '"':
            m = _DQUOTE_SPECIAL.search(command, i)
            if m is None:
                return None
            pos = m.start()
            if pos > i:
                current_word.append(command[i:pos])
            ch = command[pos]
            if ch == '"':
                quote = ""
                i = pos + 1
                continue
            if ch == "\\":
                if pos + 1 >= n:
                    return None
                nxt = command[pos + 1]
                if nxt == "\n":
                    i = pos + 2
                    continue
                if nxt in ('"', "\\", "$", "`"):
                    current_word.append(nxt)
                else:
                    current_word.append("\\")
                    current_word.append(nxt)
                i = pos + 2
                continue
            if ch == "`":
                return None
            # ch == "$"
            if pos + 1 < n and command[pos + 1] == "(":
                return None
            word_dynamic = True
            current_word.append("$")
            i = pos + 1
            continue

        # Outside quotes: skip whole plain runs in C before checking special characters.
        ch = command[i]
        if ch in " \t":
            flush_word()
            m_ws = _SHELL_WS_RUN.match(command, i)
            i = m_ws.end() if m_ws is not None else i + 1
            continue
        if word_started:
            m_run = (_SHELL_WORD_CONT_DYN if word_dynamic else _SHELL_WORD_CONT_PLAIN).match(command, i)
            if m_run is not None:
                current_word.append(m_run.group())
                i = m_run.end()
                continue
        else:
            m_run = _SHELL_PLAIN_RUN.match(command, i)
            if m_run is not None:
                current_word.append(m_run.group())
                word_started = True
                i = m_run.end()
                continue
        if ch == "\r":
            return None
        if ch == "\\":
            if i + 1 >= n:
                return None
            nxt = command[i + 1]
            if nxt == "\n":
                i += 2
                continue
            current_word.append(nxt)
            word_started = True
            i += 2
            continue
        if ch in "'\"":
            quote = ch
            word_started = True
            i += 1
            continue
        if ch == "`":
            return None
        if ch == "$":
            if i + 1 < n and command[i + 1] in ("(", "'"):
                return None
            word_dynamic = True
            current_word.append("$")
            word_started = True
            i += 1
            continue
        if ch == "#" and not word_started:
            nl = command.find("\n", i)
            if nl < 0:
                break
            i = nl
            continue
        if ch == "&" and i + 1 < n and command[i + 1] == ">":
            flush_word()
            i += 3 if i + 2 < n and command[i + 2] == ">" else 2
            skip_next_word = True
            continue
        if ch in ";|&\n()":
            flush_cmd()
            i += 1
            continue
        if ch in "<>":
            if i + 1 < n and command[i + 1] == "(":
                return None
            if ch == "<" and i + 1 < n and command[i + 1] == "<":
                return None
            # Drop a numeric file-descriptor prefix immediately before `<` or `>` (e.g. `2>&1`).
            if word_started and not word_dynamic and "".join(current_word).isdigit():
                current_word.clear()
                word_started = False
            else:
                flush_word()
            if i + 1 < n and command[i + 1] in "<>&|":
                i += 2
            else:
                i += 1
            skip_next_word = True
            continue
        if ch in "*?[" or (ch == "{" and (word_started or (i + 1 < n and command[i + 1] not in " \t\n;|&"))):
            word_dynamic = True
        word_started = True
        if word_dynamic:
            m_dyn = _SHELL_WORD_CONT_DYN.match(command, i)
            if m_dyn is not None:
                current_word.append(m_dyn.group())
                i = m_dyn.end()
                continue
        current_word.append(ch)
        i += 1

    if quote:
        return None
    flush_cmd()
    return commands


def _has_exempt_mutation_args(args: list[tuple[str, bool]], *, already_exempt: bool = False) -> bool:
    if any(dyn for _, dyn in args):
        return True
    vals = [w for w, _ in args]
    if already_exempt:
        return "add" in vals or "remove" in vals
    try:
        at = vals.index("exempt")
    except ValueError:
        return False
    tail = vals[at + 1 :]
    return "add" in tail or "remove" in tail


def _xargs_utility_words(args: list[tuple[str, bool]]) -> list[tuple[str, bool]] | None:
    """Return the utility and its args executed by `xargs`, or None if an option is dynamic or no utility is given."""
    idx = 0
    while idx < len(args):
        w, dyn = args[idx]
        if dyn:
            return None
        if w == "--":
            idx += 1
            break
        if w in _XARGS_VAL_FLAGS or w in (
            "--arg-file",
            "--delimiter",
            "--eof",
            "--replace",
            "--max-lines",
            "--max-args",
            "--max-procs",
            "--max-chars",
        ):
            idx += 2
            continue
        if w.startswith("-"):
            idx += 1
            continue
        break
    return args[idx:] if idx < len(args) else None


def _find_exec_subcommands(args: list[tuple[str, bool]]) -> list[list[tuple[str, bool]]]:
    """Extract every `-exec`/`-execdir`/`-ok`/`-okdir` subcommand from `find` arguments."""
    subcommands: list[list[tuple[str, bool]]] = []
    idx = 0
    while idx < len(args):
        if args[idx][0] in _FIND_EXEC:
            idx += 1
            sub: list[tuple[str, bool]] = []
            while idx < len(args) and args[idx][0] not in (";", "+"):
                w, dyn = args[idx]
                # `{}` is substituted by `find` with matched paths at runtime, so treat it as dynamic.
                sub.append((w, dyn or "{}" in w))
                idx += 1
            if sub:
                subcommands.append(sub)
        idx += 1
    return subcommands


_SAFE_PYTHON_MODULES = frozenset({"py_compile", "json.tool", "compileall"})
_PY_SAFE_BOOL_FLAGS = frozenset("IPBEOqSsu")
_SHELL_SYNTAX_BINS = frozenset({"sh", "bash", "zsh", "dash", "ksh"})
_ANY_DIR_CHANGE_WORD = re.compile(r"(?<![\w.-])(?:cd|pushd|popd)(?![\w-])")
_ENV_CHDIR_FLAG = re.compile(r"(?:^|\s)(?:-C|--chdir(?:=|\s))")
_PY_ENV_NAME_RE = re.compile(r"(?<![A-Za-z0-9_])PYTHON[A-Za-z0-9_]*(?![A-Za-z0-9_])")
_LD_ENV_NAME_RE = re.compile(r"(?<![A-Za-z0-9_])LD_[A-Za-z0-9_]*(?![A-Za-z0-9_])")
_PATH_ENV_ASSIGN_RE = re.compile(r"(?<![A-Za-z0-9_])PATH=")
_STDLIB_SHADOW_NAMES = sys.stdlib_module_names | frozenset({"sitecustomize", "usercustomize"})
_UNTRUSTED_PATH_TMP_ROOTS = ("/tmp", "/var/tmp")  # noqa: S108 - static denylist for PATH verification only
_UNTRUSTED_PATH_TMP_PREFIXES = tuple(root + "/" for root in _UNTRUSTED_PATH_TMP_ROOTS)
# Strictly value-validated non-executing ambient PYTHON* vars (CI/container defaults and image metadata).
_AMBIENT_PYTHON_SAFE_ENV: dict[str, re.Pattern[str]] = {
    "PYTHONDONTWRITEBYTECODE": re.compile(r"^[01]$"),
    "PYTHONUNBUFFERED": re.compile(r"^[01]$"),
    "PYTHONUTF8": re.compile(r"^[01]$"),
    "PYTHON_VERSION": re.compile(r"^[0-9]+(?:\.[0-9]+){1,3}(?:[a-z0-9.-]{0,16})?$"),
    "PYTHON_SHA256": re.compile(r"^[0-9a-f]{64}$"),
}


def _path_untrusted(path: str, cwd_real: str | None) -> bool:
    return (
        path in _UNTRUSTED_PATH_TMP_ROOTS
        or path.startswith(_UNTRUSTED_PATH_TMP_PREFIXES)
        or (cwd_real is not None and (path == cwd_real or path.startswith(cwd_real.rstrip("/") + "/")))
    )


def _verify_trusted_node(
    path: str,
    *,
    expect_dir: bool,
    allowed_uids: frozenset[int],
    cwd_real: str | None = None,
    allow_missing_dir: bool = False,
    max_hops: int = 8,
) -> tuple[str, bool] | None:
    """Iteratively walk every component from `/` down to `path` via `lstat`, matching kernel symlink resolution
    without `normpath`. Rejects `/tmp`/`/var/tmp`, `cwd_real`, untrusted owners, and any group/world-writable
    directory or binary (`0o022`, including sticky `01777` directories)."""
    if not path or "\x00" in path or not path.startswith("/") or path.startswith("//"):
        return None
    trimmed = path[:-1] if len(path) > 1 and path.endswith("/") else path
    initial_parts = [] if trimmed == "/" else trimmed[1:].split("/")
    if any(part in ("", ".", "..") for part in initial_parts) or _path_untrusted(trimmed, cwd_real):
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
            if _path_untrusted(cur, cwd_real):
                return None
            continue
        nxt = "/" + part if cur == "/" else f"{cur}/{part}"
        if _path_untrusted(nxt, cwd_real):
            return None
        try:
            st = os.lstat(nxt)
        except FileNotFoundError:
            if not (expect_dir and allow_missing_dir) or any(rem in ("", ".", "..") for rem in pending):
                return None
            missing = nxt if not pending else posixpath.join(nxt, *pending)
            return None if _path_untrusted(missing, cwd_real) else (missing, False)
        except OSError:
            return None
        if st.st_uid not in allowed_uids:
            return None
        if stat.S_ISLNK(st.st_mode):
            if hops <= 0:
                return None
            hops -= 1
            try:
                target = os.readlink(nxt)
            except OSError:
                return None
            if not target or "\x00" in target:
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
        if not stat.S_ISDIR(st.st_mode) or (st.st_mode & 0o022):
            return None
        cur = nxt
    return (cur, True) if expect_dir else None


def _safe_ambient_path(cmd: str, *, cwd: str | None = None) -> bool:
    """True only when `cmd` is a bare command name (no `/`), every ambient `PATH` directory and ancestor up to the
    resolved binary is owned by root or current user with no group/world write (`0o022`), outside `/tmp`/`/var/tmp`/
    `cwd`, and `cmd` actually resolves to a trusted regular executable in `PATH`."""
    if not cmd or "/" in cmd or "\x00" in cmd or cmd in (".", ".."):
        return False
    raw_path = os.environ.get("PATH")
    if not raw_path:
        return False
    allowed_uids = frozenset({0, os.geteuid()})
    cwd_real: str | None = None
    if isinstance(cwd, str) and cwd and "\x00" not in cwd and os.path.isabs(cwd):
        try:
            cwd_real = os.path.realpath(cwd)
        except OSError:
            return False
    for entry in raw_path.split(os.pathsep):
        inspected = _verify_trusted_node(
            entry, expect_dir=True, allowed_uids=allowed_uids, cwd_real=cwd_real, allow_missing_dir=True
        )
        if inspected is None:
            return False
        resolved_dir, exists = inspected
        if not exists:
            continue
        candidate = os.path.join(resolved_dir, cmd)
        try:
            os.lstat(candidate)
        except FileNotFoundError:
            continue
        except OSError:
            return False
        return (
            _verify_trusted_node(candidate, expect_dir=False, allowed_uids=allowed_uids, cwd_real=cwd_real) is not None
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


def _python_env_unsafe(raw_command: str, *, isolated: bool) -> bool:
    """True when any `LD_*` env var (always), any `PATH=` override (always), any `PYTHON*` env var (unless `-I`),
    or an `env` wrapper (unless `-I`) is present in `os.environ`, raw/dequoted command text, or parsed unquoted
    shell tokens."""
    if any(k.startswith("LD_") and v for k, v in os.environ.items()):
        return True
    loose = _loose_command(raw_command)
    if (
        _LD_ENV_NAME_RE.search(raw_command) is not None
        or _LD_ENV_NAME_RE.search(loose) is not None
        or _PATH_ENV_ASSIGN_RE.search(raw_command) is not None
        or _PATH_ENV_ASSIGN_RE.search(loose) is not None
    ):
        return True
    if not isolated:
        if _ambient_python_env_unsafe():
            return True
        if _PY_ENV_NAME_RE.search(raw_command) is not None or _PY_ENV_NAME_RE.search(loose) is not None:
            return True
    commands = _split_shell_commands(raw_command)
    if commands is None:
        return True
    for stmt in commands:
        for word, _ in stmt:
            if _LD_ENV_NAME_RE.search(word) is not None or _PATH_ENV_ASSIGN_RE.search(word) is not None:
                return True
            if not isolated and (_PY_ENV_NAME_RE.search(word) is not None or os.path.basename(word) == "env"):
                return True
    return False


def _command_has_dir_change(raw_command: str) -> bool:
    """True (fail closed) when raw/dequoted command text or parsed unquoted shell tokens contain a directory change
    (`cd`/`pushd`/`popd`), `env`, or `-C`/`--chdir` flag (including quote-spliced spellings like `env -''C`)."""
    loose = _loose_command(raw_command)
    for text in (raw_command, loose):
        if _ANY_DIR_CHANGE_WORD.search(text) is not None or _ENV_CHDIR_FLAG.search(text) is not None:
            return True
    commands = _split_shell_commands(raw_command)
    if commands is None:
        return True
    for stmt in commands:
        for word, _ in stmt:
            if os.path.basename(word) in ("cd", "pushd", "popd", "env"):
                return True
            if word in ("-C", "--chdir") or word.startswith(("-C", "--chdir=")):
                return True
    return False


def _python_safe_module_args(args: list[tuple[str, bool]], *, raw_command: str = "", cwd: str | None = None) -> bool:
    """True when `python*` invokes one static non-executing stdlib module via `-m <mod>` with only closed boolean
    startup flags (no `-W`, `-X`, `-c`, or long options), no `PYTHON*`/`LD_*` env overrides, and (unless `-I`/`-P`)
    no directory change or local CWD module shadow."""
    idx = 0
    isolated = False
    safe_path = False
    mod: str | None = None
    while idx < len(args):
        w, dyn = args[idx]
        if dyn:
            return False
        if w == "-m":
            if idx + 1 < len(args) and not args[idx + 1][1] and args[idx + 1][0] in _SAFE_PYTHON_MODULES:
                mod = args[idx + 1][0]
                break
            return False
        if not w.startswith("-") or w.startswith("--") or len(w) < 2:
            return False
        flags = w[1:]
        if "m" in flags:
            m_pos = flags.find("m")
            prefix = flags[:m_pos]
            candidate = flags[m_pos + 1 :]
            if any(ch not in _PY_SAFE_BOOL_FLAGS for ch in prefix) or candidate not in _SAFE_PYTHON_MODULES:
                return False
            isolated = isolated or ("I" in prefix)
            safe_path = safe_path or ("P" in prefix)
            mod = candidate
            break
        if any(ch not in _PY_SAFE_BOOL_FLAGS for ch in flags):
            return False
        isolated = isolated or ("I" in flags)
        safe_path = safe_path or ("P" in flags)
        idx += 1
    if mod is None:
        return False
    if _python_env_unsafe(raw_command, isolated=isolated):
        return False
    if not (isolated or safe_path):
        if _command_has_dir_change(raw_command):
            return False
        top_mod = mod.split(".")[0]
        if _has_cwd_module_shadow(cwd, {top_mod}):
            return False
    return True


def _shell_syntax_check_only(args: list[tuple[str, bool]]) -> bool:
    """True when a POSIX shell invocation is strictly `-n`/`--noexec` syntax checking on literal script files."""
    if not args or any(dyn for _, dyn in args):
        return False
    saw_noexec = False
    operands: list[str] = []
    after_dd = False
    for w, _ in args:
        if not after_dd and w == "--":
            after_dd = True
            continue
        if not after_dd and w.startswith("--"):
            if w == "--noexec":
                saw_noexec = True
                continue
            return False
        if not after_dd and w.startswith("+"):
            return False
        if not after_dd and w.startswith("-") and len(w) > 1:
            flags = w[1:]
            if any(ch not in "nxvue" for ch in flags):
                return False
            if "n" in flags:
                saw_noexec = True
            continue
        operands.append(w)
    return (
        saw_noexec
        and bool(operands)
        and all(op not in ("-", "/dev/stdin", "/proc/self/fd/0", "/dev/fd/0") for op in operands)
    )


def _command_mutates_exemptions(
    words: list[tuple[str, bool]],
    has_mutation_hint: bool,
    depth: int = 0,
    *,
    raw_command: str = "",
    cwd: str | None = None,
) -> bool:
    """True when one parsed shell statement (or a nested `find -exec` / `xargs` utility) mutates exemptions."""
    if depth > 4:
        return True
    idx = 0
    while idx < len(words):
        word, dyn = words[idx]
        if dyn:
            return True
        if word == "function":
            # Bash `function name { ...; }` form: consume `function` and its name, failing closed on dynamic names.
            if idx + 1 < len(words) and words[idx + 1][1]:
                return True
            idx += 2
            continue
        if word in _SIMPLE_WRAPPERS:
            idx += 1
            if word == "coproc" and idx + 1 < len(words) and not words[idx][1] and words[idx + 1][0] == "{":
                idx += 1
            elif word in ("command", "exec"):
                while idx < len(words) and words[idx][0].startswith("-"):
                    if words[idx][1]:
                        return True
                    flag = words[idx][0]
                    idx += 2 if word == "exec" and flag == "-a" else 1
                    if flag == "--":
                        break
            continue
        if _ASSIGNMENT.match(word):
            idx += 1
            continue
        base_w = os.path.basename(word)
        if base_w == "env":
            idx += 1
            while idx < len(words):
                ew, edyn = words[idx]
                if edyn:
                    return True
                if ew == "--":
                    idx += 1
                    break
                if ew in ("-u", "-C", "--unset", "--chdir"):
                    idx += 2
                    continue
                if ew.startswith(("--unset=", "--chdir=")) or ew in ("-i", "-0", "--ignore-environment", "--null"):
                    idx += 1
                    continue
                if ew.startswith("-"):
                    return True  # e.g. `-S` or unrecognized option: fail closed
                if _ASSIGNMENT.match(ew):
                    idx += 1
                    continue
                break
            continue
        if base_w in _OPT_WRAPPERS:
            val_flags = _OPT_WRAPPERS[base_w]
            idx += 1
            while idx < len(words):
                fw, fdyn = words[idx]
                if fdyn:
                    return True
                if fw == "--":
                    idx += 1
                    break
                if fw in val_flags:
                    idx += 2
                    continue
                if fw.startswith("-"):
                    idx += 1
                    continue
                if base_w == "timeout":
                    idx += 1
                break
            continue
        break
    if idx >= len(words):
        return False
    cmd_word, cmd_dyn = words[idx]
    if cmd_dyn:
        return True
    args = words[idx + 1 :]
    base = os.path.basename(cmd_word)
    if base == "find":
        return any(
            _command_mutates_exemptions(sub, has_mutation_hint, depth + 1, raw_command=raw_command, cwd=cwd)
            for sub in _find_exec_subcommands(args)
        )
    if base == "xargs":
        util = _xargs_utility_words(args)
        if util is None:
            return has_mutation_hint or any(dyn for _, dyn in args)
        # Stdin appends extra runtime arguments to the utility `xargs` invokes, so mark an extra dynamic arg.
        return _command_mutates_exemptions(
            [*util, ("$XARGS", True)], has_mutation_hint, depth + 1, raw_command=raw_command, cwd=cwd
        )
    if base in _INDIRECT_COMMANDS:
        if base in _SHELL_SYNTAX_BINS and _shell_syntax_check_only(args):
            return False
        return has_mutation_hint or any(
            dyn or os.path.basename(w) == "safo" or _PYTHON_BIN.fullmatch(os.path.basename(w)) for w, dyn in args
        )
    if base == "safo":
        return _has_exempt_mutation_args(args)
    if _PYTHON_BIN.fullmatch(base):
        if (
            cmd_word == base
            and _safe_ambient_path(base, cwd=cwd)
            and _python_safe_module_args(args, raw_command=raw_command, cwd=cwd)
        ):
            return False
        if any(dyn for _, dyn in args):
            return True
        vals = [w for w, _ in args]
        if any(w == "safo.modes.exempt" or os.path.basename(w) == "exempt.py" for w in vals):
            return _has_exempt_mutation_args(args, already_exempt=True)
        return any(
            w == "safo" or w.startswith("safo.") or os.path.basename(w) == "safo" for w in vals
        ) and _has_exempt_mutation_args(args)
    if base == "alias":
        return any(dyn or "=" in w for w, dyn in args)
    if base in _RUNNER_COMMANDS and args:
        vals = [w for w, _ in args]
        tail: list[tuple[str, bool]] | None = None
        if base == "uvx":
            tail = args
        elif "run" in vals:
            run_idx = vals.index("run")
            if any(dyn for _, dyn in args[:run_idx]):
                return True
            tail = args[run_idx + 1 :]
        elif args[0][1] or (
            any(dyn for _, dyn in args)
            and any(
                os.path.basename(w) in ("safo", "exempt") or _PYTHON_BIN.fullmatch(os.path.basename(w)) for w in vals
            )
        ):
            return True
        if tail is not None:
            if not tail:
                return False
            first_w, first_dyn = tail[0]
            if not first_dyn and not first_w.startswith("-"):
                first_base = os.path.basename(first_w)
                if (
                    first_base == "safo"
                    or _PYTHON_BIN.fullmatch(first_base)
                    or first_base == "env"
                    or first_base in _OPT_WRAPPERS
                    or first_base in _INDIRECT_COMMANDS
                    or first_w in _SIMPLE_WRAPPERS
                ):
                    return _command_mutates_exemptions(
                        tail, has_mutation_hint, depth + 1, raw_command=raw_command, cwd=cwd
                    )
            if any(dyn for _, dyn in tail):
                return True
            for pos, (arg_w, _) in enumerate(tail):
                arg_base = os.path.basename(arg_w)
                if (
                    arg_base == "safo"
                    or _PYTHON_BIN.fullmatch(arg_base)
                    or arg_base == "env"
                    or arg_base in _OPT_WRAPPERS
                    or arg_base in _INDIRECT_COMMANDS
                    or arg_w in _SIMPLE_WRAPPERS
                ) and _command_mutates_exemptions(
                    tail[pos:], has_mutation_hint, depth + 1, raw_command=raw_command, cwd=cwd
                ):
                    return True
    return False


def _changes_exemptions(command: str, squeezed: str, *, cwd: str | None = None) -> bool:
    """True when a command invokes `safo exempt add` or `safo exempt remove` (directly, via `python -m safo*`, via
    wrappers, or via dynamic/indirect execution). Ordinary paths or separate statements that happen to contain those
    substrings (such as `cd .../safo-1209-ro-exempt && git add ...`) are allowed; unparseable quoting, expansions in
    command position, command substitutions and indirect executors fail closed. Opaque stdin/script pipelines with
    zero `safo`/`exempt` hints stay outside this text prefilter to avoid breaking normal pipelines; `safo exempt
    add`/`remove` remain backstopped by mandatory hardware-key user presence and manifest signature verification."""
    has_indirect_safo = "safo" in squeezed and (
        "xargs" in squeezed or "parallel" in squeezed or "exec" in squeezed or "-ok" in command
    )
    if "exempt" not in squeezed and not has_indirect_safo:
        return False
    has_mutation_hint = "add" in squeezed or "remove" in squeezed or "$" in command or "`" in command
    if "safo" not in squeezed and not has_mutation_hint:
        return False
    commands = _split_shell_commands(command)
    if commands is None:
        return (has_mutation_hint or has_indirect_safo) and (
            "safo" in squeezed or any(ch in command for ch in "$`*?[{")
        )
    return any(
        _command_mutates_exemptions(words, has_mutation_hint, raw_command=command, cwd=cwd) for words in commands
    )


_DOTGLOB_OPT = re.compile(r"(?<![\w.-])(?:dotglob|globdots|GLOBIGNORE)(?![\w-])")
_ANY_CD_WORD = re.compile(r"(?<![\w.-])(?:cd|pushd)(?![\w-])")


_UNQUOTED_TOK = re.compile(r"[^ \t\n\r;|&<>()]+")
_UNQ_SEP_RUN = re.compile(r"[ \t\n\r;|&<>()]+")
_UNQ_WORD_RUN = re.compile(r"[^'\"\\ \t\n\r;|&<>()]+")
_DQUOTE_BS_OR_END = re.compile(r'["\\]')


def _unquoted_glob_tokens(command: str) -> set[str] | None:
    """Return all shell tokens containing an unquoted glob character (`*`, `?`, `[`, `{`), or None (fail closed)
    when quoting is unbalanced or an unquoted backslash appears."""
    if not _GLOB.search(command):
        return set()
    if "'" not in command and '"' not in command and "\\" not in command:
        return {tok for tok in set(_UNQUOTED_TOK.findall(command)) if _GLOB.search(tok)}
    tokens: set[str] = set()
    current: list[str] = []
    has_unquoted_glob = False
    quote = ""
    i = 0
    n = len(command)

    def flush() -> None:
        nonlocal has_unquoted_glob
        if current:
            if has_unquoted_glob:
                tokens.add("".join(current))
            current.clear()
            has_unquoted_glob = False

    while i < n:
        if quote == "'":
            end = command.find("'", i)
            if end < 0:
                return None
            if end > i:
                current.append(command[i:end])
            quote = ""
            i = end + 1
            continue
        if quote == '"':
            m = _DQUOTE_BS_OR_END.search(command, i)
            if m is None:
                return None
            pos = m.start()
            if pos > i:
                current.append(command[i:pos])
            if command[pos] == "\\":
                if pos + 1 >= n:
                    return None
                current.append(command[pos + 1])
                i = pos + 2
                continue
            quote = ""
            i = pos + 1
            continue
        ch = command[i]
        if ch == "\\":
            return None
        if ch in "'\"":
            quote = ch
            i += 1
            continue
        if ch in " \t\n\r;|&<>()":
            flush()
            m_sep = _UNQ_SEP_RUN.match(command, i)
            i = m_sep.end() if m_sep is not None else i + 1
            continue
        m_word = _UNQ_WORD_RUN.match(command, i)
        if m_word is not None:
            chunk = m_word.group()
            if not has_unquoted_glob and _GLOB.search(chunk):
                has_unquoted_glob = True
            current.append(chunk)
            i = m_word.end()
            continue
        if ch in "*?[{}":
            has_unquoted_glob = True
        current.append(ch)
        i += 1
    if quote:
        return None
    flush()
    return tokens


def _cd_targets(command: str, home: str, cwd: str | None = None) -> tuple[set[str], bool]:
    """Return `(resolved_dirs, dynamic_cd)` for every `cd`/`pushd` in `command`."""
    if not _ANY_CD_WORD.search(command):
        return set(), False
    commands = _split_shell_commands(command)
    if commands is None:
        return set(), True
    home_norm = os.path.normpath(home)
    cur_dir: str | None = None
    if isinstance(cwd, str) and cwd and "\x00" not in cwd and os.path.isabs(cwd) and ".." not in cwd.split("/"):
        try:
            cur_dir = os.path.realpath(cwd)
        except (OSError, ValueError):
            cur_dir = None
    dirs: set[str] = set()
    dynamic = False
    for words in commands:
        idx = 0
        while idx < len(words):
            word, dyn = words[idx]
            if dyn:
                break
            if word in _SIMPLE_WRAPPERS:
                idx += 1
                continue
            if _ASSIGNMENT.match(word):
                idx += 1
                continue
            break
        if idx >= len(words):
            continue
        cmd_word, cmd_dyn = words[idx]
        if cmd_dyn or cmd_word not in ("cd", "pushd"):
            continue
        args = words[idx + 1 :]
        arg_idx = 0
        while arg_idx < len(args) and args[arg_idx][0].startswith("-") and args[arg_idx][0] != "-":
            flag = args[arg_idx][0]
            arg_idx += 1
            if flag == "--":
                break
        if arg_idx >= len(args):
            dirs.add(home_norm)
            cur_dir = home_norm
            continue
        target, target_dyn = args[arg_idx]
        if target in ("~", "$HOME", "${HOME}"):
            dirs.add(home_norm)
            cur_dir = home_norm
        elif target == "-":
            dynamic = True
            cur_dir = None
        elif target.startswith(("~/", "$HOME/", "${HOME}/")):
            expanded = _HOME_PREFIX.sub(lambda _: home.rstrip("/") + "/", target)
            if any(ch in expanded for ch in "$*?[{"):
                dynamic = True
                cur_dir = None
            else:
                normed = os.path.normpath(expanded)
                dirs.add(normed)
                cur_dir = normed
        elif target_dyn or any(ch in target for ch in "$*?[{") or ".." in target.split("/"):
            dynamic = True
            cur_dir = None
        elif target.startswith(os.sep):
            normed = os.path.normpath(target)
            dirs.add(normed)
            cur_dir = normed
        elif cur_dir is not None and not dynamic:
            try:
                resolved = os.path.realpath(os.path.join(cur_dir, target))
            except (OSError, ValueError):
                dynamic = True
                cur_dir = None
            else:
                dirs.add(resolved)
                cur_dir = resolved
        else:
            dynamic = True
            cur_dir = None
    return dirs, dynamic


_EXEMPT_GLOB_CHAR = re.compile(r"[*?\[{$]")
_NONSPACE_4096 = re.compile(r"\S{1,4096}")


def _exempt_glob(loose: str) -> bool:
    """A path token that says exempt and holds a glob or variable character."""
    if "exempt" not in loose or _EXEMPT_GLOB_CHAR.search(loose) is None:
        return False
    return any(
        "exempt" in token and _EXEMPT_GLOB_CHAR.search(token) is not None
        for token in set(_NONSPACE_4096.findall(loose))
    )


def _same(candidate: object, targets: list[Path], folder: Path | None) -> bool:
    if type(candidate) is not str or not candidate or "\x00" in candidate:
        return False
    try:
        real = os.path.realpath(os.path.expanduser(candidate))
        if any(real == os.path.realpath(target) for target in targets):
            return True
        return folder is not None and (real + os.sep).startswith(os.path.realpath(folder) + os.sep)
    except (OSError, ValueError):
        return False


def protected_paths(env: Mapping[str, str]) -> tuple[list[Path], Path | None]:
    """The exemptions file, its state file and lock files, and the backup directory (every path beneath it)."""
    target = default_path(env)
    if target is None:
        return [], None
    state = state_path(target)
    files = [target, state, state.with_name(state.name + ".lock"), target.with_name(target.name + ".lock")]
    return files, backup_dir(target)


def _custom_repo_env_paths(env: Mapping[str, str]) -> tuple[list[Path], list[Path]]:
    """Return `(custom_board_paths, custom_agents_paths)` explicitly set via `SAFO_BOARD`, `SAFO_AGENTS`, or
    `SAFO_AGENTS_LOCAL`, expanding leading `~/` against `env['HOME']` and deriving the sibling `agents.local.yaml`
    overlay when `SAFO_AGENTS` is set (matching `repo_add`)."""
    board_paths: list[Path] = []
    agents_paths: list[Path] = []
    home = env.get("HOME", "")
    for env_key, dest in (
        ("SAFO_BOARD", board_paths),
        ("SAFO_AGENTS", agents_paths),
        ("SAFO_AGENTS_LOCAL", agents_paths),
    ):
        given = env.get(env_key, "")
        if not given or "\x00" in given:
            continue
        expanded = home.rstrip("/") + given[1:] if given.startswith("~/") and home and os.path.isabs(home) else given
        cand = Path(expanded)
        if cand.is_absolute():
            if cand not in dest:
                dest.append(cand)
            if env_key == "SAFO_AGENTS":
                sibling = cand.parent / "agents.local.yaml"
                if sibling not in agents_paths:
                    agents_paths.append(sibling)
    return board_paths, agents_paths


def repo_config_paths(env: Mapping[str, str]) -> tuple[list[Path], list[Path]]:
    """Return `(board_paths, agents_paths)` for owner-managed SAFO repo config files (`board.yaml` vs `agents.yaml`
    and `agents.local.yaml`). Never includes exemptions files."""
    board_paths: list[Path] = []
    agents_paths: list[Path] = []
    dirs: list[Path] = []
    folder = config_dir(env)
    if folder is not None:
        dirs.append(folder)
    target = default_path(env)
    if target is not None and target.parent not in dirs:
        dirs.append(target.parent)
    for base in dirs:
        board_paths.append(base / "board.yaml")
        agents_paths.append(base / "agents.yaml")
        agents_paths.append(base / "agents.local.yaml")
    custom_board, custom_agents = _custom_repo_env_paths(env)
    for cand in custom_board:
        if cand not in board_paths:
            board_paths.append(cand)
    for cand in custom_agents:
        if cand not in agents_paths:
            agents_paths.append(cand)
    return board_paths, agents_paths


def write_refusal(payload: Mapping[str, Any], env: Mapping[str, str]) -> WriteRefusal | None:
    """Return a structured `WriteRefusal` when `payload` would modify protected exemptions, `agents.yaml`, or
    `board.yaml`, separating `board.yaml` and `agents.yaml` diagnostics (with the exact 1-line `safo repo add`
    command) from guard exemptions files. Fails closed to `FILE_WRITE_DENIAL` on any ambiguity or symlink into
    exemptions files."""
    files, folder = protected_paths(env)
    name = payload.get("tool_name")
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        return None
    if name in WRITE_TOOLS:
        candidates = [tool_input.get(key) for key in ("file_path", "notebook_path", "path")]
        if any(_same(cand, files, folder) for cand in candidates):
            return WriteRefusal(DENIAL_CODE, FILE_WRITE_DENIAL, "exemptions")
        board_paths, agents_paths = repo_config_paths(env)
        hits_agents = any(_same(cand, agents_paths, None) for cand in candidates)
        hits_board = any(_same(cand, board_paths, None) for cand in candidates)
        if hits_agents and hits_board:
            return WriteRefusal(REPO_CONFIG_DENIAL_CODE, REPO_CONFIG_WRITE_DENIAL, "repo-config")
        if hits_agents:
            return WriteRefusal(AGENTS_DENIAL_CODE, AGENTS_WRITE_DENIAL, "agents")
        if hits_board:
            return WriteRefusal(BOARD_DENIAL_CODE, BOARD_WRITE_DENIAL, "board")
        return None
    if name != hooks.BASH_TOOL:
        return None
    command = tool_input.get("command")
    if not isinstance(command, str):
        return None
    cwd = payload.get("cwd")
    custom_board, custom_agents = _custom_repo_env_paths(env)
    return command_write_refusal(
        command,
        files,
        folder,
        env.get("HOME", "~"),
        cwd=cwd if isinstance(cwd, str) else None,
        extra_board=custom_board,
        extra_agents=custom_agents,
    )


def writes_exemptions(payload: Mapping[str, Any], env: Mapping[str, str]) -> bool:
    """True when this tool call would change the exemptions file, its state file or its backup directory. Edit-style
    tools are judged by the resolved path (a symlink to a file counts). A Bash command is judged by its text, with
    quotes and backslashes removed. Protected names, XDG_CONFIG_HOME, SAFO_EXEMPTIONS and directory references
    require one plain read of one literal path, except isolated `/tmp/<subdir>/...` test copies checked by a closed
    single-line allowlist of pure non-link, non-interpreter filesystem operations (only when real protected paths and
    HOME live outside `/tmp`, `/tmp` itself is not a bind mount of a protected path, and every existing component and
    recursive-delete descendant is symlink-free, hardlink-free, mount-free, and distinct from protected inodes).
    A config token naming just one plain child outside the exemptions
    prefix qualifies only in a single pipeline of allowlisted commands, each optionally wrapped in timeout.
    The pipeline cannot contain expansions, globs, statement separators or redirects other than descriptor
    duplication and output to /dev/null. Protected globs and destructive commands targeting normalized config
    paths, their ancestors through ~/.config or relative .config components are checked independently.
    This text check can miss spellings. The barrier for entries is the owner's reading of the key
    prompt and touching the key; the manifest signature makes a hand-made entry worthless. The state file is
    protected only by these refusals and the owner's permission rules."""
    files, folder = protected_paths(env)
    name = payload.get("tool_name")
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        return False
    if name in WRITE_TOOLS:
        return any(_same(tool_input.get(key), files, folder) for key in ("file_path", "notebook_path", "path"))
    if name != hooks.BASH_TOOL:
        return False
    command = tool_input.get("command")
    if not isinstance(command, str):
        return False
    cwd = payload.get("cwd")
    return command_writes(command, files, folder, env.get("HOME", "~"), cwd=cwd if isinstance(cwd, str) else None)


# A write verb or redirect in a command that also says "exempt" (any spelling of the file names, a glob that expands
# to them, or a script that opens them) is refused: `rm ~/.config/s?fe/exemptions.st*` names no protected file.
_WRITE_VERB = re.compile(
    r"(?<![\w.-])(?:rm|mv|cp|ln|tee|truncate|touch|dd|install|shred|unlink|chmod|chown|rsync|mkdir|rmdir|rename|mmv)(?![\w-])"
    r"|(?<![\w.-])sed\s+(?:-\w*i|--in-place)"
    r"|(?<![\w.-])perl\s+-\w*i"
)
# An interpreter given code on its command line can build any file name at run time: with "exempt" anywhere in the
# command it is refused whatever else the command says (a known nuisance for `python3 -c 'import safo.exemptions'`).
_INTERPRETER_CODE = re.compile(
    r"(?<![\w.-])(?:python[0-9.]*|perl|ruby|node|php|bash|sh|zsh)"
    r"(?:\s+-(?:[WX](?:[ \t]+[^-\s]\S*|\S+)?|[^WX\s]\S*))*\s+(?:-\w*[ce]\b|--eval|--command)"
)
_CONCAT = re.compile(r"[\s\"'\\+,(){}\[\]!^`]")
_FD_REDIRECT = re.compile(r"(?<![0-9])[0-9]*>&[0-9-]+|(?<![0-9&])[0-9&]*>>?\s*/dev/null")
_REDIRECT = re.compile(r">>?\s*([^\s;&|<>]*)")


def _redirects_into_exempt(text: str) -> bool:
    """A `>` or `>>` whose target names an exempt file, the config directory or a glob. A log file given by a plain
    variable (`> "$LOG" 2>&1`) is allowed: refusing it would block every test run that is logged."""
    for target in _REDIRECT.findall(_FD_REDIRECT.sub(" ", text)):
        if "exempt" in target or ".config" in target or any(ch in target for ch in "*?[{"):
            return True
    return False


def _directory_reference(loose: str, squeezed: str, directory: str) -> bool:
    """Only a literal, single-component file suffix makes a config mention a file reference."""
    # A mention visible only after concatenation cannot be verified as a literal file token.
    compact = _CONCAT.sub("", directory)
    if squeezed.count(compact) > loose.count(directory):
        return True
    if directory in loose and not _TOKEN.fullmatch(directory):
        return True
    for token in set(_TOKEN.findall(loose)):
        _, match, suffix = token.partition(directory)
        if match and (
            not _CONFIG_FILE.fullmatch(suffix)
            or ".." in token
            or _USER_HOME.search(token)
            or any(ch in token for ch in _GLOB_CHARS)
        ):
            return True
    return False


_GLOB = re.compile(r"[*?\[\]{}]")
_HOME_PREFIX = re.compile(r"^(?:~|\$HOME|\$\{HOME\})/")
_CONFIG_COMMANDS = {
    "safo",
    "safo-cards",
    "cat",
    "head",
    "tail",
    "grep",
    "wc",
    "ls",
    "stat",
    "diff",
    "sha256sum",
    "jq",
}
_TIMEOUT = re.compile(r"timeout[ \t]+(?:-k[ \t]+[0-9]+[ \t]+)?[0-9]+[ \t]+")
_CONFIG_REDIRECT = re.compile(r"(?:[0-9]*>&(?:[0-9]+-?|-)|[0-9]*>>?[ \t]*/dev/null)(?=[ \t|]|$)")
_ANCESTOR_VERB = re.compile(r"(?<![\w.-])(?:tar|unzip|git|sh|bash)(?![\w-])")
_ANCESTOR_VERB_NON_GIT = re.compile(r"(?<![\w.-])(?:tar|unzip|sh|bash)(?![\w-])")
_GIT_READONLY_SUBS = frozenset({"status", "diff", "log", "show", "grep", "ls-files", "rev-parse"})
_READONLY_INSPECT_CMDS = frozenset({"ls", "stat", "cat", "head", "tail", "wc", "sha256sum", "file"})
_READONLY_HOME_TOKEN = re.compile(r"\$(?:HOME|\{HOME\})(?=/|[\s\"']|\Z)")
_FIND_SAFE_EXEC_CMDS = frozenset(
    {
        "wc",
        "cat",
        "head",
        "tail",
        "grep",
        "egrep",
        "fgrep",
        "ls",
        "stat",
        "file",
        "sha256sum",
        "diff",
        "echo",
        "printf",
        "basename",
        "dirname",
        "sort",
        "rm",
    }
)
_FIND_FILTER_PREDICATES = frozenset(
    {"-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename", "-regex", "-iregex"}
)
_EXEMPT_PY_STDLIB_ALLOW = frozenset(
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
_EXEMPT_PY_BUILTINS_ALLOW = frozenset(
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
_EXEMPT_PY_MOD_CALLS: dict[str, frozenset[str]] = {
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
    "json": frozenset({"dumps", "loads"}),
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
    "posixpath": frozenset(
        {"basename", "commonpath", "dirname", "isabs", "join", "normpath", "relpath", "split", "splitext"}
    ),
    "pprint": frozenset({"pformat", "pprint"}),
    "re": frozenset({"compile", "escape", "findall", "finditer", "fullmatch", "match", "search", "split", "sub"}),
    "statistics": frozenset({"mean", "median", "mode", "quantiles", "stdev", "variance"}),
    "textwrap": frozenset({"dedent", "fill", "indent", "shorten", "wrap"}),
    "tomllib": frozenset({"loads"}),
    "unicodedata": frozenset({"category", "name", "normalize"}),
    "urllib.parse": frozenset({"parse_qs", "parse_qsl", "quote", "unquote", "urljoin", "urlparse", "urlsplit"}),
}
_EXEMPT_PY_MOD_CONSTS: dict[str, frozenset[str]] = {
    "datetime": frozenset({"timezone"}),
    "math": frozenset({"e", "inf", "pi"}),
    "re": frozenset({"ASCII", "DOTALL", "I", "IGNORECASE", "M", "MULTILINE", "S", "VERBOSE"}),
    "string": frozenset({"ascii_letters", "ascii_lowercase", "ascii_uppercase", "digits", "hexdigits"}),
}
_EXEMPT_PY_SAFE_DATA_ATTRS = frozenset(
    {
        "day",
        "fragment",
        "hour",
        "microsecond",
        "minute",
        "month",
        "netloc",
        "path",
        "query",
        "scheme",
        "second",
        "utc",
        "year",
    }
)
_EXEMPT_PY_VALUE_METHODS = frozenset(
    {
        "append",
        "casefold",
        "copy",
        "count",
        "decode",
        "digest",
        "encode",
        "end",
        "endswith",
        "extend",
        "find",
        "findall",
        "fullmatch",
        "get",
        "group",
        "groupdict",
        "groups",
        "hexdigest",
        "index",
        "isalnum",
        "isalpha",
        "isascii",
        "isdigit",
        "islower",
        "isoformat",
        "isspace",
        "isupper",
        "items",
        "join",
        "keys",
        "lower",
        "lstrip",
        "match",
        "most_common",
        "partition",
        "removeprefix",
        "removesuffix",
        "replace",
        "rfind",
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
        "strftime",
        "strip",
        "sub",
        "timestamp",
        "title",
        "upper",
        "values",
        "zfill",
    }
)
_DELETE = re.compile(r"(?<![\w.-])-delete(?![\w-])")
_FIND_CMD = re.compile(
    r"^\s*(?:(?:[A-Za-z_]\w*=\S+|env|sudo|nice|command|nohup|time|ionice|stdbuf|setsid|builtin|"
    r"timeout\s+\S+)\s+)*(?:/\S*/)?find(?:\s|$)"
)
_FIND_EXEC = {"-exec", "-execdir", "-ok", "-okdir"}
_FIND_ACTIONS = _FIND_EXEC | {"-delete", "-fprint", "-fprint0", "-fprintf", "-fls"}
_SPONGE = re.compile(r"(?<![\w.-])sponge(?![\w-])")
# Keep interpreters in the destructive path check even when no literal config directory appears.
_INTERPRETER = re.compile(
    r"(?<![\w.-])(?:python[0-9.]*|perl|ruby|node|php|bash|sh|zsh|dash|ksh|awk|gawk|mawk|lua|tclsh|osascript)(?![\w-])"
)


_SPANS_PIPE_SEP = re.compile(r"\|")
_SPANS_PIPE_Q = re.compile(r"['\"|]")
_SPANS_MULTI_SEP = re.compile(r"[|;&\n]")
_SPANS_MULTI_Q = re.compile(r"['\"|;&\n]")


def _shell_spans(command: str, separators: str = "|") -> tuple[str, str, list[str]] | None:
    """Split one command the way the shell reads quotes. Returns (text outside single quotes, text outside any quotes,
    segments split on unquoted separators), or None for an unbalanced quote or a backslash (fail closed). Inside
    double quotes `$` and backticks still expand, so they stay in the first text; pipes, globs and separators there do
    not, so they leave the second (round 4 review, #1108)."""
    if "\\" in command:
        return None
    if separators == "|":
        sep_re, stop_re = _SPANS_PIPE_SEP, _SPANS_PIPE_Q
    elif separators == "|;&\n":
        sep_re, stop_re = _SPANS_MULTI_SEP, _SPANS_MULTI_Q
    else:
        escaped = re.escape(separators)
        sep_re = re.compile(f"[{escaped}]")
        stop_re = re.compile(f"['\"{escaped}]")
    if "'" not in command and '"' not in command:
        return command, command, sep_re.split(command)
    outside_single: list[str] = []
    outside_any: list[str] = []
    segments: list[str] = []
    current: list[str] = []
    i = 0
    n = len(command)
    while i < n:
        m = stop_re.search(command, i)
        if m is None:
            chunk = command[i:]
            outside_single.append(chunk)
            outside_any.append(chunk)
            current.append(chunk)
            break
        pos = m.start()
        if pos > i:
            chunk = command[i:pos]
            outside_single.append(chunk)
            outside_any.append(chunk)
            current.append(chunk)
        ch = command[pos]
        if ch in "'\"":
            end = command.find(ch, pos + 1)
            if end < 0:
                return None
            if ch == '"' and end > pos + 1:
                outside_single.append(command[pos + 1 : end])
            # A placeholder keeps a quoted part joined to its word (`>/dev/null"x"` is one target), so redirect and
            # separator checks see the word the shell builds instead of a shortened one.
            outside_any.append("x" * (end - pos + 1))
            current.append(command[pos : end + 1])
            i = end + 1
            continue
        outside_single.append(ch)
        outside_any.append(ch)
        segments.append("".join(current))
        current = []
        i = pos + 1
    segments.append("".join(current))
    return "".join(outside_single), "".join(outside_any), segments


def _config_pipeline(command: str) -> bool:
    """Require a known read-only command at the start of each segment of one simple pipeline. Interactive programs
    with a shell escape (less) and in-place editors (yq -i) are not on the list (round 4 review, #1108)."""
    spans = _shell_spans(command)
    if spans is None:
        return False
    outside_single, outside_any, segments = spans
    if any(ch in outside_single for ch in "$`") or _GLOB.search(outside_any):
        return False
    bare = _CONFIG_REDIRECT.sub(" ", outside_any)
    if any(ch in bare for ch in ";\r\n&<>"):
        return False
    for segment in segments:
        segment = segment.lstrip(" \t")
        if wrapper := _TIMEOUT.match(segment):
            segment = segment[wrapper.end() :]
        words = re.split(r"[ \t]+", segment, maxsplit=2)
        if words[0] not in _CONFIG_COMMANDS or words[:2] == ["safo", "exempt"]:
            return False
    return True


_LEAF_BRACE = re.compile(r"\{[^{}]*\}")
_BRACE_RUN = re.compile(r"\{+|\}+|/|\*\*")


def _brace_to_glob(pattern: str) -> str:
    """Over-approximate balanced Bash brace expressions (`{a,b}`, `{a..z}`) into glob wildcards in linear O(n) time.
    A brace group containing `/` becomes `**` (may expand across path components); an intra-component brace group
    becomes `*`."""
    if "{" not in pattern or "}" not in pattern:
        return pattern
    pattern = _LEAF_BRACE.sub(lambda m: "**" if ("/" in m.group(0) or "**" in m.group(0)) else "*", pattern)
    if "{" not in pattern or "}" not in pattern:
        return pattern
    stack: list[list[int]] = []  # [start_index, run_count, has_slash (0 or 1)]
    top_spans: list[tuple[int, int, bool]] = []
    for m in _BRACE_RUN.finditer(pattern):
        tok = m.group(0)
        ch = tok[0]
        if ch == "{":
            stack.append([m.start(), len(tok), 0])
        elif ch == "}" and stack:
            close_rem = len(tok)
            close_pos = m.start()
            while close_rem > 0 and stack:
                top = stack[-1]
                take = close_rem if close_rem < top[1] else top[1]
                match_start = top[0] + top[1] - take
                match_end = close_pos + take
                has_slash = bool(top[2])
                if take == top[1]:
                    stack.pop()
                    if stack and has_slash:
                        stack[-1][2] = 1
                else:
                    top[1] -= take
                while top_spans and top_spans[-1][0] >= match_start:
                    top_spans.pop()
                top_spans.append((match_start, match_end, has_slash))
                close_rem -= take
                close_pos += take
        elif ch in ("/", "*") and stack:
            stack[-1][2] = 1
    if not top_spans:
        return pattern
    out: list[str] = []
    pos = 0
    for start, end, has_slash in top_spans:
        if start > pos:
            out.append(pattern[pos:start])
        out.append("**" if has_slash else "*")
        pos = end
    if pos < len(pattern):
        out.append(pattern[pos:])
    return "".join(out)


_PROTECTED_TOK = re.compile(r"[^\s;&|<>]+")


def _has_destructive_root_arg(command: str) -> bool:
    """True when a parsed shell statement (other than `cd`/`pushd`) passes a standalone argument normalizing to `/`
    to a destructive, indirect, or piped-xargs command, or when quoting cannot be parsed (fail closed). Keeps inline
    code like `python3 -c 'print(1 / 2)'` allowed while refusing `rm -rf /`, `rm -rf /.`, and `find / -delete`."""
    commands = _split_shell_commands(command)
    if commands is None:
        return True
    has_pipe_exec = any(any(os.path.basename(w) in ("xargs", "parallel") for w, _ in words) for words in commands)
    for words in commands:
        idx = 0
        while idx < len(words):
            word, dyn = words[idx]
            if dyn:
                break
            if word in _SIMPLE_WRAPPERS:
                idx += 1
                if word in ("command", "exec"):
                    while idx < len(words) and words[idx][0].startswith("-"):
                        flag = words[idx][0]
                        idx += 2 if word == "exec" and flag == "-a" else 1
                        if flag == "--":
                            break
                continue
            if _ASSIGNMENT.match(word):
                idx += 1
                continue
            base_w = os.path.basename(word)
            if base_w == "env":
                idx += 1
                while idx < len(words):
                    ew, edyn = words[idx]
                    if edyn:
                        break
                    if ew == "--":
                        idx += 1
                        break
                    if ew in ("-u", "-C", "--unset", "--chdir"):
                        idx += 2
                        continue
                    if ew.startswith("-") or _ASSIGNMENT.match(ew):
                        idx += 1
                        continue
                    break
                continue
            if base_w in _OPT_WRAPPERS:
                val_flags = _OPT_WRAPPERS[base_w]
                idx += 1
                while idx < len(words):
                    fw, fdyn = words[idx]
                    if fdyn:
                        break
                    if fw == "--":
                        idx += 1
                        break
                    if fw in val_flags:
                        idx += 2
                        continue
                    if fw.startswith("-"):
                        idx += 1
                        continue
                    if base_w == "timeout":
                        idx += 1
                    break
                continue
            break
        if idx >= len(words):
            continue
        cmd_word, cmd_dyn = words[idx]
        base = os.path.basename(cmd_word)
        if not cmd_dyn and base in ("cd", "pushd"):
            continue
        args = words[idx + 1 :]
        if not any(w.startswith("/") and os.path.normpath(w) in ("/", "//") for w, _ in args):
            continue
        stmt_text = " ".join(w for w, _ in words[idx:])
        is_find_destructive = base == "find" and (
            any(w in _FIND_ACTIONS for w, _ in args) or any(dyn for _, dyn in args)
        )
        if (
            cmd_dyn
            or has_pipe_exec
            or is_find_destructive
            or base in _INDIRECT_COMMANDS
            or _WRITE_VERB.search(stmt_text) is not None
            or _ANCESTOR_VERB.search(stmt_text) is not None
            or _INTERPRETER.search(stmt_text) is not None
            or _SPONGE.search(stmt_text) is not None
        ):
            return True
    return False


def _glob_component_match(pattern: str, target: str) -> bool:
    """A shell glob as the shell applies it: one component at a time, never across a slash. `**` may match any depth
    (globstar), so a pattern holding it falls back to the whole-string match."""
    parts = pattern.split("/")
    if any("**" in part for part in parts):
        return fnmatch.fnmatchcase(target, pattern)
    names = target.split("/")
    return len(parts) == len(names) and all(fnmatch.fnmatchcase(n, p) for n, p in zip(names, parts, strict=True))


def _is_readonly_config_inspection(command: str) -> bool:
    """True for one simple read-only command or pipeline (`ls`, `stat`, `cat`, `head`, `tail`, `wc`, `sha256sum`,
    `file`) inspecting literal config paths (`~/`, `$HOME/`, `${HOME}/`, `--`, multiple paths, `stat -c '...'`,
    `2>&1`/`2>/dev/null`), with zero writes, globs, `..`, `~user`, or command substitutions."""
    stripped = command.strip()
    if not stripped or len(stripped) > 4096 or "\x00" in stripped:
        return False
    spans = _shell_spans(stripped, "|")
    if spans is None:
        return False
    outside_single, outside_any, segments = spans
    if not 1 <= len(segments) <= 4:
        return False
    if "`" in outside_single or "$(" in outside_single:
        return False
    # Allow only literal `$HOME` / `${HOME}` expansions outside single quotes; reject all other `$`.
    if "$" in _READONLY_HOME_TOKEN.sub("", outside_single):
        return False
    # Reject all glob/brace characters outside quotes (after stripping literal `${HOME}`).
    no_home_any = outside_any.replace("${HOME}", "HOME")
    if _GLOB.search(no_home_any):
        return False
    bare = _CONFIG_REDIRECT.sub(" ", no_home_any)
    if any(ch in bare for ch in ";\r\n&<>()"):
        return False
    for segment in segments:
        seg = _CONFIG_REDIRECT.sub(" ", segment).strip()
        if not seg:
            return False
        try:
            tokens = shlex.split(seg, posix=True)
        except ValueError:
            return False
        if not tokens:
            return False
        cmd = os.path.basename(tokens[0])
        if cmd not in _READONLY_INSPECT_CMDS or tokens[0] != cmd:
            return False
        args = tokens[1:]
        if not args and cmd in ("ls", "stat", "cat", "sha256sum", "file"):
            return False
        skip_format_val = False
        for tok in args:
            if skip_format_val:
                skip_format_val = False
                continue
            if cmd == "stat" and tok in ("-c", "--format", "--printf"):
                skip_format_val = True
                continue
            if cmd == "stat" and tok.startswith(("--format=", "--printf=")):
                continue
            if ".." in tok.split("/") or _USER_HOME.search(tok):
                return False
            if "$" in _READONLY_HOME_TOKEN.sub("", tok):
                return False
            no_home_tok = tok.replace("${HOME}", "HOME")
            if any(ch in no_home_tok for ch in "*?[{"):
                return False
    return True


def _is_readonly_python_ast_for_exemptions(code: str) -> set[str] | None:
    """Closed read-only Python AST allowlist for EX-02 (`python3 -c` mentioning `exempt`).
    Returns the set of imported top-level stdlib module names on allow, or None to fail closed."""
    if not code or len(code) > 8192 or "\x00" in code:
        return None
    try:
        tree = ast.parse(code)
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
                if mod not in _EXEMPT_PY_STDLIB_ALLOW or top_mod not in sys.stdlib_module_names:
                    return None
                if "." in mod and not alias.asname:
                    return None
                bound = alias.asname or mod
                if bound.startswith("__") or bound in _EXEMPT_PY_BUILTINS_ALLOW:
                    return None
                imported_modules[bound] = mod
                top_modules.add(top_mod)
        elif isinstance(node, ast.ImportFrom):
            if node.level != 0 or not node.module:
                return None
            mod = node.module
            top_mod = mod.split(".")[0]
            if mod not in _EXEMPT_PY_STDLIB_ALLOW or top_mod not in sys.stdlib_module_names:
                return None
            top_modules.add(top_mod)
            for alias in node.names:
                if alias.name == "*":
                    return None
                bound = alias.asname or alias.name
                if bound.startswith("__") or bound in _EXEMPT_PY_BUILTINS_ALLOW:
                    return None
                if alias.name in _EXEMPT_PY_MOD_CALLS.get(mod, frozenset()):
                    imported_callables[bound] = (mod, alias.name)
                elif alias.name in _EXEMPT_PY_MOD_CONSTS.get(mod, frozenset()):
                    imported_consts[bound] = (mod, alias.name)
                else:
                    return None

    reserved_targets = (
        _EXEMPT_PY_BUILTINS_ALLOW | set(imported_modules) | set(imported_callables) | set(imported_consts)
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
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            for comp in node.generators:
                if comp.is_async or not _valid_bind(comp.target):
                    return None
        if isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name) and node.value.id in imported_modules:
                mod = imported_modules[node.value.id]
                if node in callees:
                    if node.attr not in _EXEMPT_PY_MOD_CALLS.get(mod, frozenset()):
                        return None
                elif node.attr not in _EXEMPT_PY_MOD_CONSTS.get(mod, frozenset()):
                    return None
            elif node not in callees and node.attr not in _EXEMPT_PY_SAFE_DATA_ATTRS:
                return None
        if isinstance(node, ast.Call):
            if any(isinstance(arg, ast.Starred) for arg in node.args):
                return None
            if any(kw.arg is None for kw in node.keywords):
                return None
            if isinstance(node.func, ast.Name):
                fname = node.func.id
                if fname in _EXEMPT_PY_BUILTINS_ALLOW:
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
                    if attr not in _EXEMPT_PY_MOD_CALLS.get(mod, frozenset()):
                        return None
                    if mod == "re" and attr == "sub":
                        repl_expr = node.args[1] if len(node.args) >= 2 else None
                        for kw in node.keywords:
                            if kw.arg == "repl":
                                repl_expr = kw.value
                        if not (isinstance(repl_expr, ast.Constant) and isinstance(repl_expr.value, (str, bytes))):
                            return None
                elif attr not in _EXEMPT_PY_VALUE_METHODS or (
                    attr == "sort" and any(kw.arg == "key" for kw in node.keywords)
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


def _is_readonly_python_exempt_cmd(
    command: str,
    raw_loose: str,
    raw_squeezed: str,
    files: list[Path],
    folder: Path | None,
    *,
    cwd: str | None = None,
) -> bool:
    """True when a command hitting `_INTERPRETER_CODE` + `exempt` is strictly a read-only stdlib `python3 -c`
    inspection with no `.config`/protected paths, no write redirects, no `PYTHON*`/`LD_*` overrides, and no CWD
    module shadowing."""
    if ".config" in raw_loose or ".config" in raw_squeezed:
        return False
    words = {"XDG_CONFIG_HOME", ENV_PATH, *_PROTECTED_NAMES}
    if folder is not None and folder.parent.name:
        words.add(str(folder.parent))
    if files and folder is not None:
        words |= {files[0].name, files[1].name, folder.name}
        words |= {str(p) for p in (*files, folder)}
    if any(w in raw_squeezed or _CONCAT.sub("", w) in raw_squeezed or w in raw_loose for w in words):
        return False
    if ">" in raw_loose and ">" in _FD_REDIRECT.sub(" ", raw_loose):
        return False
    commands = _split_shell_commands(command)
    if not commands:
        return False
    saw_python = False
    for stmt in commands:
        idx = 0
        while idx < len(stmt) and (stmt[idx][0] in _SIMPLE_WRAPPERS or _ASSIGNMENT.match(stmt[idx][0])):
            if stmt[idx][1]:
                return False
            idx += 1
        if idx >= len(stmt):
            return False
        cmd_w, cmd_dyn = stmt[idx]
        if cmd_dyn:
            return False
        base = os.path.basename(cmd_w)
        if cmd_w != base or not _PYTHON_BIN.fullmatch(base) or not _safe_ambient_path(base, cwd=cwd):
            return False
        args = stmt[idx + 1 :]
        code_str: str | None = None
        isolated = False
        safe_path = False
        i = 0
        while i < len(args):
            aw, adyn = args[i]
            if adyn:
                return False
            if aw == "-c":
                if i + 1 >= len(args) or args[i + 1][1] or code_str is not None:
                    return False
                code_str = args[i + 1][0]
                i += 2
                break
            if not aw.startswith("-") or aw.startswith("--") or len(aw) < 2:
                return False
            flags = aw[1:]
            if "c" in flags:
                c_pos = flags.find("c")
                prefix = flags[:c_pos]
                if any(ch not in _PY_SAFE_BOOL_FLAGS for ch in prefix) or code_str is not None:
                    return False
                isolated = isolated or ("I" in prefix)
                safe_path = safe_path or ("P" in prefix)
                if c_pos + 1 < len(flags):
                    code_str = flags[c_pos + 1 :]
                    i += 1
                    break
                if i + 1 >= len(args) or args[i + 1][1]:
                    return False
                code_str = args[i + 1][0]
                i += 2
                break
            if any(ch not in _PY_SAFE_BOOL_FLAGS for ch in flags):
                return False
            isolated = isolated or ("I" in flags)
            safe_path = safe_path or ("P" in flags)
            i += 1
        if code_str is None:
            return False
        if _python_env_unsafe(command, isolated=isolated):
            return False
        top_modules = _is_readonly_python_ast_for_exemptions(code_str)
        if top_modules is None:
            return False
        if not (isolated or safe_path):
            if _command_has_dir_change(command):
                return False
            if _has_cwd_module_shadow(cwd, top_modules):
                return False
        saw_python = True
    return saw_python


def _has_destructive_ancestor_verb(command: str, loose: str) -> bool:
    """True when `command` invokes `tar`/`unzip`/`sh`/`bash` or a mutating/unverified `git` subcommand.
    Strictly read-only `git` (`status`, `diff`, `log`, `show`, `grep`, `ls-files`, `rev-parse`) is not destructive."""
    if _ANCESTOR_VERB.search(loose) is None:
        return False
    if _ANCESTOR_VERB_NON_GIT.search(loose) is not None:
        return True
    commands = _split_shell_commands(command)
    if commands is None:
        return True
    for stmt in commands:
        idx = 0
        while idx < len(stmt):
            w, dyn = stmt[idx]
            if dyn:
                return True
            if w in _SIMPLE_WRAPPERS or _ASSIGNMENT.match(w):
                idx += 1
                continue
            break
        if idx >= len(stmt):
            continue
        cmd_w, cmd_dyn = stmt[idx]
        if cmd_dyn:
            return True
        if os.path.basename(cmd_w) != "git":
            continue
        args = stmt[idx + 1 :]
        i = 0
        while i < len(args):
            aw, adyn = args[i]
            if adyn:
                return True
            if aw == "-C":
                if i + 1 >= len(args) or args[i + 1][1]:
                    return True
                i += 2
                continue
            if aw in ("--no-pager", "-P", "--no-optional-locks", "--no-advice", "-p", "--paginate"):
                i += 1
                continue
            if aw.startswith("-"):
                return True
            break
        if i >= len(args):
            return True
        sub, sub_dyn = args[i]
        if sub_dyn or sub not in _GIT_READONLY_SUBS:
            return True
        for fw, _ in args[i + 1 :]:
            if fw.startswith(("--output", "--ext-diff")):
                return True
    return False


def _verified_safe_cwd(cwd: str | None, config: Path, targets: set[str], ancestor_dirs: set[str]) -> str | None:
    """Return `os.path.realpath(cwd)` only when `cwd` is an absolute path strictly disjoint from `/`, `~`,
    `~/.config`, and the config/exemptions directory tree. Otherwise return None (fail closed)."""
    if not isinstance(cwd, str) or not cwd or "\x00" in cwd or not os.path.isabs(cwd):
        return None
    if ".." in cwd.split("/"):
        return None
    lex = os.path.normpath(cwd)
    try:
        real = os.path.realpath(cwd)
        real_cfg = os.path.realpath(str(config))
    except (OSError, ValueError):
        return None
    cfg_str = str(config)
    for cand in (lex, real):
        if not cand.startswith(os.sep) or cand == os.sep:
            return None
        if ".config" in cand.split(os.sep):
            return None
        if cand in ancestor_dirs or cand in targets:
            return None
        for c in (cfg_str, real_cfg):
            if cand == c or cand.startswith(c + os.sep) or c.startswith(cand.rstrip(os.sep) + os.sep):
                return None
    return real


def _find_dot_safe(raw_command: str | None, args_text: str, words: set[str], *, cwd: str | None = None) -> bool:
    """True when `find . ...` in a verified disjoint `safe_cwd` does not follow symlinks, cannot inject flags via
    unquoted expansions/command substitutions, and any `-exec` runs only read-only tools, `python3 -m py_compile`,
    or `rm` (which never follows symlinks)."""
    if words & {"-L", "-H", "-follow"}:
        return False
    if "`" in args_text or "$(" in args_text:
        return False
    if raw_command is None:
        return False
    commands = _split_shell_commands(raw_command)
    if commands is None:
        return False
    saw_find = False
    for stmt in commands:
        idx = 0
        while (
            idx < len(stmt)
            and not stmt[idx][1]
            and (
                stmt[idx][0] in _SIMPLE_WRAPPERS
                or _ASSIGNMENT.match(stmt[idx][0])
                or os.path.basename(stmt[idx][0]) in _OPT_WRAPPERS
                or os.path.basename(stmt[idx][0]) == "env"
            )
        ):
            idx += 1
        if idx >= len(stmt):
            continue
        cmd_w, cmd_dyn = stmt[idx]
        if cmd_dyn or os.path.basename(cmd_w) != "find":
            continue
        saw_find = True
        fargs = stmt[idx + 1 :]
        if any(w in ("-L", "-H", "-follow", "--") for w, _ in fargs):
            return False
        i = 0
        while i < len(fargs):
            fw, fdyn = fargs[i]
            if fw in _FIND_EXEC:
                sub: list[tuple[str, bool]] = []
                i += 1
                while i < len(fargs) and fargs[i][0] not in (";", "+"):
                    sub.append(fargs[i])
                    i += 1
                if not sub or sub[0][1]:
                    return False
                sub_base = os.path.basename(sub[0][0])
                if sub_base in _FIND_SAFE_EXEC_CMDS:
                    if any(sdyn and sw != "{}" for sw, sdyn in sub[1:]):
                        return False
                elif sub[0][0] == sub_base and _PYTHON_BIN.fullmatch(sub_base):
                    if not _safe_ambient_path(sub_base, cwd=cwd) or not _python_safe_module_args(
                        sub[1:], raw_command=raw_command, cwd=cwd
                    ):
                        return False
                else:
                    return False
                i += 1
                continue
            if fw in _FIND_FILTER_PREDICATES:
                if i + 1 >= len(fargs):
                    return False
                # Filter predicate value may hold a quoted `$VAR` pattern (e.g. `-name "$PATTERN"`).
                i += 2
                continue
            if fdyn:
                return False
            i += 1
    return saw_find


def _protected_token(
    loose: str,
    files: list[Path],
    folder: Path | None,
    home: str,
    destructive: bool,
    *,
    unquoted_globs: set[str] | None = None,
    cd_dirs: set[str] | None = None,
    dynamic_cd: bool = False,
    dotglob: bool = False,
    raw_command: str | None = None,
    cwd: str | None = None,
) -> bool:
    """Check shell path spellings without consulting the filesystem or expanding arbitrary variables."""
    base = Path(home) / ".config"
    config = folder.parent if folder else base / "safo"
    ancestors = {str(base)}
    if base in config.parents:
        for parent in config.parents:
            ancestors.add(str(parent))
            if parent == base:
                break
    elif config.parent.name and config.parent != Path(home):
        # A custom config root takes the place of ~/.config.
        ancestors.add(str(config.parent))
    targets = ancestors | {str(config), *(str(path) for path in files)}
    if folder:
        targets.add(str(folder))
    else:
        targets.update(str(config / name) for name in _PROTECTED_NAMES)
    destructive_targets = set(targets) | {os.sep}
    ancestor_dirs = {os.sep, str(config), *ancestors}
    for parent in config.parents:
        parent_str = str(parent)
        if parent_str.startswith(os.sep):
            ancestor_dirs.add(parent_str)
            destructive_targets.add(parent_str)
    active_cd_ancestors = {d for d in (cd_dirs or ()) if d in ancestor_dirs}
    safe_cwd = _verified_safe_cwd(cwd, config, targets, ancestor_dirs)
    # Even a read-only traversal of an explicit config root can enumerate protected files.
    find = _FIND_CMD.match(loose)
    if find:
        args = loose[find.end() :]
        words = set(re.split(r"[\s<>]+", args))
        has_find_action = bool(words & _FIND_ACTIONS) or any(mark in args for mark in ("--", "$", "`"))
        # Without a verified non-config cwd, deleting, executing, or dynamic actions on `.` are unsafe.
        if (
            "." in words
            and has_find_action
            and (
                safe_cwd is None
                or dynamic_cd
                or active_cd_ancestors
                or not _find_dot_safe(raw_command, args, words, cwd=safe_cwd)
            )
        ):
            return True
        destructive = destructive or has_find_action
    elif not destructive and not _GLOB.search(loose):
        return False
    unquoted_globstar = unquoted_globs is None or any("**" in g for g in unquoted_globs)
    protected_basenames = {os.path.basename(t) for t in destructive_targets if os.path.basename(t)}
    checked_root = False
    try:
        real_base_dir = os.path.realpath(str(base))
        real_config_dir = os.path.realpath(str(config))
    except (OSError, ValueError):
        real_base_dir = str(base)
        real_config_dir = str(config)
    for raw_token in set(_PROTECTED_TOK.findall(loose)):
        token = raw_token
        relative = not token.startswith(("/", "~", "$"))
        if token.startswith(("~", "$")):
            token = _HOME_PREFIX.sub(lambda _: home.rstrip("/") + "/", token)
        if destructive or find:
            normalized = os.path.normpath(token)
            if normalized in targets or normalized.startswith(str(config) + os.sep):
                return True
            if destructive and normalized == os.sep and not checked_root:
                checked_root = True
                if raw_command is None or _has_destructive_root_arg(raw_command):
                    return True
            # A parent traversal that climbs above the config folder (`rm -rf ~/.config/..`) names an ancestor the
            # target set does not list, such as the home folder itself (PR 1109 review). Only traversals count, so
            # `cp notes.txt ~` stays allowed.
            parts = token.split("/")
            # Any spelling that climbs out of a .config folder (`~name/.config/..`, a relative `.config/..`) is
            # refused without resolving it (commit review, #1108).
            if ".." in parts and ".config" in parts:
                return True
            if ".." in parts and (normalized == os.sep or str(config).startswith(normalized.rstrip(os.sep) + os.sep)):
                return True
            if relative and ".config" in normalized.split(os.sep):
                if safe_cwd is None or dynamic_cd or active_cd_ancestors or ".." in parts:
                    return True
                check_bases = [safe_cwd, *(cd_dirs or ())]
                for bdir in check_bases:
                    try:
                        resolved_rel = os.path.realpath(os.path.join(bdir, normalized))
                    except (OSError, ValueError):
                        return True
                    if (
                        resolved_rel in destructive_targets
                        or resolved_rel in (str(base), real_base_dir, str(config), real_config_dir)
                        or resolved_rel.startswith(str(base) + os.sep)
                        or resolved_rel.startswith(real_base_dir + os.sep)
                        or resolved_rel.startswith(str(config) + os.sep)
                        or resolved_rel.startswith(real_config_dir + os.sep)
                    ):
                        return True
            if relative and active_cd_ancestors:
                for cd_dir in active_cd_ancestors:
                    joined = os.path.normpath(os.path.join(cd_dir, token))
                    if joined in destructive_targets or joined.startswith(str(config) + os.sep):
                        return True
        if _GLOB.search(token):
            # A read-only glob is refused only when it can match a protected path itself; matching an ancestor such
            # as ~/.config (`ls ~/.*`) is a read of nothing protected (round 3 review, #1108).
            # A destructive command matches component-wise against protected paths and their ancestors (including
            # parents of the config folder, so `rm -rf /*` and `rm -rf ~/.*` stay refused), without letting a bare
            # `*` or `*.yaml` in inline code match across `/` (#1195).
            is_unquoted = unquoted_globs is None or raw_token in unquoted_globs or token in unquoted_globs
            eff_token = _brace_to_glob(token) if is_unquoted else token
            if destructive:
                if eff_token == token and "/" not in token and "**" in token and not unquoted_globstar:
                    hit = False
                else:
                    candidates = [eff_token]
                    if ".." in eff_token.split("/"):
                        norm_glob = os.path.normpath(eff_token)
                        if norm_glob != eff_token:
                            candidates.append(norm_glob)
                    if relative and is_unquoted and active_cd_ancestors:
                        for cd_dir in active_cd_ancestors:
                            candidates.append(os.path.normpath(os.path.join(cd_dir, eff_token)))
                    hit = any(
                        _glob_component_match(cand, target) for cand in candidates for target in destructive_targets
                    )
                    if not hit and relative and is_unquoted and (dotglob or dynamic_cd):
                        norm_rel = os.path.normpath(eff_token)
                        hit = any(fnmatch.fnmatchcase(name, norm_rel) for name in protected_basenames)
            else:
                pool = targets - ancestors - {str(config)}
                hit = any(_glob_component_match(eff_token, target) for target in pool)
            if (eff_token.startswith(("/", "*", "?", "[", "~/")) or (destructive and relative)) and hit:
                return True
    return False


def _loose_command(command: str) -> str:
    loose = re.sub(r"[\"'\\]", "", command)
    # Collapse redundant separators and dot components without losing evidence of parent traversal.
    return re.sub(r"/(?:\.?/)+", "/", loose)


_TMP_ROOT = "/tmp"  # noqa: S108 - static path prefix check only, never opens or creates temp files
_TMP_PREFIX = f"{_TMP_ROOT}/"
_TMP_MAX_CMD_LEN = 8192
_TMP_MAX_SEGMENTS = 16
_TMP_WALK_MAX_ENTRIES = 512
_TMP_WALK_MAX_DEPTH = 16
_TMP_PROTECTED_BACKUP_MAX = 256
_MOUNTINFO_PATH = "/proc/self/mountinfo"
_MAX_MOUNTINFO_BYTES = 2 * 1024 * 1024
# Strictly literal, single-token paths under `/tmp/<subdir>/...` with no parent traversal, expansions, quotes or globs.
_ISOLATED_TMP_TOKEN = re.compile(
    r"(?P<prefix>(?:^|[\s;&|<>()=]))"
    r"(?P<q>['\"]?)"
    r"(?P<path>/tmp/[A-Za-z0-9._-]+/[A-Za-z0-9._/@:+-]+)"
    r"(?P=q)"
    r"(?=$|[\s;&|<>()])"
)
_TMP_SUBPATH_RE = re.compile(rf"{_TMP_PREFIX}[A-Za-z0-9._-]+/[A-Za-z0-9._/@:+-]+")
_REL_PATH_RE = re.compile(r"[A-Za-z0-9._/@:+-]+")
_CAT_TMP_REDIR_RE = re.compile(
    rf"cat[ \t]*>>?[ \t]*(?P<q>['\"]?)(?P<path>{_TMP_PREFIX}[A-Za-z0-9._-]+/[A-Za-z0-9._/@:+-]+)(?P=q)"
)
_TMP_FORBIDDEN_RE = re.compile(r"[^\t\x20-\x7e]|[\n\r\\$`|()<*?\[\]{}!~#=]")
_TMP_FS_CMDS = frozenset({"mkdir", "rm", "cd", "ls", "cat", "cp"})
_TMP_RM_FLAGS = frozenset({"-f", "-r", "-rf", "-fr"})
_TMP_RM_RECURSIVE_FLAGS = frozenset({"-r", "-rf", "-fr"})
_TMP_LS_FLAGS = frozenset({"-a", "-l", "-la", "-al", "-1"})
_TMP_STRAY_AMP = re.compile(r"(?<!&)&(?!&)|&&&|;;")
_TMP_SEG_SEP = re.compile(r"&&|;")


@dataclasses.dataclass(frozen=True)
class _TmpContext:
    tmp_real: str
    tmp_dev: int
    tmp_mounts: frozenset[str]
    protected_ids: frozenset[tuple[int, int]]


def _unescape_mountinfo(raw: str) -> str | None:
    """Decode Linux mountinfo octal escapes (e.g. `\\040`, `\\011`, `\\134`). Returns None on invalid escapes or NUL."""
    out: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch != "\\":
            out.append(ch)
            i += 1
            continue
        if i + 3 >= n:
            return None
        octal = raw[i + 1 : i + 4]
        if any(c not in "01234567" for c in octal):
            return None
        code = int(octal, 8)
        if code == 0:
            return None
        out.append(chr(code))
        i += 4
    return "".join(out)


def _paths_overlap(a: str, b: str) -> bool:
    na = os.path.normpath(a)
    nb = os.path.normpath(b)
    return na == nb or na.startswith(nb.rstrip("/") + "/") or nb.startswith(na.rstrip("/") + "/")


def _read_tmp_mountpoints(tmp_real: str, protected_strs: tuple[str, ...] = ()) -> frozenset[str] | None:
    """Return normalized mount points strictly beneath `/tmp` (or `tmp_real`) from `/proc/self/mountinfo`.
    Also validates any mountinfo entry mounted directly at `/tmp` or `tmp_real` so a bind mount of a protected
    path onto `/tmp` itself fails closed. Returns None (fail closed) on Linux when mountinfo cannot be read,
    exceeds the size cap, or is malformed."""
    if not sys.platform.startswith("linux"):
        return frozenset()
    try:
        with open(_MOUNTINFO_PATH, "rb") as fh:
            raw = fh.read(_MAX_MOUNTINFO_BYTES + 1)
    except OSError:
        return None
    if len(raw) > _MAX_MOUNTINFO_BYTES:
        return None
    tmp_real_norm = os.path.normpath(tmp_real)
    prefixes = (_TMP_PREFIX, tmp_real_norm.rstrip("/") + "/")
    mounts: set[str] = set()
    for line in raw.decode("utf-8", "surrogateescape").splitlines():
        if not line:
            continue
        fields = line.split(" ")
        if len(fields) < 10 or not fields[3] or not fields[4]:
            return None
        try:
            sep_idx = fields.index("-", 6)
        except ValueError:
            return None
        if len(fields) < sep_idx + 4:
            return None
        mp = _unescape_mountinfo(fields[4])
        if mp is None or not mp:
            return None
        mp_norm = os.path.normpath(mp)
        if mp_norm in (_TMP_ROOT, tmp_real_norm):
            root_src = _unescape_mountinfo(fields[3])
            if root_src is None or not root_src:
                return None
            root_norm = os.path.normpath(root_src)
            if root_norm not in (os.sep, _TMP_ROOT, tmp_real_norm) and any(
                _paths_overlap(root_norm, p) for p in protected_strs
            ):
                return None
        elif mp_norm.startswith(prefixes):
            mounts.add(mp_norm)
    return frozenset(mounts)


def _stat_identities(path: Path, out: set[tuple[int, int]]) -> bool:
    """Add `(st_dev, st_ino)` from both lstat and stat of `path`; return False on unexpected OSError."""
    for fn in (os.lstat, os.stat):
        try:
            st = fn(path)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except (OSError, ValueError):
            return False
        out.add((st.st_dev, st.st_ino))
    return True


def _protected_identities(files: list[Path], folder: Path | None, home: str) -> frozenset[tuple[int, int]] | None:
    """Collect `(st_dev, st_ino)` for all existing protected paths and all descendants of the backup directory.
    Returns None (fail closed) on unexpected stat/scandir errors or backup tree entry/depth cap overflow."""
    ids: set[tuple[int, int]] = set()
    targets: list[Path] = list(files)
    if folder is not None:
        targets.extend((folder, folder.parent, folder.parent.parent))
    if home and os.path.isabs(home):
        targets.append(Path(home))
    for target in targets:
        if not _stat_identities(target, ids):
            return None
    if folder is not None:
        try:
            st = os.lstat(folder)
        except (FileNotFoundError, NotADirectoryError):
            st = None
        except (OSError, ValueError):
            return None
        if st is not None and stat.S_ISDIR(st.st_mode):
            seen = 0
            stack: list[tuple[Path, int]] = [(folder, 0)]
            while stack:
                current_dir, depth = stack.pop()
                if depth > _TMP_WALK_MAX_DEPTH:
                    return None
                try:
                    with os.scandir(current_dir) as it:
                        for entry in it:
                            seen += 1
                            if seen > _TMP_PROTECTED_BACKUP_MAX:
                                return None
                            est = entry.stat(follow_symlinks=False)
                            ids.add((est.st_dev, est.st_ino))
                            if stat.S_ISDIR(est.st_mode):
                                stack.append((Path(entry.path), depth + 1))
                except (OSError, ValueError):
                    return None
    return frozenset(ids)


def _has_mount_at_or_under(path_str: str, resolved: str, ctx: _TmpContext) -> bool:
    if not ctx.tmp_mounts:
        return False
    norm_path = os.path.normpath(path_str)
    norm_res = os.path.normpath(resolved)
    tmp_real_equiv = (
        ctx.tmp_real.rstrip("/") + norm_path[len(_TMP_ROOT) :] if norm_path.startswith(_TMP_PREFIX) else norm_path
    )
    exact = (norm_path, norm_res, tmp_real_equiv)
    prefixes = tuple(p.rstrip("/") + "/" for p in exact)
    return any(mp in exact or mp.startswith(prefixes) for mp in ctx.tmp_mounts)


def _path_under_tmp(path: Path | str, tmp_real: str) -> bool:
    text = os.path.normpath(str(path))
    tmp_real_norm = os.path.normpath(tmp_real)
    tmp_real_prefix = tmp_real_norm.rstrip("/") + "/"
    prefixes = (_TMP_PREFIX, tmp_real_prefix)
    if text in (_TMP_ROOT, tmp_real_norm) or text.startswith(prefixes):
        return True
    try:
        real = os.path.realpath(text)
    except (OSError, ValueError):
        return True
    return real in (_TMP_ROOT, tmp_real_norm) or real.startswith(prefixes)


def _tmp_isolation_safe(files: list[Path], folder: Path | None, home: str, tmp_real: str) -> bool:
    """True only when every real protected path and HOME are absolute and strictly outside `/tmp`."""
    if not tmp_real or not os.path.isabs(tmp_real) or os.path.normpath(tmp_real) == os.sep:
        return False
    if not home or not os.path.isabs(home) or _path_under_tmp(home, tmp_real):
        return False
    if not files or folder is None:
        return False
    check_paths = (*files, folder, folder.parent, folder.parent.parent)
    return all(path.is_absolute() and not _path_under_tmp(path, tmp_real) for path in check_paths)


def _existing_tmp_tree_safe(root: Path, ctx: _TmpContext) -> bool:
    """Bounded non-following walk of an existing directory under `/tmp` before recursive delete or `--basetemp`.
    Fails closed on entry/depth cap overflow, any `OSError`, symlink, hard link (`st_nlink != 1`), non-file/non-dir
    entry, mountpoint, device crossing, protected `(st_dev, st_ino)` match, or realpath escape."""
    tmp_real_prefix = ctx.tmp_real.rstrip("/") + "/"
    seen = 0
    stack: list[tuple[Path, int]] = [(root, 0)]
    while stack:
        current_dir, depth = stack.pop()
        if depth > _TMP_WALK_MAX_DEPTH:
            return False
        try:
            with os.scandir(current_dir) as it:
                for entry in it:
                    seen += 1
                    if seen > _TMP_WALK_MAX_ENTRIES:
                        return False
                    entry_path = entry.path
                    entry_norm = os.path.normpath(entry_path)
                    if entry_norm in ctx.tmp_mounts or os.path.ismount(entry_path):
                        return False
                    st = entry.stat(follow_symlinks=False)
                    if (
                        stat.S_ISLNK(st.st_mode)
                        or st.st_dev != ctx.tmp_dev
                        or (st.st_dev, st.st_ino) in ctx.protected_ids
                    ):
                        return False
                    resolved = os.path.realpath(entry_path)
                    if not resolved.startswith(tmp_real_prefix) or resolved in ctx.tmp_mounts:
                        return False
                    if stat.S_ISREG(st.st_mode):
                        if st.st_nlink != 1:
                            return False
                    elif stat.S_ISDIR(st.st_mode):
                        if _has_mount_at_or_under(entry_norm, resolved, ctx):
                            return False
                        stack.append((Path(entry_path), depth + 1))
                    else:
                        return False
        except (OSError, ValueError):
            return False
    return True


def _existing_tmp_components_safe(
    parts: list[str],
    ctx: _TmpContext,
    *,
    require_not_dir: bool = False,
    check_tree: bool = False,
) -> bool:
    """Walk every existing prefix under `/tmp` without following symlinks; fail closed on any symlink,
    hard-linked regular file (`st_nlink != 1`), non-file/non-dir entry, mountpoint (mountinfo or `ismount`),
    protected `(st_dev, st_ino)` match, device crossing, or realpath escape."""
    tmp_real_prefix = ctx.tmp_real.rstrip("/") + "/"
    current = Path(_TMP_ROOT)
    last_idx = len(parts) - 1
    for idx in range(2, len(parts)):
        part = parts[idx]
        if not part:
            return False
        current = current / part
        current_str = str(current)
        if current_str in ctx.tmp_mounts or os.path.ismount(current_str):
            return False
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            return not (check_tree and _has_mount_at_or_under(current_str, current_str, ctx))
        except (OSError, ValueError):
            return False
        if stat.S_ISLNK(st.st_mode) or st.st_dev != ctx.tmp_dev or (st.st_dev, st.st_ino) in ctx.protected_ids:
            return False
        is_last = idx == last_idx
        if stat.S_ISREG(st.st_mode):
            if st.st_nlink != 1 or not is_last:
                return False
        elif stat.S_ISDIR(st.st_mode):
            if is_last and require_not_dir:
                return False
        else:
            return False
        try:
            resolved = os.path.realpath(current)
        except (OSError, ValueError):
            return False
        if not resolved.startswith(tmp_real_prefix) or resolved in ctx.tmp_mounts:
            return False
        if is_last and check_tree and stat.S_ISDIR(st.st_mode):
            if _has_mount_at_or_under(current_str, resolved, ctx):
                return False
            if not _existing_tmp_tree_safe(current, ctx):
                return False
    return True


def _is_literal_tmp_subpath(
    token: str, ctx: _TmpContext, *, require_not_dir: bool = False, check_tree: bool = False
) -> bool:
    """True only for a literal `/tmp/<subdir>/...` path without `..` and with symlink/hardlink/mount-free prefixes."""
    if _TMP_SUBPATH_RE.fullmatch(token) is None:
        return False
    parts = token.split("/")
    if len(parts) < 4 or any(part in ("", ".", "..") for part in parts[2:]):
        return False
    return _existing_tmp_components_safe(parts, ctx, require_not_dir=require_not_dir, check_tree=check_tree)


def _is_safe_rel_path(token: str) -> bool:
    """True only for a safe repo-relative file path (no leading `-`/`/`/`~`, no `..`, no `.config`,
    no symlinks or hard links on disk, resolving inside CWD)."""
    if not token or token[0] in ("-", "/", "~") or _REL_PATH_RE.fullmatch(token) is None:
        return False
    parts = token.split("/")
    if any(part in ("", ".", "..", ".config") for part in parts):
        return False
    try:
        cwd_real = os.path.realpath(".")
    except (OSError, ValueError):
        return False
    cwd_prefix = cwd_real.rstrip("/") + "/"
    current = Path(".")
    for idx, part in enumerate(parts):
        current = current / part
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            return True
        except (OSError, ValueError):
            return False
        if stat.S_ISLNK(st.st_mode):
            return False
        is_last = idx == len(parts) - 1
        if stat.S_ISREG(st.st_mode):
            if st.st_nlink != 1 or not is_last:
                return False
        elif stat.S_ISDIR(st.st_mode):
            if is_last:
                return False
        else:
            return False
        try:
            resolved = os.path.realpath(current)
        except (OSError, ValueError):
            return False
        if not resolved.startswith(cwd_prefix):
            return False
    return True


def _parse_plain_tmp_segment(seg: str, allowed_cmds: frozenset[str]) -> list[str] | None:
    """Split a non-redirecting segment into tokens, rejecting quoted command words or quote-spliced arguments."""
    raw_tokens = seg.split()
    if not raw_tokens or raw_tokens[0] not in allowed_cmds:
        return None
    unwrapped: list[str] = [raw_tokens[0]]
    for raw in raw_tokens[1:]:
        if len(raw) >= 2 and raw[0] in ("'", '"') and raw[-1] == raw[0]:
            inner = raw[1:-1]
            if "'" in inner or '"' in inner or not inner:
                return None
            unwrapped.append(inner)
        elif "'" in raw or '"' in raw:
            return None
        else:
            unwrapped.append(raw)
    try:
        parsed = shlex.split(seg, posix=True)
    except ValueError:
        return None
    return parsed if parsed == unwrapped else None


def _record_mkdir_ancestors(path: str, mkdir_dirs: set[str], *, parents: bool) -> None:
    if not parents:
        mkdir_dirs.add(path)
        return
    parts = path.split("/")
    for end in range(4, len(parts) + 1):
        mkdir_dirs.add("/".join(parts[:end]))


def _tmp_fs_segment_allowed(seg: str, ctx: _TmpContext, changed_dir: bool, mkdir_dirs: set[str]) -> tuple[bool, bool]:
    """Validate one segment against pure non-link, non-interpreter filesystem ops."""
    if ">" in seg:
        match = _CAT_TMP_REDIR_RE.fullmatch(seg)
        if match is None:
            return False, changed_dir
        path = match.group("path")
        if path in mkdir_dirs:
            return False, changed_dir
        return _is_literal_tmp_subpath(path, ctx, require_not_dir=True), changed_dir
    tokens = _parse_plain_tmp_segment(seg, _TMP_FS_CMDS)
    if tokens is None:
        return False, changed_dir
    cmd, args = tokens[0], tokens[1:]
    if cmd == "mkdir":
        has_p = "-p" in args
        paths = [a for a in args if a != "-p"]
        if not paths or not all(_is_literal_tmp_subpath(a, ctx) for a in paths):
            return False, changed_dir
        for p in paths:
            _record_mkdir_ancestors(p, mkdir_dirs, parents=has_p)
        return True, changed_dir
    if cmd == "rm":
        recursive = any(a in _TMP_RM_RECURSIVE_FLAGS for a in args)
        paths = [a for a in args if a not in _TMP_RM_FLAGS]
        return bool(paths) and all(_is_literal_tmp_subpath(a, ctx, check_tree=recursive) for a in paths), changed_dir
    if cmd == "cd":
        if len(args) != 1 or not _is_literal_tmp_subpath(args[0], ctx):
            return False, changed_dir
        return True, True
    if cmd == "ls":
        return all(a in _TMP_LS_FLAGS or _is_literal_tmp_subpath(a, ctx) for a in args), changed_dir
    if cmd == "cat":
        return bool(args) and all(_is_literal_tmp_subpath(a, ctx) for a in args), changed_dir
    if cmd == "cp":
        if len(args) != 2 or any(a.startswith("-") for a in args):
            return False, changed_dir
        src, dst = args
        if dst in mkdir_dirs or not _is_literal_tmp_subpath(dst, ctx, require_not_dir=True):
            return False, changed_dir
        src_ok = _is_literal_tmp_subpath(src, ctx, require_not_dir=True) or (not changed_dir and _is_safe_rel_path(src))
        return src_ok, changed_dir
    return False, changed_dir


def _tmp_mask_command_allowed(command: str, ctx: _TmpContext) -> bool:
    """Closed single-line allowlist for `/tmp` test-copy masking. Rejects line continuations, escapes,
    expansions, pipes, subshells, globs, env assignments, and all interpreter/runner executions so only
    pure non-link filesystem operations on verified `/tmp/<subdir>/...` copies are masked."""
    if not command or len(command) > _TMP_MAX_CMD_LEN or _TMP_FORBIDDEN_RE.search(command) is not None:
        return False
    if _TMP_STRAY_AMP.search(command) is not None:
        return False
    segments = [seg.strip() for seg in _TMP_SEG_SEP.split(command)]
    if not segments or len(segments) > _TMP_MAX_SEGMENTS or any(not seg for seg in segments):
        return False
    changed_dir = False
    mkdir_dirs: set[str] = set()
    for seg in segments:
        ok, changed_dir = _tmp_fs_segment_allowed(seg, ctx, changed_dir, mkdir_dirs)
        if not ok:
            return False
    return True


def _mask_isolated_tmp_paths(command: str, ctx: _TmpContext) -> str:
    """Replace verified literal `/tmp/<subdir>/...` tokens with a neutral placeholder so unit/runtime tests
    exercising temporary copies under `/tmp` do not trip protected-name or `.config/safo` checks while real
    config paths, `XDG_CONFIG_HOME`, `SAFO_EXEMPTIONS`, symlinks, hard links, mounts, and traversals stay blocked."""

    def replace(match: re.Match[str]) -> str:
        path = match.group("path")
        if not _is_literal_tmp_subpath(path, ctx):
            return match.group(0)
        q = match.group("q")
        return f"{match.group('prefix')}{q}{_TMP_PREFIX}__tmp_copy__{q}"

    return _ISOLATED_TMP_TOKEN.sub(replace, command)


def _build_tmp_context(files: list[Path], folder: Path | None, home: str) -> _TmpContext | None:
    try:
        tmp_real = os.path.realpath(_TMP_ROOT)
        tmp_stat = os.stat(_TMP_ROOT)
    except (OSError, ValueError):
        return None
    if not tmp_real or not stat.S_ISDIR(tmp_stat.st_mode) or not _tmp_isolation_safe(files, folder, home, tmp_real):
        return None
    protected_strs = tuple(
        str(p)
        for p in (
            *files,
            *([] if folder is None else [folder, folder.parent, folder.parent.parent]),
            *([] if not home or not os.path.isabs(home) else [Path(home)]),
        )
    )
    tmp_mounts = _read_tmp_mountpoints(tmp_real, protected_strs)
    if tmp_mounts is None:
        return None
    protected_ids = _protected_identities(files, folder, home)
    if protected_ids is None or (tmp_stat.st_dev, tmp_stat.st_ino) in protected_ids:
        return None
    return _TmpContext(tmp_real=tmp_real, tmp_dev=tmp_stat.st_dev, tmp_mounts=tmp_mounts, protected_ids=protected_ids)


def command_writes(
    command: str, files: list[Path], folder: Path | None, home: str = "~", *, cwd: str | None = None
) -> bool:
    """The Bash text check on one command string (see writes_exemptions)."""
    command = _strip_quoted_heredoc_body(command)
    raw_loose = _loose_command(command)
    raw_squeezed = _CONCAT.sub("", raw_loose)
    if _changes_exemptions(command, raw_squeezed, cwd=cwd):
        return True
    if (
        "exempt" in raw_squeezed
        and _INTERPRETER_CODE.search(raw_loose)
        and not _is_readonly_python_exempt_cmd(command, raw_loose, raw_squeezed, files, folder, cwd=cwd)
    ):
        return True
    if _TMP_PREFIX in command:
        tmp_ctx = _build_tmp_context(files, folder, home)
        if tmp_ctx is not None and _tmp_mask_command_allowed(command, tmp_ctx):
            command = _mask_isolated_tmp_paths(command, tmp_ctx)
    loose = _loose_command(command)
    squeezed = _CONCAT.sub("", loose)
    words = {"XDG_CONFIG_HOME", ENV_PATH, *_PROTECTED_NAMES}
    directories = {".config/safo"}
    if folder is not None and folder.parent.name:
        directories.add(str(folder.parent))
    if files and folder is not None:
        # `folder` is the `.bak` backup directory (`exemptions.bak` or `<custom>.bak`), never the parent config dir.
        words |= {files[0].name, files[1].name, folder.name}
        words |= {str(p) for p in (*files, folder)}
    named = any(word in squeezed or _CONCAT.sub("", word) in squeezed or word in loose for word in words)
    # Keep repository work such as `cp docs/exemptions.md /tmp` outside the protected-name rule.
    config = any(d in loose or _CONCAT.sub("", d) in squeezed for d in directories)
    scoped = named or config or _exempt_glob(loose)
    write_verb = _WRITE_VERB.search(loose) is not None
    if "exempt" in squeezed and scoped and (write_verb or _redirects_into_exempt(loose)):
        return True
    redirect = ">" in loose and ">" in _FD_REDIRECT.sub(" ", loose)
    write = bool(write_verb or _SPONGE.search(loose) or redirect)
    interpreter = _INTERPRETER.search(loose) is not None
    destructive = write or interpreter or _has_destructive_ancestor_verb(command, loose)
    unquoted_globs = _unquoted_glob_tokens(command)
    cd_dirs, dynamic_cd = _cd_targets(command, home, cwd=cwd)
    dotglob = _DOTGLOB_OPT.search(loose) is not None
    spans = _shell_spans(command, "|;&\n") if "find" in loose else None
    segments = spans[2] if spans and len(spans[2]) <= 256 else [command]
    if "find" in loose and any(len(seg) >= 4 and _FIND_CMD.match(_loose_command(seg)) for seg in segments):
        # Keep actions local to their command. If quoting is uncertain or segments exceed 256, check whole command.
        if spans is None or len(spans[2]) > 256:
            destructive = True
        if any(
            _protected_token(
                _loose_command(seg),
                files,
                folder,
                home,
                destructive,
                unquoted_globs=_unquoted_glob_tokens(seg),
                cd_dirs=cd_dirs,
                dynamic_cd=dynamic_cd,
                dotglob=dotglob,
                raw_command=seg,
                cwd=cwd,
            )
            for seg in segments
        ):
            return True
    elif _protected_token(
        loose,
        files,
        folder,
        home,
        destructive or bool(_DELETE.search(loose)),
        unquoted_globs=unquoted_globs,
        cd_dirs=cd_dirs,
        dynamic_cd=dynamic_cd,
        dotglob=dotglob,
        raw_command=command,
        cwd=cwd,
    ):
        return True
    directory = config and (
        not _config_pipeline(command) or any(_directory_reference(loose, squeezed, d) for d in directories)
    )
    if named or directory or _glob_under_config(loose) or _cd_into_config(loose):
        # A parent traversal is not a literal config read, even when the verb is cat.
        if _PLAIN_READ.fullmatch(command.strip()) is not None and not (directory and ".." in loose.split("/")):
            return False
        return not (
            not _glob_under_config(loose) and not _cd_into_config(loose) and _is_readonly_config_inspection(command)
        )
    return False


_EXEMPTIONS_REFUSAL = WriteRefusal(DENIAL_CODE, FILE_WRITE_DENIAL, "exemptions")
_BOARD_REFUSAL = WriteRefusal(BOARD_DENIAL_CODE, BOARD_WRITE_DENIAL, "board")
_AGENTS_REFUSAL = WriteRefusal(AGENTS_DENIAL_CODE, AGENTS_WRITE_DENIAL, "agents")
_REPO_CONFIG_REFUSAL = WriteRefusal(REPO_CONFIG_DENIAL_CODE, REPO_CONFIG_WRITE_DENIAL, "repo-config")
_REPO_CONFIG_CHILD = re.compile(r"/(board\.yaml|agents\.yaml|agents\.local\.yaml)\Z")


def _protected_ancestor_dirs(folder: Path | None, home: str) -> set[str]:
    """Protected directories whose deletion or move would destroy guard exemptions (`/` through `config_dir`)."""
    base = Path(home) / ".config"
    config = folder.parent if folder else base / "safo"
    ancestors: set[str] = {os.sep, str(base), str(config)}
    if home and os.path.isabs(home):
        ancestors.add(os.path.normpath(home))
    for parent in config.parents:
        parent_str = str(parent)
        if parent_str.startswith(os.sep):
            ancestors.add(os.path.normpath(parent_str))
    expanded: set[str] = set()
    for item in ancestors:
        expanded.add(item)
        if item.startswith(os.sep):
            with contextlib.suppress(OSError, ValueError):
                expanded.add(os.path.realpath(item))
    return expanded


def _expand_home_token(token: str, home: str) -> str:
    if not home:
        return token
    if token in ("~", "$HOME", "${HOME}"):
        return os.path.normpath(home)
    if token.startswith(("~/", "$HOME/", "${HOME}/")):
        return _HOME_PREFIX.sub(lambda _: home.rstrip("/") + "/", token)
    return token


def _custom_path_entries(extra_board: Sequence[Path], extra_agents: Sequence[Path]) -> list[tuple[str, str, str]]:
    """Return `(norm_path, real_path, kind)` tuples for custom `SAFO_BOARD`/`SAFO_AGENTS`/`SAFO_AGENTS_LOCAL` paths."""
    out: list[tuple[str, str, str]] = []
    for kind, group in (("board", extra_board), ("agents", extra_agents)):
        for path in group:
            raw = os.path.normpath(str(path))
            try:
                real = os.path.realpath(raw)
            except (OSError, ValueError):
                real = raw
            out.append((raw, real, kind))
    return out


def _matches_custom_repo_path(
    clean_tok: str,
    expanded: str,
    custom_entries: list[tuple[str, str, str]],
    check_dirs: list[str],
    files: list[Path],
    folder: Path | None,
) -> tuple[str | None, bool]:
    """Return `(kind, hits_exemptions)` if a token matches a custom `SAFO_BOARD`/`SAFO_AGENTS*` path."""
    candidates: list[str] = []
    if expanded.startswith(os.sep):
        norm_exp = os.path.normpath(expanded)
        candidates.append(norm_exp)
        with contextlib.suppress(OSError, ValueError):
            candidates.append(os.path.realpath(norm_exp))
    elif clean_tok and not clean_tok.startswith(("-", "~", "$")):
        for bdir in check_dirs:
            joined = os.path.normpath(os.path.join(bdir, clean_tok))
            candidates.append(joined)
            with contextlib.suppress(OSError, ValueError):
                candidates.append(os.path.realpath(joined))
    for raw_p, real_p, kind in custom_entries:
        if any(cand in (raw_p, real_p) for cand in candidates):
            hits_ex = _same(raw_p, files, folder) or _same(real_p, files, folder)
            return kind, hits_ex
    return None, False


def _classify_denied_command(
    command: str,
    files: list[Path],
    folder: Path | None,
    home: str = "~",
    *,
    cwd: str | None = None,
    extra_board: Sequence[Path] = (),
    extra_agents: Sequence[Path] = (),
) -> WriteRefusal:
    """Classify an already-denied Bash command into `board`, `agents`, `repo-config`, or (fail-closed default)
    `exemptions`. Any mention of exemptions, ancestor destruction (`~/.config`, `~`, `$HOME`, `/`), dynamic expansion,
    glob, parent traversal, `cd` into `.config`, interpreter/ancestor verb, bare config dir, unknown child, or symlink
    resolving to exemptions falls back to `FILE_WRITE_DENIAL`."""
    stripped = _strip_quoted_heredoc_body(command)
    loose = _loose_command(stripped)
    squeezed = _CONCAT.sub("", loose)
    if (
        "exempt" in loose
        or "exempt" in squeezed
        or _glob_under_config(loose)
        or _cd_into_config(loose)
        or _exempt_glob(loose)
        or _INTERPRETER.search(loose) is not None
        or _ANCESTOR_VERB.search(loose) is not None
    ):
        return _EXEMPTIONS_REFUSAL
    words = {"XDG_CONFIG_HOME", ENV_PATH, *_PROTECTED_NAMES}
    if files and folder is not None:
        words |= {files[0].name, files[1].name, folder.name}
        words |= {str(p) for p in (*files, folder)}
    if any(word in squeezed or _CONCAT.sub("", word) in squeezed or word in loose for word in words):
        return _EXEMPTIONS_REFUSAL
    # Reject expansions (other than literal $HOME / ${HOME}), command substitutions, globs, braces, and `..`.
    if "`" in stripped or "$(" in stripped or ".." in loose.split("/"):
        return _EXEMPTIONS_REFUSAL
    if "$" in _READONLY_HOME_TOKEN.sub("", loose):
        return _EXEMPTIONS_REFUSAL
    unquoted_globs = _unquoted_glob_tokens(stripped)
    if unquoted_globs is None or any(_GLOB.search(tok.replace("${HOME}", "HOME")) for tok in unquoted_globs):
        return _EXEMPTIONS_REFUSAL
    directories = {".config/safo"}
    if folder is not None and folder.parent.name:
        directories.add(str(folder.parent))
    for d in directories:
        compact = _CONCAT.sub("", d)
        if squeezed.count(compact) > loose.count(d):
            return _EXEMPTIONS_REFUSAL
    ancestor_dirs = _protected_ancestor_dirs(folder, home)
    custom_entries = _custom_path_entries(extra_board, extra_agents)
    cd_dirs, dynamic_cd = _cd_targets(stripped, home, cwd=cwd)
    if dynamic_cd:
        return _EXEMPTIONS_REFUSAL
    check_dirs: list[str] = []
    if isinstance(cwd, str) and cwd and os.path.isabs(cwd) and "\x00" not in cwd:
        check_dirs.append(os.path.normpath(cwd))
    for cdir in cd_dirs:
        if cdir not in check_dirs:
            check_dirs.append(cdir)
    matched_kinds: set[str] = set()
    config_bases: list[Path] = []
    if folder is not None and folder.parent.name:
        config_bases.append(folder.parent)
    if home and os.path.isabs(home):
        default_cfg = Path(home) / ".config" / "safo"
        if default_cfg not in config_bases:
            config_bases.append(default_cfg)
    for token in set(_PROTECTED_TOK.findall(loose)):
        clean_tok = token.rstrip(",;:)")
        if "=" in clean_tok:
            clean_tok = clean_tok.split("=", 1)[1]
        if not clean_tok:
            continue
        expanded = _expand_home_token(clean_tok, home)
        norm_tok = os.path.normpath(expanded)
        # Fail closed to exemptions if any token targets a protected ancestor directory (~/.config, ~, $HOME, /).
        if norm_tok in ancestor_dirs:
            return _EXEMPTIONS_REFUSAL
        if expanded.startswith(os.sep):
            try:
                if os.path.realpath(norm_tok) in ancestor_dirs:
                    return _EXEMPTIONS_REFUSAL
            except (OSError, ValueError):
                return _EXEMPTIONS_REFUSAL
        elif ".config" in norm_tok.split(os.sep) and ".config/safo/" not in norm_tok:
            return _EXEMPTIONS_REFUSAL
        matched_dir = False
        for d in directories:
            prefix, match, suffix = clean_tok.partition(d)
            if not match:
                continue
            matched_dir = True
            if prefix and not (
                prefix.endswith(os.sep)
                or prefix in ("~", "$HOME", "${HOME}")
                or prefix.endswith(("/", "~/", "$HOME/", "${HOME}/"))
            ):
                return _EXEMPTIONS_REFUSAL
            child = _REPO_CONFIG_CHILD.fullmatch(suffix)
            if child is None or ".." in clean_tok or _USER_HOME.search(clean_tok):
                return _EXEMPTIONS_REFUSAL
            child_name = child.group(1)
            # Fail closed to exemptions if the referenced path resolves via symlink to any protected exemption file.
            if expanded.startswith(os.sep) and _same(expanded, files, folder):
                return _EXEMPTIONS_REFUSAL
            if any(_same(str(cfg_base / child_name), files, folder) for cfg_base in config_bases):
                return _EXEMPTIONS_REFUSAL
            kind = _REPO_CONFIG_KINDS.get(child_name)
            if kind is None:
                return _EXEMPTIONS_REFUSAL
            matched_kinds.add(kind)
        if not matched_dir and custom_entries:
            ckind, hits_ex = _matches_custom_repo_path(clean_tok, expanded, custom_entries, check_dirs, files, folder)
            if hits_ex:
                return _EXEMPTIONS_REFUSAL
            if ckind is not None:
                matched_kinds.add(ckind)
    if matched_kinds == {"board"}:
        return _BOARD_REFUSAL
    if matched_kinds == {"agents"}:
        return _AGENTS_REFUSAL
    if matched_kinds == {"board", "agents"}:
        return _REPO_CONFIG_REFUSAL
    return _EXEMPTIONS_REFUSAL


def _custom_repo_targets_and_ancestors(
    custom_entries: list[tuple[str, str, str]],
) -> tuple[set[str], set[str]]:
    """Return `(targets, non_root_ancestors)` for custom `SAFO_BOARD`/`SAFO_AGENTS*` paths and all their ancestors."""
    targets: set[str] = set()
    ancestors: set[str] = set()
    for raw_p, real_p, _ in custom_entries:
        for path in (raw_p, real_p):
            targets.add(path)
            for parent in Path(path).parents:
                p_str = os.path.normpath(str(parent))
                if p_str != os.sep:
                    ancestors.add(p_str)
                    with contextlib.suppress(OSError, ValueError):
                        real_parent = os.path.realpath(p_str)
                        if real_parent != os.sep:
                            ancestors.add(real_parent)
    return targets, ancestors


def _command_writes_custom_repo_paths(
    command: str,
    extra_board: Sequence[Path],
    extra_agents: Sequence[Path],
    files: list[Path],
    folder: Path | None,
    home: str,
    cwd: str | None,
) -> bool:
    """True when `command` would modify or destructively target a custom `SAFO_BOARD`, `SAFO_AGENTS`, or
    `SAFO_AGENTS_LOCAL` path, any of its ancestor directories, or a glob/brace pattern matching them."""
    custom_entries = _custom_path_entries(extra_board, extra_agents)
    if not custom_entries:
        return False
    stripped = _strip_quoted_heredoc_body(command)
    loose = _loose_command(stripped)
    squeezed = _CONCAT.sub("", loose)
    env_refs: list[str] = []
    if extra_board:
        env_refs.append("SAFO_BOARD")
    if extra_agents:
        env_refs.extend(("SAFO_AGENTS", "SAFO_AGENTS_LOCAL"))
    custom_targets, custom_ancestors = _custom_repo_targets_and_ancestors(custom_entries)
    protected_all = custom_targets | custom_ancestors
    referenced = any(name in loose or name in squeezed for name in env_refs)
    if not referenced:
        referenced = any(target in loose or _CONCAT.sub("", target) in squeezed for target in custom_targets)
    cd_dirs, dynamic_cd = _cd_targets(stripped, home, cwd=cwd)
    check_dirs: list[str] = []
    if isinstance(cwd, str) and cwd and os.path.isabs(cwd) and "\x00" not in cwd:
        check_dirs.append(os.path.normpath(cwd))
    for cdir in cd_dirs:
        if cdir not in check_dirs:
            check_dirs.append(cdir)
    if not referenced:
        custom_basenames = {os.path.basename(p) for p in protected_all if os.path.basename(p)}
        checked_root = False
        dotglob = _DOTGLOB_OPT.search(loose) is not None
        for token in set(_PROTECTED_TOK.findall(loose)):
            clean_tok = token.rstrip(",;:)")
            if "=" in clean_tok:
                clean_tok = clean_tok.split("=", 1)[1]
            if not clean_tok:
                continue
            expanded = _expand_home_token(clean_tok, home)
            ckind, _ = _matches_custom_repo_path(clean_tok, expanded, custom_entries, check_dirs, files, folder)
            if ckind is not None:
                referenced = True
                break
            norm_exp = os.path.normpath(expanded)
            if norm_exp == os.sep and not checked_root:
                checked_root = True
                if _has_destructive_root_arg(stripped):
                    referenced = True
                    break
            if norm_exp in protected_all:
                referenced = True
                break
            if expanded.startswith(os.sep):
                with contextlib.suppress(OSError, ValueError):
                    if os.path.realpath(norm_exp) in protected_all:
                        referenced = True
                        break
            elif not clean_tok.startswith(("-", "~", "$")):
                for bdir in check_dirs:
                    joined = os.path.normpath(os.path.join(bdir, clean_tok))
                    if joined in protected_all:
                        referenced = True
                        break
                    with contextlib.suppress(OSError, ValueError):
                        if os.path.realpath(joined) in protected_all:
                            referenced = True
                            break
                if referenced:
                    break
            if dynamic_cd and clean_tok in custom_basenames:
                referenced = True
                break
            if _GLOB.search(clean_tok):
                if ".." in clean_tok:
                    referenced = True
                    break
                eff_expanded = _brace_to_glob(expanded)
                eff_rel = _brace_to_glob(clean_tok)
                candidates = [eff_expanded]
                if not expanded.startswith(os.sep):
                    for bdir in check_dirs:
                        candidates.append(os.path.normpath(os.path.join(bdir, eff_rel)))
                if any(_glob_component_match(cand, target) for cand in candidates for target in protected_all):
                    referenced = True
                    break
                if (dotglob or dynamic_cd) and not expanded.startswith(os.sep):
                    norm_rel_glob = os.path.normpath(eff_rel)
                    if any(fnmatch.fnmatchcase(name, norm_rel_glob) for name in custom_basenames):
                        referenced = True
                        break
    if not referenced:
        return False
    write_verb = _WRITE_VERB.search(loose) is not None
    redirect = ">" in loose and ">" in _FD_REDIRECT.sub(" ", loose)
    destructive = (
        write_verb
        or redirect
        or _SPONGE.search(loose) is not None
        or _INTERPRETER.search(loose) is not None
        or _has_destructive_ancestor_verb(command, loose)
        or _DELETE.search(loose) is not None
    )
    if destructive:
        return True
    if _PLAIN_READ.fullmatch(command.strip()) is not None and ".." not in loose.split("/"):
        return False
    return not (_is_readonly_config_inspection(command) or _config_pipeline(command))


def command_write_refusal(
    command: str,
    files: list[Path],
    folder: Path | None,
    home: str = "~",
    *,
    cwd: str | None = None,
    extra_board: Sequence[Path] = (),
    extra_agents: Sequence[Path] = (),
) -> WriteRefusal | None:
    """Run `command_writes` (plus custom `SAFO_BOARD`/`SAFO_AGENTS`/`SAFO_AGENTS_LOCAL` checks) and, when denied,
    return a structured `WriteRefusal` distinguishing `board.yaml`, `agents.yaml`, and guard exemptions files. Never
    allows a command that `command_writes` refuses."""
    denied = command_writes(command, files, folder, home, cwd=cwd) or _command_writes_custom_repo_paths(
        command, extra_board, extra_agents, files, folder, home, cwd
    )
    if not denied:
        return None
    return _classify_denied_command(
        command, files, folder, home, cwd=cwd, extra_board=extra_board, extra_agents=extra_agents
    )


_BASH_EVENT = re.compile(r'"tool_name"\s*:\s*"Bash"')
_U_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})")


TOO_LARGE_DENIAL = (
    "safo exemptions: this Bash command was too large to check against the owner's guard exemptions files, and those "
    "files exist, so it is denied; send a smaller command"
)


def oversized_event_refusal(raw: bytes, env: Mapping[str, str]) -> str:
    """The denial text for an event over the size cap, or "". A Bash event naming the protected files is denied as a
    write (with `board.yaml` and `agents.yaml` separated from guard exemptions files when unambiguous; raw JSON over
    the cap fails closed to `FILE_WRITE_DENIAL`). Any other oversized Bash event is denied outright while an exemptions
    file or its state file exists, because only the first megabyte can be read and the rest may name them."""
    text = raw.decode("utf-8", "replace")
    if _BASH_EVENT.search(text) is None:
        return ""
    unescaped = _U_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), text)
    files, folder = protected_paths(env)
    custom_board, custom_agents = _custom_repo_env_paths(env)
    refusal = command_write_refusal(
        unescaped, files, folder, env.get("HOME", "~"), extra_board=custom_board, extra_agents=custom_agents
    )
    if refusal is not None:
        return refusal.reason
    if any(os.path.lexists(path) for path in (*files[:2], *custom_board, *custom_agents)):
        return TOO_LARGE_DENIAL
    return ""


def oversized_event_writes(raw: bytes, env: Mapping[str, str]) -> bool:
    """For an event over the size cap, whose JSON cannot be parsed whole: True when its bytes are a Bash event that
    names the protected files, by the same text check as a parsed command (\\uXXXX escapes are undone first, and
    quotes and backslashes are squeezed out as always). An oversized event is not read past its first bytes here."""
    text = raw.decode("utf-8", "replace")
    if _BASH_EVENT.search(text) is None:
        return False
    text = _U_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), text)
    files, folder = protected_paths(env)
    return command_writes(text, files, folder, env.get("HOME", "~"))
