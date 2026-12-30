# SPDX-License-Identifier: Apache-2.0
"""safo-threads: list the open review threads of a pull request, then reply to and resolve them from a file.

`list REPO PR` prints every unresolved review thread (outdated ones marked `[outdated]`) grouped by file, with the
first comment's id, file:line, its 12-hex SHA-256 `[digest:...]` over the full ordered thread transcript, author, the
full sanitized body, and every follow-up comment in the thread (never truncated to an unread summary). `apply REPO PR
FILE` reads a strict JSON list of dispositions enforcing the standing read-first and severity triage policy (#1330):

* every row names `comment_id`, `comment_digest` (12-hex SHA-256 prefix matching the full live thread transcript),
  `severity` (`critical`, `high`, `medium`, `low`), and `action` (`reply`, `reply_resolve`, `skip`);
* if any comment in the live thread carries an explicit severity label (`Severity: High`, `[Critical]`, `**High**`,
  leading `Critical:`), `severity` cannot be downgraded below that detected minimum;
* `reply` and `reply_resolve` rows also carry `resolution` (`fix`, `wontfix`, `ignore`, `defer`, `escalate`, `note`)
  and `body`;
* `critical` and `high` findings cannot be dismissed (`wontfix`, `ignore`, `defer`, `note` are blocked), and
  resolving them (`reply_resolve`) requires `resolution: "fix"` plus a `fix_commit` SHA verified to exist uniquely on
  the pull request;
* `medium` findings allow `fix`, or require concrete `rationale` for `escalate`/`defer`/`wontfix` (and
  `owner_approved: true` before `reply_resolve`); `ignore` and `note` are blocked;
* `low` findings allow `fix`, or require concrete `rationale` for `note`/`wontfix`/`defer`/`escalate` (recording the
  finding note); `ignore` is blocked.

Every disposition is checked against the live thread list (including full transcript digest, detected severity floor,
and PR commit verification) and the policy rules before the first write, so a bad file writes nothing. After that the
writes run one at a time and stop at the first failure (a reply is never retried: a POST whose outcome is unknown could
double-post). A thread is resolved only after its reply was accepted. No token is read or printed: `gh` holds the
credential. Separate entry point (not a `safo` subcommand) so that the guard's `TOP_LEVEL_COMMANDS` stays as it is.

Exit codes: 0 done; 2 usage; 3 the dispositions file is refused (nothing was written); 4 a read from GitHub failed
(nothing was written); 5 a write failed (earlier writes in the run stand and are printed).
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import re
import subprocess
import sys
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TextIO

from safo import bounded, output
from safo.credentials import find_gh

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_FILE = 3
EXIT_READ = 4
EXIT_WRITE = 5

CALL_TIMEOUT = 60
PAGE = 50
MAX_PAGES = 20  # 1000 threads; more is refused, not silently cut
COMMENTS_PAGE = 100
COMMITS_PAGE = 100
MAX_COMMIT_PAGES = 20  # 2000 commits; more is refused, not silently cut
MAX_BODY = 2000
MAX_RATIONALE = 1000
MIN_RATIONALE = 12
MIN_RATIONALE_ALNUM = 6
MAX_ITEMS = 200
FILE_LIMIT = 262_144
DIGEST_LEN = 12
ACTIONS = ("reply", "reply_resolve", "skip")
SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
RESOLUTIONS = ("fix", "wontfix", "ignore", "defer", "escalate", "note")
ALLOWED_KEYS = frozenset(
    {
        "comment_id",
        "comment_digest",
        "severity",
        "action",
        "resolution",
        "body",
        "fix_commit",
        "rationale",
        "owner_approved",
    }
)
SKIP_FORBIDDEN_KEYS = frozenset({"body", "resolution", "fix_commit", "rationale", "owner_approved"})
SLUG = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
THREAD_ID = re.compile(r"[A-Za-z0-9_=-]{1,200}")
DIGEST_RE = re.compile(r"[0-9a-f]{12}")
COMMIT_SHA_RE = re.compile(r"[0-9a-f]{7,40}")
COMMIT_OID_RE = re.compile(r"[0-9a-f]{40}")

# Explicit structured severity markers in review comments; possessive quantifiers keep matching strictly O(n).
_SEV_LABEL_RE = re.compile(r"(?im)(?:^|[\s(\[*_])severity[ \t]*+[:=][ \t*_`\[]*+(?P<sev>critical|high|medium|low)\b")
_SEV_BRACKET_RE = re.compile(
    r"(?i)\[[ \t]*+(?P<sev>critical|high|medium|low)(?:[ \t]*+(?:\||:|/|severity\b)[^\]\n]*+)?[ \t]*+\]"
)
_SEV_BRACKET_INNER_RE = re.compile(
    r"(?i)\[[ \t]*+(?P<sev>critical|high|medium|low)(?:[ \t]*+(?:\||:|/|severity\b)[^\[\]\n]*+)?[ \t]*+\]"
)
_SEV_BOLD_RE = re.compile(
    r"(?im)(?:^|[ \t(>])(\*\*|__|\*)(?P<sev>critical|high|medium|low)"
    r"(?:[ \t]++severity)?[ \t]*+[:\-]?\1(?:[ \t]*+[:\-]|$|[ \t\r\n])"
)

# Non-Cf invisible/filler/variation-selector codepoints that could pad rationale length without visible text.
_EXTRA_IGNORABLE = frozenset(
    {
        0x034F,  # COMBINING GRAPHEME JOINER
        0x115F,  # HANGUL CHOSEONG FILLER
        0x1160,  # HANGUL JUNGSEONG FILLER
        0x17B4,  # KHMER VOWEL INHERENT AQ
        0x17B5,  # KHMER VOWEL INHERENT AA
        0x180B,
        0x180C,
        0x180D,
        0x180E,  # MONGOLIAN VOWEL SEPARATOR
        0x180F,
        0x2800,  # BRAILLE PATTERN BLANK
        0x3164,  # HANGUL FILLER
        0xFFA0,  # HALFWIDTH HANGUL FILLER
    }
)
_ASCII_CONTROL_DELETE = {code: None for code in range(128) if code not in (9, 10, 13) and (code < 32 or code == 127)}

Run = Callable[..., Any]

QUERY = (
    "query($owner:String!,$name:String!,$number:Int!,$cursor:String){repository(owner:$owner,name:$name)"
    "{pullRequest(number:$number){reviewThreads(first:50,after:$cursor){pageInfo{hasNextPage endCursor}"
    "nodes{id isResolved isOutdated path line comments(first:100){pageInfo{hasNextPage}"
    "nodes{databaseId author{login} body}}}}}}}"
)
STATUS_QUERY = (
    "query($owner:String!,$name:String!,$number:Int!,$cursor:String){repository(owner:$owner,name:$name)"
    "{pullRequest(number:$number){reviewThreads(first:50,after:$cursor){pageInfo{hasNextPage endCursor}"
    "nodes{id isResolved isOutdated}}}}}"
)
COMMITS_QUERY = (
    "query($owner:String!,$name:String!,$number:Int!,$cursor:String){repository(owner:$owner,name:$name)"
    "{pullRequest(number:$number){commits(first:100,after:$cursor){pageInfo{hasNextPage endCursor}"
    "nodes{commit{oid}}}}}}"
)
MUTATION = "mutation($id:ID!){resolveReviewThread(input:{threadId:$id}){thread{isResolved}}}"


class ThreadsError(Exception):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class ThreadComment:
    comment_id: int
    author: str
    body: str


def thread_digest(comments: Sequence[ThreadComment]) -> str:
    """Short 12-hex SHA-256 digest over the ordered, length-prefixed transcript of every comment in a thread."""
    hasher = hashlib.sha256()
    for item in comments:
        body_bytes = item.body.encode("utf-8")
        hasher.update(f"{item.comment_id}:{len(body_bytes)}:".encode("ascii"))
        hasher.update(body_bytes)
        hasher.update(b"\n")
    return hasher.hexdigest()[:DIGEST_LEN]


def comment_digest(body: str, *, comment_id: int = 1) -> str:
    """Convenience digest for a single-comment thread with `comment_id` and `body`."""
    return thread_digest((ThreadComment(comment_id, "", body),))


def _is_invisible_or_control(char: str) -> bool:
    code = ord(char)
    if char in (" ", "\t", "\n", "\r"):
        return False
    cat = unicodedata.category(char)
    if cat in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"):
        return True
    return code in _EXTRA_IGNORABLE or 0xFE00 <= code <= 0xFE0F or 0xE0100 <= code <= 0xE01EF


def _strip_invisible_for_markers(text: str) -> str:
    if text.isascii():
        return text.translate(_ASCII_CONTROL_DELETE)
    normalized = unicodedata.normalize("NFKC", text)
    return "".join(ch for ch in normalized if not _is_invisible_or_control(ch))


def _leading_line_severity(line: str) -> str | None:
    """Detect a line-leading severity prefix (`High: ...`, `- **Critical:** ...`, `### Medium - ...`) in O(n)."""
    s = line.lstrip(" \t")
    if not s:
        return None
    if s[0] in "-*+>" and len(s) > 1 and s[1] in " \t":
        s = s[1:].lstrip(" \t")
    elif s[0] == "#":
        hashes = len(s) - len(s.lstrip("#"))
        if 1 <= hashes <= 6 and len(s) > hashes and s[hashes] in " \t":
            s = s[hashes:].lstrip(" \t")
    else:
        digits = 0
        while digits < len(s) and s[digits].isdigit():
            digits += 1
        if digits > 0 and digits + 1 < len(s) and s[digits] in ".)" and s[digits + 1] in " \t":
            s = s[digits + 1 :].lstrip(" \t")
    lead_emph = 0
    while lead_emph < 2 and lead_emph < len(s) and s[lead_emph] in "*_":
        lead_emph += 1
    s = s[lead_emph:]
    low = s.lower()
    matched = ""
    for sev in ("critical", "high", "medium"):
        if low.startswith(sev):
            matched = sev
            break
    if not matched:
        return None
    rest = s[len(matched) :]
    if rest and (rest[0].isalnum() or rest[0] == "_"):
        return None
    rest_stripped = rest.lstrip(" \t")
    if len(rest_stripped) < len(rest) and rest_stripped.lower().startswith("severity"):
        after_word = rest_stripped[8:]
        if not after_word or not (after_word[0].isalnum() or after_word[0] == "_"):
            rest = after_word
    rest_no_ws = rest.lstrip(" \t")
    had_space_before = len(rest_no_ws) < len(rest)
    emph_after = 0
    while emph_after < 2 and emph_after < len(rest_no_ws) and rest_no_ws[emph_after] in "*_":
        emph_after += 1
    after_emph = rest_no_ws[emph_after:]
    after_emph_ws = after_emph.lstrip(" \t")
    had_space_before_delim = had_space_before or len(after_emph_ws) < len(after_emph)
    if after_emph_ws.startswith(":"):
        tail = after_emph_ws[1:].lstrip(" \t*_")
        return matched if tail else None
    if after_emph_ws.startswith("-") and had_space_before_delim:
        after_dash = after_emph_ws[1:]
        if after_dash and after_dash[0] in " \t" and after_dash.lstrip(" \t*_"):
            return matched
    return None


def detected_min_severity(comments: Sequence[ThreadComment]) -> str | None:
    """Return the highest explicit severity label detected across all comments in a thread, or None."""
    best: str | None = None
    best_rank = -1
    for item in comments:
        clean = _strip_invisible_for_markers(item.body)
        for pattern in (_SEV_LABEL_RE, _SEV_BOLD_RE):
            for match in pattern.finditer(clean):
                sev = match.group("sev").lower()
                rank = SEVERITY_RANK[sev]
                if rank > best_rank:
                    best = sev
                    best_rank = rank
        for line in clean.splitlines():
            last_rb = line.rfind("]")
            if last_rb >= 0:
                clipped = line[: last_rb + 1]
                for pattern in (_SEV_BRACKET_RE, _SEV_BRACKET_INNER_RE):
                    for match in pattern.finditer(clipped):
                        sev = match.group("sev").lower()
                        rank = SEVERITY_RANK[sev]
                        if rank > best_rank:
                            best = sev
                            best_rank = rank
            sev = _leading_line_severity(line)
            if sev is not None and SEVERITY_RANK[sev] > best_rank:
                best = sev
                best_rank = SEVERITY_RANK[sev]
    return best


@dataclass(frozen=True)
class Thread:
    thread_id: str
    comment_id: int
    path: str
    line: str
    author: str
    body: str
    outdated: bool = False
    comments: tuple[ThreadComment, ...] = ()

    @property
    def all_comments(self) -> tuple[ThreadComment, ...]:
        return self.comments if self.comments else (ThreadComment(self.comment_id, self.author, self.body),)

    @property
    def digest(self) -> str:
        return thread_digest(self.all_comments)

    @property
    def min_severity(self) -> str | None:
        return detected_min_severity(self.all_comments)


@dataclass(frozen=True)
class Disposition:
    comment_id: int
    comment_digest: str
    severity: str
    action: str
    resolution: str = ""
    body: str = ""
    fix_commit: str = ""
    rationale: str = ""
    owner_approved: bool = False


def flat(text: str, limit: int | None = None) -> str:
    """One line: every whitespace run is one space, optionally cut to `limit`. Control chars are escaped on output."""
    collapsed = " ".join(("".join(" " if c.isspace() else c for c in text)).split())
    return collapsed if limit is None else collapsed[:limit]


def _check_text(value: Any, field: str, where: str, *, max_len: int) -> str:
    if not isinstance(value, str):
        raise ThreadsError(EXIT_FILE, f"{where} has a {field} that is not text")
    if chr(0) in value:
        raise ThreadsError(EXIT_FILE, f"{where} has a {field} with a NUL character")
    try:
        value.encode("utf-8")  # a lone surrogate cannot be passed to gh
    except UnicodeEncodeError as error:
        raise ThreadsError(EXIT_FILE, f"{where} has a {field} that is not valid text") from error
    if not value.strip():
        raise ThreadsError(EXIT_FILE, f"{where} has an empty {field}")
    if len(value) > max_len:
        raise ThreadsError(EXIT_FILE, f"{where} has a {field} over {max_len} characters")
    return value


def _check_rationale(value: Any, where: str) -> str:
    text = _check_text(value, "rationale", where, max_len=MAX_RATIONALE)
    if any(_is_invisible_or_control(ch) for ch in text):
        raise ThreadsError(EXIT_FILE, f"{where} has a rationale with invisible or control characters")
    visible = " ".join(text.split())
    base_visible = "".join(ch for ch in visible if unicodedata.category(ch) not in ("Mn", "Me"))
    if len(base_visible) < MIN_RATIONALE or sum(c.isalnum() for c in base_visible) < MIN_RATIONALE_ALNUM:
        raise ThreadsError(
            EXIT_FILE,
            f"{where} needs a concrete rationale of at least {MIN_RATIONALE} visible characters",
        )
    return text


def _check_commit(value: Any, where: str) -> str:
    if not isinstance(value, str) or not COMMIT_SHA_RE.fullmatch(value) or len(set(value)) < 2:
        raise ThreadsError(EXIT_FILE, f"{where} needs a valid lowercase git commit SHA (7-40 hex chars)")
    return value


def _validate_policy(
    where: str,
    severity: str,
    action: str,
    resolution: str,
    fix_commit: str,
    rationale: str,
    owner_approved: bool,
) -> None:
    """Enforce the standing severity triage policy fail-closed before any GitHub write."""
    if fix_commit and resolution != "fix":
        raise ThreadsError(EXIT_FILE, f"{where} sets fix_commit but resolution is not fix")
    if resolution == "ignore":
        raise ThreadsError(EXIT_FILE, f"{where} cannot use resolution ignore; triage every finding explicitly")
    if severity in ("critical", "high"):
        if owner_approved:
            raise ThreadsError(
                EXIT_FILE, f"{where} cannot bypass {severity} fix policy with owner_approved; fix before resolving"
            )
        if action == "reply_resolve":
            if resolution != "fix":
                raise ThreadsError(
                    EXIT_FILE, f"{where} cannot resolve a {severity} finding with {resolution}; fix it first"
                )
            if not fix_commit:
                raise ThreadsError(EXIT_FILE, f"{where} resolves a {severity} fix and requires fix_commit")
            return
        # action == "reply" (keeps thread open)
        if resolution == "fix":
            if not fix_commit:
                raise ThreadsError(EXIT_FILE, f"{where} marks a {severity} finding as fix and requires fix_commit")
            return
        if resolution == "escalate":
            if not rationale:
                raise ThreadsError(
                    EXIT_FILE, f"{where} escalates a {severity} finding and requires a concrete rationale"
                )
            return
        raise ThreadsError(EXIT_FILE, f"{where} cannot dismiss a {severity} finding with {resolution}; fix it instead")
    if severity == "medium":
        if resolution == "fix":
            if owner_approved:
                raise ThreadsError(EXIT_FILE, f"{where} sets owner_approved on a fix disposition")
            return
        if resolution not in ("escalate", "defer", "wontfix"):
            raise ThreadsError(
                EXIT_FILE,
                f"{where} cannot dispose a medium finding with {resolution}; fix, escalate, defer, or wontfix",
            )
        if not rationale:
            raise ThreadsError(EXIT_FILE, f"{where} requires a concrete rationale for medium {resolution}")
        if action == "reply_resolve" and not owner_approved:
            raise ThreadsError(
                EXIT_FILE,
                f"{where} cannot resolve a non-fix medium finding ({resolution}) without owner_approved: true",
            )
        return
    # severity == "low"
    if owner_approved:
        raise ThreadsError(EXIT_FILE, f"{where} does not use owner_approved on a low finding")
    if resolution == "fix":
        return
    if resolution in ("note", "wontfix", "defer", "escalate"):
        if not rationale:
            raise ThreadsError(
                EXIT_FILE, f"{where} requires a concrete rationale noting the low finding before {action}"
            )
        return
    raise ThreadsError(EXIT_FILE, f"{where} has an unsupported resolution for low severity")


@dataclass
class Gh:
    gh: str
    env: Mapping[str, str]
    run: Run = subprocess.run
    cwd: str | None = None
    timeout_for: Callable[[], float] | None = None  # seconds left to a caller's deadline; None means CALL_TIMEOUT

    def call(self, *args: str) -> tuple[int, str]:
        timeout = float(CALL_TIMEOUT)
        if self.timeout_for is not None:
            timeout = min(timeout, self.timeout_for())
            if timeout <= 0:
                return 124, ""  # the deadline has passed: no call is started
        try:
            done = self.run(
                [self.gh, *args],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                check=False,
                timeout=timeout,
                env=dict(self.env),
                cwd=self.cwd,
            )
        except (OSError, ValueError, subprocess.TimeoutExpired):  # ValueError: a NUL or lone surrogate in argv
            return 127, ""
        return int(done.returncode), str(done.stdout or "")

    def json(self, code: int, *args: str) -> Any:
        rc, out = self.call(*args)
        if rc != 0:
            raise ThreadsError(code, f"gh {args[0]} failed (exit {rc})")  # gh's stderr can echo request text: not shown
        try:
            return bounded.loads(out)
        except ValueError as error:
            raise ThreadsError(code, f"gh {args[0]} gave unreadable JSON") from error


def _extract_pr_block(data: Any, field: str) -> tuple[list[Any], bool, str]:
    """Validate GraphQL root/repository/pullRequest/`field` containers and pagination strictly fail-closed."""
    if not isinstance(data, dict):
        raise ValueError("root")
    if data.get("errors"):
        raise ThreadsError(EXIT_READ, "GitHub answered with errors")
    root = data.get("data")
    if not isinstance(root, dict):
        raise ValueError("data")
    repo_obj = root.get("repository")
    if not isinstance(repo_obj, dict):
        raise ValueError("repository")
    pr_obj = repo_obj.get("pullRequest")
    if not isinstance(pr_obj, dict):
        raise ValueError("pullRequest")
    block = pr_obj.get(field)
    if not isinstance(block, dict):
        raise ValueError(field)
    nodes = block.get("nodes")
    if not isinstance(nodes, list):
        raise ValueError("nodes")
    page_info = block.get("pageInfo")
    if not isinstance(page_info, dict):
        raise ValueError("pageInfo")
    more = page_info.get("hasNextPage")
    if not isinstance(more, bool):  # "false" is truthy: never guess
        raise ValueError("hasNextPage")
    end_cursor = page_info.get("endCursor")
    if end_cursor is not None and not isinstance(end_cursor, str):
        raise ValueError("endCursor")
    return nodes, more, end_cursor or ""


def fetch_threads(gh: Gh, repo: str, number: int) -> list[Thread]:
    """Unresolved threads of the PR, outdated ones included (the merge watcher counts them), with every comment.

    The answer is checked field by field and container by container; a bad or truncated shape is exit 4."""
    owner, name = repo.split("/", 1)
    found: list[Thread] = []
    cursor = ""
    for _ in range(MAX_PAGES):
        args = ["api", "graphql", "-f", f"query={QUERY}", "-f", f"owner={owner}", "-f", f"name={name}"]
        args += ["-F", f"number={number}"] + (["-f", f"cursor={cursor}"] if cursor else [])
        data = gh.json(EXIT_READ, *args)
        try:
            nodes, more, cursor = _extract_pr_block(data, "reviewThreads")
            for node in nodes:
                if not isinstance(node, dict):
                    raise ValueError("thread node")
                resolved, outdated = node["isResolved"], node["isOutdated"]
                if not isinstance(resolved, bool) or not isinstance(outdated, bool):
                    raise ValueError("thread flags")
                if resolved:
                    continue
                thread_id = node["id"]
                if not isinstance(thread_id, str) or not THREAD_ID.fullmatch(thread_id):
                    raise ValueError("thread id")
                raw_path = node.get("path")
                if raw_path is not None and not isinstance(raw_path, str):
                    raise ValueError("path")
                raw_line = node.get("line")
                if raw_line is not None and (
                    isinstance(raw_line, bool) or not isinstance(raw_line, int) or raw_line < 0
                ):
                    raise ValueError("line")
                comments_block = node["comments"]
                if not isinstance(comments_block, dict):
                    raise ValueError("comments")
                comments_pi = comments_block["pageInfo"]
                if not isinstance(comments_pi, dict):
                    raise ValueError("comments pageInfo")
                comments_more = comments_pi["hasNextPage"]
                if not isinstance(comments_more, bool):
                    raise ValueError("comments hasNextPage")
                if comments_more:
                    raise ThreadsError(
                        EXIT_READ, f"review thread has more than {COMMENTS_PAGE} comments: not read in full"
                    )
                comment_nodes = comments_block["nodes"]
                if not isinstance(comment_nodes, list) or not comment_nodes:
                    raise ValueError("comments nodes")
                parsed_comments: list[ThreadComment] = []
                for comment_node in comment_nodes:
                    if not isinstance(comment_node, dict):
                        raise ValueError("comment node")
                    comment_id = comment_node["databaseId"]
                    if isinstance(comment_id, bool) or not isinstance(comment_id, int) or comment_id < 1:
                        raise ValueError("comment id")
                    author_obj = comment_node.get("author")
                    if author_obj is not None and not isinstance(author_obj, dict):
                        raise ValueError("author")
                    login = (author_obj or {}).get("login")
                    if login is not None and not isinstance(login, str):
                        raise ValueError("author login")
                    author = login or "?"
                    body = comment_node.get("body")
                    if not isinstance(body, str):
                        raise ValueError("comment body")
                    body.encode("utf-8")
                    parsed_comments.append(ThreadComment(comment_id, author, body))
                first = parsed_comments[0]
                found.append(
                    Thread(
                        thread_id,
                        first.comment_id,
                        raw_path or "?",
                        str(raw_line) if raw_line is not None else "?",
                        first.author,
                        first.body,
                        outdated,
                        tuple(parsed_comments),
                    )
                )
        except ThreadsError:
            raise
        except (KeyError, TypeError, IndexError, AttributeError, ValueError, UnicodeEncodeError) as error:
            raise ThreadsError(EXIT_READ, "unreadable review-thread answer") from error
        if not more:
            return found
        if not cursor:
            raise ThreadsError(EXIT_READ, "unreadable review-thread answer")
    raise ThreadsError(EXIT_READ, f"more than {PAGE * MAX_PAGES} review threads: not read in full")


def fetch_unresolved_thread_ids(gh: Gh, repo: str, number: int) -> list[str]:
    """Unresolved thread IDs of the PR (outdated included), without fetching comment transcripts.

    Used by merge gates (`leadmerge`, `mergequeue`) so they do not pull full comment bodies or fail on threads with
    more than `COMMENTS_PAGE` comments. Fails closed with exit 4 on non-boolean flags, bad IDs, or >1000 threads."""
    owner, name = repo.split("/", 1)
    found: list[str] = []
    cursor = ""
    for _ in range(MAX_PAGES):
        args = ["api", "graphql", "-f", f"query={STATUS_QUERY}", "-f", f"owner={owner}", "-f", f"name={name}"]
        args += ["-F", f"number={number}"] + (["-f", f"cursor={cursor}"] if cursor else [])
        data = gh.json(EXIT_READ, *args)
        try:
            nodes, more, cursor = _extract_pr_block(data, "reviewThreads")
            for node in nodes:
                if not isinstance(node, dict):
                    raise ValueError("thread node")
                resolved, outdated = node["isResolved"], node["isOutdated"]
                if not isinstance(resolved, bool) or not isinstance(outdated, bool):
                    raise ValueError("thread flags")
                if resolved:
                    continue
                thread_id = node["id"]
                if not isinstance(thread_id, str) or not THREAD_ID.fullmatch(thread_id):
                    raise ValueError("thread id")
                found.append(thread_id)
        except ThreadsError:
            raise
        except (KeyError, TypeError, IndexError, AttributeError, ValueError) as error:
            raise ThreadsError(EXIT_READ, "unreadable review-thread answer") from error
        if not more:
            return found
        if not cursor:
            raise ThreadsError(EXIT_READ, "unreadable review-thread answer")
    raise ThreadsError(EXIT_READ, f"more than {PAGE * MAX_PAGES} review threads: not read in full")


def fetch_pr_commits(gh: Gh, repo: str, number: int) -> list[str]:
    """Return every lowercase 40-char commit OID on the PR, failing closed with exit 4 on bad shape or truncation."""
    owner, name = repo.split("/", 1)
    oids: list[str] = []
    cursor = ""
    for _ in range(MAX_COMMIT_PAGES):
        args = ["api", "graphql", "-f", f"query={COMMITS_QUERY}", "-f", f"owner={owner}", "-f", f"name={name}"]
        args += ["-F", f"number={number}"] + (["-f", f"cursor={cursor}"] if cursor else [])
        data = gh.json(EXIT_READ, *args)
        try:
            nodes, more, cursor = _extract_pr_block(data, "commits")
            for node in nodes:
                if not isinstance(node, dict):
                    raise ValueError("commit node")
                commit_obj = node.get("commit")
                if not isinstance(commit_obj, dict):
                    raise ValueError("commit")
                oid = commit_obj.get("oid")
                if not isinstance(oid, str) or not COMMIT_OID_RE.fullmatch(oid.lower()):
                    raise ValueError("oid")
                oids.append(oid.lower())
        except ThreadsError:
            raise
        except (KeyError, TypeError, IndexError, AttributeError, ValueError) as error:
            raise ThreadsError(EXIT_READ, "unreadable pull-request commits answer") from error
        if not more:
            return oids
        if not cursor:
            raise ThreadsError(EXIT_READ, "unreadable pull-request commits answer")
    raise ThreadsError(EXIT_READ, f"more than {COMMITS_PAGE * MAX_COMMIT_PAGES} commits: not read in full")


def parse_dispositions(path: Path) -> list[Disposition]:
    try:
        raw = bounded.read_bounded(path, FILE_LIMIT + 1)
    except OSError as error:
        raise ThreadsError(EXIT_FILE, f"cannot read the dispositions file ({type(error).__name__})") from error
    if len(raw) > FILE_LIMIT:
        raise ThreadsError(EXIT_FILE, "dispositions file is too large")
    try:
        data = bounded.loads(raw, FILE_LIMIT)
    except ValueError as error:  # includes duplicate keys, depth, size, bad UTF-8; the message names no value
        raise ThreadsError(EXIT_FILE, f"dispositions file is not valid JSON: {type(error).__name__}") from error
    if not isinstance(data, list) or not data:
        raise ThreadsError(EXIT_FILE, "dispositions must be a non-empty JSON list")
    if len(data) > MAX_ITEMS:
        raise ThreadsError(EXIT_FILE, f"more than {MAX_ITEMS} dispositions")
    items: list[Disposition] = []
    seen: set[int] = set()
    for index, row in enumerate(data, 1):
        where = f"disposition {index}"
        if not isinstance(row, dict):
            raise ThreadsError(EXIT_FILE, f"{where} is not an object")
        extra = set(row) - ALLOWED_KEYS
        if extra:
            raise ThreadsError(EXIT_FILE, f"{where} has unknown field(s)")
        for required in ("comment_id", "comment_digest", "severity", "action"):
            if required not in row:
                raise ThreadsError(EXIT_FILE, f"{where} is missing required field {required}")
        cid = row["comment_id"]
        digest = row["comment_digest"]
        severity = row["severity"]
        action = row["action"]
        if isinstance(cid, bool) or not isinstance(cid, int) or cid < 1:
            raise ThreadsError(EXIT_FILE, f"{where} has a comment_id that is not a positive integer")
        if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
            raise ThreadsError(
                EXIT_FILE, f"{where} needs a 12-char lowercase hex comment_digest from safo-threads list"
            )
        if not isinstance(severity, str) or severity not in SEVERITIES:
            raise ThreadsError(EXIT_FILE, f"{where} has a severity that is not one of {', '.join(SEVERITIES)}")
        if not isinstance(action, str) or action not in ACTIONS:
            raise ThreadsError(EXIT_FILE, f"{where} has an action that is not one of {', '.join(ACTIONS)}")
        if cid in seen:
            raise ThreadsError(EXIT_FILE, f"{where} repeats comment_id {cid}")
        seen.add(cid)
        if action == "skip":
            bad = set(row) & SKIP_FORBIDDEN_KEYS
            if bad:
                raise ThreadsError(EXIT_FILE, f"{where} is a skip and must not carry {', '.join(sorted(bad))}")
            items.append(Disposition(cid, digest, severity, action))
            continue
        if "resolution" not in row:
            raise ThreadsError(EXIT_FILE, f"{where} is missing required field resolution")
        if "body" not in row:
            raise ThreadsError(EXIT_FILE, f"{where} is missing required field body")
        resolution = row["resolution"]
        if not isinstance(resolution, str) or resolution not in RESOLUTIONS:
            raise ThreadsError(EXIT_FILE, f"{where} has a resolution that is not one of {', '.join(RESOLUTIONS)}")
        body = _check_text(row["body"], "body", where, max_len=MAX_BODY)
        fix_commit = _check_commit(row["fix_commit"], where) if "fix_commit" in row else ""
        rationale = _check_rationale(row["rationale"], where) if "rationale" in row else ""
        if "owner_approved" in row:
            owner_approved_raw = row["owner_approved"]
            if not isinstance(owner_approved_raw, bool):
                raise ThreadsError(EXIT_FILE, f"{where} has an owner_approved that is not a boolean")
            owner_approved = owner_approved_raw
        else:
            owner_approved = False
        _validate_policy(where, severity, action, resolution, fix_commit, rationale, owner_approved)
        items.append(
            Disposition(
                comment_id=cid,
                comment_digest=digest,
                severity=severity,
                action=action,
                resolution=resolution,
                body=body,
                fix_commit=fix_commit,
                rationale=rationale,
                owner_approved=owner_approved,
            )
        )
    return items


def list_cmd(gh: Gh, repo: str, number: int, out: TextIO) -> int:
    threads = fetch_threads(gh, repo, number)
    if not threads:
        output.write(out, f"no unresolved threads on {repo}#{number}")
        return EXIT_OK
    by_file: dict[str, list[Thread]] = {}
    for thread in threads:
        by_file.setdefault(thread.path, []).append(thread)
    for path in sorted(by_file):
        output.write(out, flat(path, 300))
        for t in by_file[path]:
            mark = "[outdated] " if t.outdated else ""
            where = f"{flat(t.path, 100)}:{flat(t.line, 10)}"
            comments = t.all_comments
            first = comments[0]
            output.write(
                out,
                f"  {t.comment_id} {where} {mark}[digest:{t.digest}] {flat(first.author, 60)}: {flat(first.body)}",
            )
            for reply in comments[1:]:
                output.write(out, f"    reply {reply.comment_id} {flat(reply.author, 60)}: {flat(reply.body)}")
    output.write(out, f"{len(threads)} unresolved thread(s) on {repo}#{number}")
    return EXIT_OK


def apply_cmd(gh: Gh, repo: str, number: int, path: Path, out: TextIO) -> int:
    items = parse_dispositions(path)
    known = {t.comment_id: t for t in fetch_threads(gh, repo, number)}
    for item in items:
        thread = known.get(item.comment_id)
        if thread is None:
            raise ThreadsError(
                EXIT_FILE, f"comment_id {item.comment_id} is not an unresolved thread of {repo}#{number}"
            )
        if not hmac.compare_digest(item.comment_digest, thread.digest):
            raise ThreadsError(
                EXIT_FILE,
                f"comment_digest mismatch for comment_id {item.comment_id}; "
                "re-run safo-threads list and read the full thread before applying",
            )
        floor = thread.min_severity
        if floor is not None and SEVERITY_RANK[item.severity] < SEVERITY_RANK[floor]:
            raise ThreadsError(
                EXIT_FILE,
                f"comment_id {item.comment_id} declares severity {item.severity} "
                f"below detected thread severity {floor}",
            )
    if any(item.fix_commit for item in items):
        pr_commits = fetch_pr_commits(gh, repo, number)
        for item in items:
            if not item.fix_commit:
                continue
            matches = [oid for oid in pr_commits if oid.startswith(item.fix_commit)]
            if not matches:
                raise ThreadsError(
                    EXIT_FILE,
                    f"fix_commit {item.fix_commit} for comment_id {item.comment_id} is not a commit on {repo}#{number}",
                )
            if len(matches) > 1:
                raise ThreadsError(
                    EXIT_FILE,
                    f"fix_commit {item.fix_commit} for comment_id {item.comment_id} is ambiguous on {repo}#{number}",
                )
    done = 0
    for item in items:
        if item.action == "skip":
            output.write(out, f"skip {item.comment_id} [{item.severity}]")
            continue
        code, _out = gh.call(
            "api",
            "-X",
            "POST",
            f"repos/{repo}/pulls/{number}/comments/{item.comment_id}/replies",
            "-f",
            f"body={item.body}",
        )
        if code != 0:
            output.write(out, f"{done} of {len(items)} done before this failure")
            raise ThreadsError(EXIT_WRITE, f"reply to {item.comment_id} failed (exit {code}); not retried")
        output.write(out, f"replied {item.comment_id}")
        if item.action == "reply_resolve":
            answer = None
            try:
                answer = gh.json(
                    EXIT_WRITE,
                    "api",
                    "graphql",
                    "-f",
                    f"query={MUTATION}",
                    "-f",
                    f"id={known[item.comment_id].thread_id}",
                )
                resolved = answer["data"]["resolveReviewThread"]["thread"]["isResolved"] is True and not answer.get(
                    "errors"
                )
            except ThreadsError:
                resolved = False
            except (KeyError, TypeError, AttributeError):
                resolved = False
            if not resolved:
                raise ThreadsError(EXIT_WRITE, f"reply to {item.comment_id} posted, but the thread was not resolved")
            output.write(out, f"resolved {item.comment_id}")
        if item.severity == "low" and item.resolution != "fix":
            output.write(out, f"noted {item.comment_id} [low/{item.resolution}]")
        done += 1
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="safo-threads", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    for name, text in (("list", "show unresolved review threads"), ("apply", "reply and resolve from a file")):
        p = sub.add_parser(name, help=text)
        p.add_argument("repo", help="OWNER/NAME")
        p.add_argument("pr", type=int, help="pull request number")
        if name == "apply":
            p.add_argument("file", type=Path, help="JSON file of dispositions")
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    out: TextIO | None = None,
    err: TextIO | None = None,
    run: Run = subprocess.run,
) -> int:
    env = os.environ if env is None else env
    out, err = out or sys.stdout, err or sys.stderr
    parser = build_parser()
    args = parser.parse_args(argv)
    if not SLUG.fullmatch(args.repo) or ".." in args.repo or args.repo.startswith(".") or args.pr < 1:
        output.write(err, "error: need OWNER/NAME and a positive pull request number")
        return EXIT_USAGE
    gh_path = find_gh(env, os.getcwd())
    if gh_path is None:
        output.write(err, "error: gh must be on PATH")
        return EXIT_READ
    gh = Gh(gh_path, env, run)
    try:
        if args.command == "list":
            return list_cmd(gh, args.repo, args.pr, out)
        return apply_cmd(gh, args.repo, args.pr, args.file, out)
    except ThreadsError as error:
        output.write(err, f"error: {error}")
        return error.code


def run() -> None:
    raise SystemExit(main())


if __name__ == "__main__":
    run()
