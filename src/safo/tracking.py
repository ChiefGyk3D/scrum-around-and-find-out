# SPDX-License-Identifier: Apache-2.0
"""No hidden work: a brief names the tracking item it serves, and the reference is checked before it is believed.

A reference is one line of its own, `issue: owner/repo#123` (GitHub) or `issue: KEY-123` (a Jira-style key). The
tracker sits behind one seam, `Resolver`, which answers whether a reference is usable. GitHub is looked up read-only
with `gh issue view`; a Jira key is validated by its shape alone, because no Jira instance exists today. A tracker
that is added later only needs a resolver and a pattern here.

Nothing in a brief reaches a shell: a reference must fullmatch a strict pattern first, and `gh` runs from an argument
list with no shell. A rejected reference is never echoed back.
"""

from __future__ import annotations

import contextlib
import json
import math
import os
import re
import stat
import subprocess
import tempfile
import threading
import time
import unicodedata
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from safo.bounded import loads
from safo.guardlog import trusted_dir

LINE = re.compile(r"^[ \t]*issue:[ \t]*(\S+)[ \t]*\r?$", re.IGNORECASE | re.MULTILINE)
NEAR_ISSUE_LINE = re.compile(r"^[ \t]*(?:(?:[-*+]|[0-9]+[.)])[ \t]*)?issue:", re.IGNORECASE | re.MULTILINE)
GITHUB_REF = re.compile(r"([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/([A-Za-z0-9._-]{1,100})#([1-9][0-9]{0,8})")
JIRA_KEY = re.compile(r"([A-Z][A-Z0-9]{1,9})-([1-9][0-9]{0,8})")
LOOKUP_TIMEOUT_SECONDS = 5
ISSUE_URL = re.compile(r"https://[^/\s]+/[^/\s]+/[^/\s]+/(issues|pull)/[0-9]+")

# Mechanically read-only subagent types per client (matched strictly, exact case, ASCII-only, against the trusted
# tool-call envelope's `subagent_type` / `TypeName`). Never inferred from prompt text and never widened by config:
# `hooks.read_only_subagent_types` may only narrow this built-in cohort (or set `[]` to disable).
DEFAULT_READ_ONLY_SUBAGENT_TYPES_BY_CLIENT: Mapping[str, tuple[str, ...]] = {
    "claude-code": ("Explore",),
    "antigravity-cli": ("research",),
}
READ_ONLY_ENVELOPE_CLIENTS: frozenset[str] = frozenset(DEFAULT_READ_ONLY_SUBAGENT_TYPES_BY_CLIENT)
DEFAULT_READ_ONLY_SUBAGENT_TYPES: tuple[str, ...] = tuple(
    kind for types in DEFAULT_READ_ONLY_SUBAGENT_TYPES_BY_CLIENT.values() for kind in types
)
DEFAULT_READ_ONLY_ISSUE_MARKER = "issue: n/a -"
DEFAULT_READ_ONLY_ISSUE_EXAMPLE = "issue: n/a - read-only inspection"
MIN_READ_ONLY_REASON_CHARS = 4
MIN_READ_ONLY_REASON_ALNUM = 3
_FENCE_OPEN = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})(.*)$")

State = Literal["open", "closed", "missing", "pull_request", "error"]

HOW_TO_FILE = (
    "file the work first with `safo-file issue`, put it on the board with `safo-cards`, "
    "then give the brief a line of its own, "
    "`issue: OWNER/REPO#N`"
)


@dataclass(frozen=True)
class Ref:
    tracker: Literal["github", "jira"]
    text: str  # the validated reference, safe to print
    repo: str = ""  # owner/name (GitHub only)
    number: int = 0


Resolver = Callable[[Ref], State]


def parse(text: str) -> Ref | None:
    """The first `issue:` line of a brief whose value is a valid reference, else None."""
    for found in LINE.finditer(text):
        value = found.group(1)
        github = GITHUB_REF.fullmatch(value)
        if github:
            return Ref("github", value, f"{github.group(1)}/{github.group(2)}", int(github.group(3)))
        if JIRA_KEY.fullmatch(value):
            return Ref("jira", value)
    return None


def has_issue_line(text: str) -> bool:
    return LINE.search(text) is not None


def default_read_only_types(client: str) -> tuple[str, ...]:
    """The built-in mechanically read-only subagent types for `client`, or () for any unrecognized client."""
    return DEFAULT_READ_ONLY_SUBAGENT_TYPES_BY_CLIENT.get(client, ())


def is_read_only_subagent(
    subagent_type: object,
    allowed_types: Collection[str] = DEFAULT_READ_ONLY_SUBAGENT_TYPES,
) -> bool:
    """True only when the envelope's `subagent_type` is an exact, ASCII, case-sensitive match in both the built-in
    host-enforced read-only cohort and `allowed_types`. Custom, runtime-definable, empty, missing, non-string, padded,
    case-mismatched, or non-ASCII values always fail closed."""
    if not isinstance(subagent_type, str) or not subagent_type or not subagent_type.isascii():
        return False
    if subagent_type not in DEFAULT_READ_ONLY_SUBAGENT_TYPES:
        return False
    return any(isinstance(entry, str) and entry == subagent_type for entry in allowed_types)


def _split_lf_lines(text: str) -> list[str]:
    """Split strictly on ASCII LF (stripping a single trailing CR), matching `re.MULTILINE` and rejecting Unicode
    line-separator smuggling (such as U+2028/U+2029)."""
    return [line[:-1] if line.endswith("\r") else line for line in text.split("\n")]


def _lines_outside_fences(text: str) -> list[str]:
    """Lines of `text` outside Markdown fenced code blocks (backtick or tilde fences, LF-delimited)."""
    out: list[str] = []
    fence_char = ""
    fence_len = 0
    for line in _split_lf_lines(text):
        if not fence_char:
            opened = _FENCE_OPEN.match(line)
            if opened:
                run, info = opened.group(1), opened.group(2)
                if not (run[0] == "`" and "`" in info):
                    fence_char, fence_len = run[0], len(run)
                    continue
            out.append(line)
        else:
            stripped = line.lstrip(" \t")
            indent = len(line) - len(stripped)
            if (
                indent <= 3
                and stripped.startswith(fence_char * fence_len)
                and stripped.rstrip(" \t").strip(fence_char) == ""
            ):
                fence_char, fence_len = "", 0
    return out


def _valid_read_only_reason(reason: str) -> bool:
    if len(reason) < MIN_READ_ONLY_REASON_CHARS:
        return False
    if any(not ch.isprintable() or unicodedata.category(ch) in {"Cc", "Cf", "Cs", "Co", "Cn"} for ch in reason):
        return False
    return sum(ch.isascii() and ch.isalnum() for ch in reason) >= MIN_READ_ONLY_REASON_ALNUM


def _compile_read_only_marker(marker: str) -> tuple[re.Pattern[str], bool] | None:
    if not isinstance(marker, str) or not marker.isascii() or any(c in "\r\n\x00" for c in marker):
        return None
    words = marker.strip().split()
    if len(words) < 2 or words[0].lower() != "issue:":
        return None
    prefix = r"[ \t]+".join(re.escape(w) for w in words)
    needs_reason = words[-1].endswith("-")
    if needs_reason:
        return re.compile(rf"^[ \t]*{prefix}[ \t]+(.+?)[ \t]*$", re.IGNORECASE | re.ASCII), True
    return re.compile(rf"^[ \t]*{prefix}[ \t]*$", re.IGNORECASE | re.ASCII), False


def valid_read_only_marker(marker: object) -> bool:
    """True when `marker` is a valid single-line ASCII `issue: ...` marker configuration."""
    return isinstance(marker, str) and _compile_read_only_marker(marker) is not None


def has_read_only_marker(text: str, marker: str = DEFAULT_READ_ONLY_ISSUE_MARKER) -> bool:
    """True when `text` has an explicit own-line audited read-only marker outside fenced code blocks, and no other
    non-marker `issue:` line outside fences. Never matches inline, bulleted, fenced, or empty-reason markers."""
    compiled = _compile_read_only_marker(marker)
    if compiled is None:
        return False
    pattern, needs_reason = compiled
    matched = False
    for line in _lines_outside_fences(text):
        hit = pattern.fullmatch(line)
        if hit:
            if needs_reason and not _valid_read_only_reason(hit.group(1)):
                return False
            matched = True
            continue
        if NEAR_ISSUE_LINE.match(line):
            return False
    return matched


def read_only_exempt(
    text: str,
    subagent_type: object,
    allowed_types: Collection[str] = DEFAULT_READ_ONLY_SUBAGENT_TYPES,
    marker: str = DEFAULT_READ_ONLY_ISSUE_MARKER,
) -> bool:
    """True only when BOTH the trusted tool-call envelope proves a mechanically read-only subagent type AND the brief
    carries the explicit audited marker line with no concrete issue reference to validate."""
    if not is_read_only_subagent(subagent_type, allowed_types):
        return False
    if parse(text) is not None:
        return False
    return has_read_only_marker(text, marker)


REMOTE = re.compile(
    r"(?:https?://(?:[^/@\s]+@)?github\.com/|ssh://git@github\.com/|git@github\.com:)"
    r"([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/([A-Za-z0-9._-]{1,100}?)(?:\.git)?/?"
)
MIN_LOOKUP_SECONDS = 0.5  # less time than this left, and a lookup is not attempted: it would outlive the hook


def repo_from_remote(url: str) -> str | None:
    """owner/name from a github.com remote URL, else None (another host, a path, anything not recognized)."""
    found = REMOTE.fullmatch(url.strip())
    return f"{found.group(1)}/{found.group(2)}" if found else None


def cwd_repo(
    run: Callable[..., Any],
    env: Mapping[str, str],
    cwd: str,
    remaining: Callable[[], float] = lambda: float(LOOKUP_TIMEOUT_SECONDS),
) -> str | None:
    """The owner/name of the repository a session works in, from its `origin` remote, or None when it cannot be told.

    `git config --get` reads a file and runs nothing from the repository. A relative or missing directory, no git,
    no remote, a remote on another host, a timeout: all None, and the caller treats None as "not this repository".
    Filesystem checks (`os.path.isdir` and PATH lookup) run inside a bounded daemon worker so a stalled network
    mount cannot push callers past their remaining deadline.
    """
    if not cwd or not os.path.isabs(cwd) or "\x00" in cwd:
        return None
    rem = remaining()
    if not isinstance(rem, int | float) or isinstance(rem, bool) or not math.isfinite(rem):
        return None
    left = min(float(LOOKUP_TIMEOUT_SECONDS), float(rem))
    if left < MIN_LOOKUP_SECONDS:
        return None
    deadline = time.monotonic() + left
    git_found: list[str | None] = [None]
    is_dir = [False]

    def probe_fs() -> None:
        try:
            if not os.path.isdir(cwd):
                return
            is_dir[0] = True
            git_found[0] = next(
                (
                    c
                    for e in env.get("PATH", "").split(os.pathsep)
                    if os.path.isabs(e) and os.path.isfile(c := os.path.join(e, "git")) and os.access(c, os.X_OK)
                ),
                None,
            )
        except OSError:
            is_dir[0] = False
            git_found[0] = None

    worker = threading.Thread(target=probe_fs, daemon=True)
    worker.start()
    worker.join(timeout=max(0.0, deadline - time.monotonic()))
    if worker.is_alive() or not is_dir[0] or git_found[0] is None:
        return None
    run_left = deadline - time.monotonic()
    if run_left < MIN_LOOKUP_SECONDS:
        return None
    try:
        done = run(  # argument list, no shell
            [git_found[0], "-C", cwd, "config", "--get", "remote.origin.url"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
            timeout=run_left,
            env=dict(env),
        )
    except (OSError, subprocess.TimeoutExpired, UnicodeDecodeError):
        return None
    if done.returncode != 0 or not isinstance(done.stdout, str):
        return None
    return repo_from_remote(done.stdout)


def exempt(repo: str | None, repos: tuple[str, ...]) -> bool:
    """True when the session's repository (owner/name, compared without case) is on the opt-out list.

    An undetermined repository (None) is never exempt. The opt-out is deliberate and per repository; a brief cannot
    grant it to itself, and the name of a directory proves nothing.
    """
    return repo is not None and repo.lower() in {r.lower() for r in repos}


CACHE_NAME = "issue-cache.json"
CACHE_TTL_SECONDS = 300  # a positive answer is believed for five minutes
CACHE_MAX_ENTRIES = 64
CACHE_MAX_BYTES = 65_536
CACHE_MIN_REMAINING_SECONDS = 1.0  # with less of the hook's budget left than this, the cache is not touched at all
REST_FIELDS = '{state: .state, pull_request: has("pull_request")}'


def _cache_key(ref: Ref) -> str:
    return f"{ref.repo.lower()}#{ref.number}"


def _entries(folder: Path) -> dict[str, Any]:
    """The cache file's entries, or {} for anything not trusted: an untrusted directory, a symlink, a FIFO or other
    non-regular file, a file not owned by this user or writable by group or others (judged on the OPENED descriptor),
    one that is too large, or one that does not parse."""
    if not trusted_dir(folder):
        return {}
    try:
        fd = os.open(folder / CACHE_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return {}
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o022
            or info.st_size > CACHE_MAX_BYTES
        ):
            return {}
        data = loads(os.read(fd, CACHE_MAX_BYTES + 1).decode("utf-8"))
        found = data["entries"]
        return found if isinstance(found, dict) else {}
    except (OSError, ValueError, KeyError, TypeError, UnicodeDecodeError):
        return {}
    finally:
        os.close(fd)


def cache_read(folder: Path, ref: Ref, now: float) -> bool:
    """True only when a trusted cache file holds an entry for exactly this repository and issue number, written within
    the last CACHE_TTL_SECONDS (a timestamp in the future is not believed). Every other case is a miss, never a pass."""
    try:
        entry = _entries(folder)[_cache_key(ref)]
        stamp = entry["ts"]
        if entry["repo"] != ref.repo.lower() or entry["number"] != ref.number:
            return False
        return isinstance(stamp, (int, float)) and not isinstance(stamp, bool) and 0 <= now - stamp < CACHE_TTL_SECONDS
    except (KeyError, TypeError):
        return False


def cache_store(folder: Path, ref: Ref, now: float) -> None:
    """Remember a positive answer, best effort: a temporary file in the same directory, owner-only, then os.replace
    (a reader never sees half a file); no fsync, because a lost cache is only a missed optimization. Expired entries
    are dropped and at most CACHE_MAX_ENTRIES kept. Only an open issue is stored, only into a trusted directory."""
    temp = ""
    try:
        if not trusted_dir(folder):
            return
        live = {
            k: v
            for k, v in _entries(folder).items()
            if isinstance(v, dict) and isinstance(v.get("ts"), (int, float)) and 0 <= now - v["ts"] < CACHE_TTL_SECONDS
        }
        live[_cache_key(ref)] = {"repo": ref.repo.lower(), "number": ref.number, "ts": now}
        newest = sorted(live.items(), key=lambda item: item[1]["ts"], reverse=True)[:CACHE_MAX_ENTRIES]
        fd, temp = tempfile.mkstemp(prefix=f".{CACHE_NAME}.", dir=folder)
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(json.dumps({"entries": dict(newest)}, sort_keys=True).encode("utf-8"))
        os.replace(temp, folder / CACHE_NAME)
        temp = ""
    except (OSError, ValueError, TypeError, KeyError):
        return  # a cache that cannot be written is only a missed optimization
    finally:
        if temp:
            with contextlib.suppress(OSError):
                os.unlink(temp)


def gh_resolver(
    run: Callable[..., Any],
    which: Callable[[str], str | None],
    env: Mapping[str, str] | None = None,
    remaining: Callable[[], float] = lambda: float(LOOKUP_TIMEOUT_SECONDS),
    cache_dir: Path | None = None,
    clock: Callable[[], float] = time.time,
    bounded: Callable[[Callable[[], bool]], tuple[bool, bool | None]] | None = None,
    deferred: list[tuple[Ref, float]] | None = None,
) -> Resolver:
    """Resolve a GitHub reference with a read. A Jira key is accepted on its shape alone.

    Order: a positive answer cached in `cache_dir` within the last five minutes; then REST
    (`gh api repos/OWNER/REPO/issues/N`, which has its own rate-limit counter); then, only if REST gave no usable
    answer, GraphQL (`gh issue view`). The function attribute `source` names what answered ("cache", "REST", "GraphQL",
    or "REST and GraphQL" when both failed). Only an open issue is cached; closed, missing and error answers never are.
    The lookups get only the time `remaining()` says is left before the hook's own deadline.
    """

    def ask(argv: list[str]) -> Any | None:
        left = min(float(LOOKUP_TIMEOUT_SECONDS), remaining())
        if left < MIN_LOOKUP_SECONDS:
            return None
        try:
            return run(  # argument list, no shell; the reference already fullmatched GITHUB_REF
                argv,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                check=False,
                timeout=left,
                **({"env": dict(env)} if env is not None else {}),
            )
        except (OSError, subprocess.TimeoutExpired, UnicodeDecodeError):
            return None

    def missing(done: Any) -> bool:
        stderr = done.stderr if isinstance(done.stderr, str) else ""
        return "could not resolve" in stderr.lower() or "not found" in stderr.lower()

    def via_rest(gh: str, ref: Ref) -> State:
        done = ask([gh, "api", f"repos/{ref.repo}/issues/{ref.number}", "--jq", REST_FIELDS])
        if done is None:
            return "error"
        if done.returncode != 0:
            return "missing" if missing(done) else "error"
        try:
            answer = loads(done.stdout)
            state, pull = answer["state"], answer["pull_request"]
        except (ValueError, KeyError, TypeError):
            return "error"
        if pull is True:
            return "pull_request"
        if pull is not False:
            return "error"
        if state == "open":
            return "open"
        return "closed" if state == "closed" else "error"

    def via_graphql(gh: str, ref: Ref) -> State:
        done = ask([gh, "issue", "view", str(ref.number), "--repo", ref.repo, "--json", "state,url"])
        if done is None:
            return "error"
        if done.returncode != 0:
            return "missing" if missing(done) else "error"
        try:
            answer = loads(done.stdout)
            state, url = answer["state"], answer["url"]
        except (ValueError, KeyError, TypeError):
            return "error"
        # `gh issue view` also resolves a pull request. Its field list has no type discriminator, but `url` carries
        # one (https://cli.github.com/manual/gh_issue_view): /issues/N for an issue, /pull/N for a pull request.
        kind = ISSUE_URL.fullmatch(url) if isinstance(url, str) else None
        if kind is None:
            return "error"
        if kind.group(1) == "pull":
            return "pull_request"
        if state == "OPEN":
            return "open"
        return "closed" if state == "CLOSED" else "error"

    def resolve(ref: Ref) -> State:
        resolve.source = ""  # type: ignore[attr-defined]
        if ref.tracker != "github":
            return "open"
        cache = cache_dir if cache_dir is not None and remaining() >= CACHE_MIN_REMAINING_SECONDS else None
        if cache is not None:
            stamp, where = clock(), cache
            if bounded is None:
                hit: bool | None = cache_read(where, ref, stamp)
            else:
                done, hit = bounded(lambda: cache_read(where, ref, stamp))
                cache = cache if done else None  # a read that did not finish: no cache work at all this dispatch
            if hit:
                resolve.source = "cache"  # type: ignore[attr-defined]
                return "open"
        gh = which("gh")
        if gh is None:
            return "error"
        state = via_rest(gh, ref)
        source = "REST"
        if state == "error":
            state, source = via_graphql(gh, ref), "GraphQL"
            if state == "error":
                source = "REST and GraphQL"
        resolve.source = source  # type: ignore[attr-defined]
        if state == "open" and cache is not None:
            if deferred is not None:
                deferred.append((ref, clock()))  # written by the caller after the verdict is out
            else:
                cache_store(cache, ref, clock())
        return state

    resolve.source = ""  # type: ignore[attr-defined]
    return resolve


def check(
    text: str,
    resolve: Resolver,
    accepted: Collection[str] | None = None,
    *,
    subagent_type: object = None,
    read_only_types: Collection[str] = (),
    read_only_marker: str = DEFAULT_READ_ONLY_ISSUE_MARKER,
) -> tuple[str, str] | None:
    """(rule id, reason) for a brief that breaks the rule, or None. Reasons never repeat unvalidated brief text.

    With `accepted` (owner/name values), a GitHub reference outside those repositories is refused before any lookup,
    so an unrelated open issue cannot satisfy the rule. A Jira key is not tied to a repository.

    With `subagent_type` and `read_only_types`, an allowlisted mechanically read-only subagent (exact-case match from
    the trusted tool-call envelope, never prompt text) may pass using the audited read-only marker when no concrete
    issue reference is supplied. Omitting `subagent_type` or `read_only_types` fails closed.
    """
    if read_only_exempt(text, subagent_type, read_only_types, read_only_marker):
        return None
    ref = parse(text)
    if ref is None:
        invalid = has_issue_line(text)
        near_miss = not invalid and NEAR_ISSUE_LINE.search(text) is not None
        ro_hint = ""
        if is_read_only_subagent(subagent_type, read_only_types):
            example = (
                DEFAULT_READ_ONLY_ISSUE_EXAMPLE
                if read_only_marker.strip().lower() == DEFAULT_READ_ONLY_ISSUE_MARKER
                else (
                    f"{read_only_marker.strip()} read-only inspection"
                    if read_only_marker.strip().endswith("-")
                    else read_only_marker.strip()
                )
            )
            ro_hint = f", or for read-only inspection use `{example}`"
        return (
            "no-issue",
            (
                "the brief's `issue:` line is not owner/repo#N or KEY-N; "
                if invalid
                else "the brief has an `issue:` line but it must hold only owner/repo#N or KEY-N "
                "on a line of its own (no bullet, no trailing text); "
                if near_miss
                else "the brief names no tracking item; "
            )
            + HOW_TO_FILE
            + ro_hint,
        )
    if accepted is not None and ref.tracker == "github" and ref.repo.lower() not in {a.lower() for a in accepted}:
        where = ", ".join(sorted(accepted)) or "none (set hooks.tracking_repos, or run in a repository with an origin)"
        return "issue-unusable", f"{ref.text} is not in an accepted repository; accepted: {where}"
    state = resolve(ref)
    if state == "open":
        return None
    source = getattr(resolve, "source", "")
    if state == "error":
        detail = f"{source} failed; is gh installed and logged in?" if source else "is gh installed and logged in?"
        return "issue-unverified", f"could not confirm that {ref.text} exists and is open ({detail})"
    why = {"missing": "does not exist", "pull_request": "is a pull request, not an issue"}.get(state, "is closed")
    via = f" (answered by {source})" if source else ""
    return "issue-unusable", f"{ref.text} {why}{via}; reopen it or file a new one, then name that in the brief"
