# SPDX-License-Identifier: Apache-2.0
"""Denial circuit breaker (#1022). After N consecutive guard denials (default 3), or M denials in the last W outcomes
(default 10 of 50), in one session, the next tool call is refused with a fixed message: stop and report to the owner.
A human message resets it.

Design and CIA reasoning: docs/design/denial-circuit-breaker.md. Wired into `safo-guard` and `safo-agy-hook`;
report-only soak by default unless `SAFO_DENIAL_BREAKER=enforce` is set (corrupt/symlinked state always fails closed).
State is one small file per session, mode 0600, in a 0700 directory; it holds counts and
booleans only, never command text, a rule name or the session id (a SHA-256 prefix names the file).

Failure rules: state that exists but is not trustworthy (bad JSON, wrong shape, too large, a symlink) is corrupt and
TRIPS (safe); a human message rewrites it. State that cannot be reached for an environmental reason (permissions, full
disk, lock busy, an untrusted directory) FAILS OPEN with a diagnostic, because a false trip must never block the
owner's work. Neither is ever silent: both come back as `Verdict.diagnostic`.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from safo.bounded import loads
from safo.guardlog import bounded_read, file_lock, state_dir, trusted_dir, write_text

MODES = ("report", "enforce")
DEFAULT_MODE = "report"
SOAK_LOG = "soak.jsonl"
MAX_SOAK_BYTES = 262_144
SOAK_EVENTS = frozenset({"would-trip", "state-corrupt"})
DEFAULT_STREAK = 3
DEFAULT_WINDOW = 50
DEFAULT_WINDOW_DENIALS = 10
STREAK_RANGE = (2, 20)
WINDOW_RANGE = (10, 200)
MAX_STATE_BYTES = 4096
MAX_FILES = 200
MAX_QUARANTINE = 5
MAX_TRIPPED = 2000
MAX_AGE_SECONDS = 7 * 24 * 3600
MAX_SESSION_CHARS = 200
LOCK_SECONDS = 0.5
SCHEMA = 1
DENY, PASS, SKIP = "deny", "pass", "skip"
DECISIONS = frozenset({"allow", "warn", "deny", "error"})
TRIP_MESSAGE = (
    "Denial circuit breaker: several of your recent actions were denied. Stop now. Do not retry, reword or split the "
    "denied action. Report to the owner what was denied and why, and wait for their message."
)
_ENV = "SAFO_DENIAL_BREAKER"


@dataclass(frozen=True)
class Config:
    mode: str = DEFAULT_MODE
    streak: int = DEFAULT_STREAK
    window: int = DEFAULT_WINDOW
    window_denials: int = DEFAULT_WINDOW_DENIALS


@dataclass(frozen=True)
class Verdict:
    tripped: bool
    refuse: bool  # tripped and the mode is enforce
    message: str = ""
    diagnostic: str = ""


def _int(raw: str | None, default: int, low: int, high: int) -> int:
    try:
        value = int((raw or "").strip())
    except ValueError:
        return default
    return min(max(value, low), high)


def parse_config(env: Mapping[str, str]) -> Config:
    """Never raises. Only the exact word `enforce` (any case, trimmed) enforces; everything else reports."""
    mode = "enforce" if env.get(_ENV, "").strip().lower() == "enforce" else DEFAULT_MODE
    streak = _int(env.get(f"{_ENV}_STREAK"), DEFAULT_STREAK, *STREAK_RANGE)
    window = _int(env.get(f"{_ENV}_WINDOW"), DEFAULT_WINDOW, *WINDOW_RANGE)
    wd = _int(env.get(f"{_ENV}_WINDOW_DENIALS"), DEFAULT_WINDOW_DENIALS, 2, window)
    return Config(mode, streak, window, wd)


def explicit_mode(env: Mapping[str, str]) -> str | None:
    """Return 'enforce' or 'report' when SAFO_DENIAL_BREAKER is explicitly set to a valid mode, else None."""
    raw = env.get(_ENV, "").strip().lower()
    return raw if raw in MODES else None


def state_folder(env: Mapping[str, str]) -> Path | None:
    """`$XDG_STATE_HOME/safo/denial-breaker`, else `~/.local/state/safo/denial-breaker`; None when unavailable."""
    hooks_dir = state_dir(env)
    return hooks_dir.parent / "denial-breaker" if hooks_dir is not None else None


def log_soak(folder: Path, session: str, event: str, cfg: Config, now: float, diagnostic: str = "") -> str:
    """Append one bounded, enum-only soak observation (never command text or raw session id). Never raises."""
    if not _session_ok(session):
        return "session-invalid"
    if event not in SOAK_EVENTS:
        return "event-unknown"
    safe_diag = diagnostic if diagnostic in ("", "state-corrupt", "state-unavailable", "state-capacity") else ""
    row = {
        "ts": int(now),
        "session_hash": hashlib.sha256(session.encode()).hexdigest()[:16],
        "event": event,
        "mode": cfg.mode,
        "diagnostic": safe_diag,
    }
    line = (json.dumps(row, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
    try:
        with file_lock(folder / ".lock", timeout=LOCK_SECONDS):
            dfd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                dir_info = os.fstat(dfd)
                if dir_info.st_uid != os.geteuid() or dir_info.st_mode & 0o022:
                    return "state-unavailable"
                fd = os.open(
                    SOAK_LOG,
                    os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                    0o600,
                    dir_fd=dfd,
                )
                try:
                    info = os.fstat(fd)
                    if (
                        not stat.S_ISREG(info.st_mode)
                        or info.st_uid != os.geteuid()
                        or info.st_nlink != 1
                        or info.st_mode & 0o022
                    ):
                        return "state-unavailable"
                    if info.st_size + len(line) > MAX_SOAK_BYTES:
                        return "soak-full"
                    view = memoryview(line)
                    while view:
                        written = os.write(fd, view)
                        if written <= 0:
                            return "state-unavailable"
                        view = view[written:]
                finally:
                    os.close(fd)
            finally:
                os.close(dfd)
    except (OSError, TimeoutError, ValueError, PermissionError):
        return "state-unavailable"
    return ""


def _session_ok(session: str) -> bool:
    return bool(session.strip()) and len(session) <= MAX_SESSION_CHARS and all(32 <= ord(c) < 127 for c in session)


def _path(folder: Path, session: str) -> Path:
    return folder / (hashlib.sha256(session.encode()).hexdigest()[:32] + ".json")


def _fresh() -> dict[str, Any]:
    return {"v": SCHEMA, "outcomes": [], "streak": 0, "tripped": False}


class CorruptState(ValueError):
    pass


def _parse(raw: bytes) -> dict[str, Any]:
    try:
        data = loads(raw, MAX_STATE_BYTES)
    except (ValueError, UnicodeDecodeError) as exc:
        raise CorruptState("unreadable") from exc
    if not isinstance(data, dict) or set(data) != {"v", "outcomes", "streak", "tripped"}:
        raise CorruptState("shape")
    outcomes, streak = data["outcomes"], data["streak"]
    if (
        type(data["v"]) is not int  # exact int: JSON true and 1.0 compare equal to 1 but are not a version
        or data["v"] != SCHEMA
        or not isinstance(outcomes, list)
        or len(outcomes) > WINDOW_RANGE[1]
        or any(type(x) is not int or x not in (0, 1) for x in outcomes)
        or type(streak) is not int
        or streak < 0
        or type(data["tripped"]) is not bool
    ):
        raise CorruptState("values")
    return data


def _load(path: Path) -> dict[str, Any]:
    """The state, a fresh one when the file is absent; CorruptState when it is present and not trustworthy."""
    try:
        raw = bounded_read(path, MAX_STATE_BYTES)
    except FileNotFoundError:
        return _fresh()
    except ValueError as exc:  # too large
        raise CorruptState("size") from exc
    except OSError as exc:
        # A symlink (ELOOP) or a non-regular file is not what we wrote: corrupt. Anything else is environmental.
        if getattr(exc, "errno", None) in (40, 22):  # ELOOP, EINVAL
            raise CorruptState("type") from exc
        raise
    return _parse(raw)


def _is_tripped(path: Path) -> bool:
    """True for a tripped or untrustworthy file. Pruning keeps both: dropping one would end a trip with no reset."""
    try:
        return bool(_load(path)["tripped"])
    except CorruptState:
        return True
    except OSError:
        return True


def _state_files(folder: Path) -> list[tuple[float, Path]]:
    entries: list[tuple[float, Path]] = []
    for item in folder.glob("*.json"):
        try:
            entries.append((item.lstat().st_mtime, item))
        except OSError:
            continue
    entries.sort(key=lambda e: e[0])
    return entries


def _prune(folder: Path, now: float, keep: Path) -> None:
    """Drop stale untripped files, then the oldest untripped ones above the cap. The cap counts untripped files only.
    A tripped, corrupt or unreadable file is never dropped (it stays until a human message resets it, bounded by
    MAX_TRIPPED), and neither is `keep`, the file of the session being recorded."""
    entries = [e for e in _state_files(folder) if e[1] != keep and not _is_tripped(e[1])]
    untripped = len(entries) + 1  # plus `keep`, which is untripped or is not ours to judge here
    for mtime, item in entries:
        if now - mtime <= MAX_AGE_SECONDS and untripped <= MAX_FILES:
            break
        try:
            item.unlink()
            untripped -= 1
        except OSError:
            continue


def _tripped_count(folder: Path) -> int:
    files = _state_files(folder)
    if len(files) < MAX_TRIPPED:
        return len(files)  # cannot reach the ceiling: no need to read them
    return sum(1 for _, item in files if _is_tripped(item))


def _quarantine(folder: Path, path: Path) -> None:
    """Set aside whatever is at `path` (a directory, symlink, FIFO or odd file) under a `.q-` name in the same
    folder: one rename, never followed, never a recursive delete. Older quarantined objects beyond MAX_QUARANTINE are
    removed only when they are plain files, symlinks or FIFOs we own, or empty directories; others stay."""
    target = folder / f".q-{time.time_ns()}-{os.getpid()}"
    os.rename(path, target)
    old = sorted(folder.glob(".q-*"), key=lambda p: p.name)
    for item in old[: max(0, len(old) - MAX_QUARANTINE)]:
        try:
            info = item.lstat()
            if info.st_uid != os.geteuid():
                continue
            if stat.S_ISDIR(info.st_mode):
                item.rmdir()
            else:
                item.unlink()
        except OSError:
            continue


def _save(path: Path, state: dict[str, Any]) -> None:
    write_text(path, json.dumps(state, separators=(",", ":")))


def record(folder: Path, session: str, decision: str, cfg: Config, now: float, own: bool = False) -> str:
    """Add one guard decision (allow, warn, deny or error) to the session. Returns "" or a diagnostic, never raises.

    `own=True` marks the breaker's own refusal: it is not counted, so the breaker cannot feed itself.
    """
    if not _session_ok(session):
        return "session-invalid"
    if own:
        return ""
    if decision not in DECISIONS:
        return "decision-unknown"  # a typo or a new outcome must not silently end a streak
    kind = DENY if decision == "deny" else SKIP if decision == "error" else PASS
    if kind == SKIP:
        return ""
    path = _path(folder, session)
    try:
        with file_lock(folder / ".lock", timeout=LOCK_SECONDS):
            if not path.exists() and not path.is_symlink() and _tripped_count(folder) >= MAX_TRIPPED:
                return "state-capacity"  # a tripped state is never evicted: new sessions go without the breaker
            try:
                state = _load(path)
            except CorruptState:
                state = _fresh()
                state["tripped"] = True  # stays safe: a human message is what clears it
            outcomes = (state["outcomes"] + [1 if kind == DENY else 0])[-cfg.window :]
            streak = state["streak"] + 1 if kind == DENY else 0
            state.update(
                outcomes=outcomes,
                streak=streak,
                tripped=state["tripped"] or streak >= cfg.streak or sum(outcomes) >= cfg.window_denials,
            )
            _save(path, state)
            _prune(folder, now, path)
    except (OSError, TimeoutError, ValueError, PermissionError):
        return "state-unavailable"
    return ""


def trip_fail_closed(folder: Path, session: str) -> bool:
    """Atomically mark a session tripped without waiting on a contended lock (fail-closed fallback in enforce mode).

    Returns True when the session is confirmed tripped or already fails closed (e.g. symlinked state); False on I/O
    failure. Never raises.
    """
    if not _session_ok(session):
        return False
    path = _path(folder, session)
    try:
        if path.is_symlink():
            return True  # already fails closed as state-corrupt
        if not path.exists() and _tripped_count(folder) >= MAX_TRIPPED:
            return False  # preserve MAX_TRIPPED disk cap
        state = _fresh()
        state["tripped"] = True
        _save(path, state)
    except (OSError, ValueError, PermissionError):
        return False
    return True


def check(folder: Path, session: str, cfg: Config, now: float) -> Verdict:
    """Whether the next tool call is refused. Never raises."""
    if not _session_ok(session):
        return Verdict(False, False, diagnostic="session-invalid")
    try:
        if folder.exists() and not trusted_dir(folder):
            return Verdict(False, False, diagnostic="state-unavailable")
        if folder.exists() and not os.access(folder, os.W_OK | os.X_OK):
            return Verdict(False, False, diagnostic="state-unavailable")  # a reset could not clear a trip here
        state = _load(_path(folder, session))
    except CorruptState:
        return Verdict(True, cfg.mode == "enforce", TRIP_MESSAGE, "state-corrupt")
    except (OSError, ValueError):
        return Verdict(False, False, diagnostic="state-unavailable")
    if state["tripped"]:
        return Verdict(True, cfg.mode == "enforce", TRIP_MESSAGE)
    return Verdict(False, False)


def reset(folder: Path, session: str) -> str:
    """A human message: clear this session's state. A session with no state file stays without one; an existing file
    (tripped, corrupt or clean) or a non-regular object is replaced by a fresh state. Returns "" or a diagnostic."""
    if not _session_ok(session):
        return "session-invalid"
    if not folder.exists():
        return ""  # nothing was ever recorded: clean already, and a message must not create state
    try:
        with file_lock(folder / ".lock", timeout=LOCK_SECONDS):
            path = _path(folder, session)
            try:
                info = path.lstat()
            except FileNotFoundError:
                return ""  # a missing file already means clean; writing one per session would fill the disk
            if not stat.S_ISREG(info.st_mode):
                _quarantine(folder, path)
            _save(path, _fresh())
            _prune(folder, time.time(), path)
    except (OSError, TimeoutError, ValueError):
        return "state-unavailable"
    return ""


@dataclass(frozen=True)
class Replay:
    decisions: int
    streak_trips: int
    window_trips: int
    unknown: int = 0  # rows whose decision is a string outside DECISIONS: reported and skipped, never counted


def replay(rows: list[object], cfg: Config) -> Replay:
    """Count trip episodes a log would have caused, as one session, with no human reset. Counts only: it reads the
    `decision` field and nothing else, and skips rows it cannot read. Used to measure a log before wiring."""
    outcomes: list[int] = []
    streak = 0
    seen = streak_trips = window_trips = unknown = 0
    in_streak = in_window = False
    for row in rows:
        decision = row.get("decision") if isinstance(row, dict) else None
        if not isinstance(decision, str):
            continue
        if decision not in DECISIONS:
            unknown += 1
            continue
        seen += 1
        if decision == "error":
            continue
        outcomes = ([*outcomes, 1 if decision == "deny" else 0])[-cfg.window :]
        streak = streak + 1 if decision == "deny" else 0
        if streak >= cfg.streak:
            streak_trips += not in_streak
            in_streak = True
        else:
            in_streak = False
        if sum(outcomes) >= cfg.window_denials:
            window_trips += not in_window
            in_window = True
        else:
            in_window = False
    return Replay(seen, streak_trips, window_trips, unknown)


__all__ = [
    "MAX_SOAK_BYTES",
    "SOAK_LOG",
    "TRIP_MESSAGE",
    "Config",
    "Replay",
    "Verdict",
    "check",
    "explicit_mode",
    "log_soak",
    "parse_config",
    "record",
    "replay",
    "reset",
    "state_folder",
    "trip_fail_closed",
]
