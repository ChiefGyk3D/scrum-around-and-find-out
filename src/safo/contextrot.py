# SPDX-License-Identifier: Apache-2.0
"""Local SessionStart and Stop measurements. No transcript text crosses the observation boundary."""

from __future__ import annotations

import fcntl
import hashlib
import os
import re
import stat
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field, fields, replace
from typing import Any

from safo import idlecheck
from safo.agy_transcript import TOKEN_ROW_TYPES, extract_contextrot_usage
from safo.bounded import loads
from safo.context import LocalContext
from safo.guardlog import state_dir
from safo.stophook import MAX_LINE_BYTES, Snapshot, is_real_prompt

BUDGET = 2.0
STATE_LIMIT = 4096
DEGRADED = "SAFO context monitor degraded. Session evidence is incomplete."
HANDOFF = ("issue", "completed", "remaining", "decisions", "verification", "next_action")


@dataclass(frozen=True)
class Thresholds:
    """Override individual limits with SAFO_CONTEXT_<FIELD> in the hook environment.

    Set SAFO_CONTEXT_WINDOW to the known token capacity. Without it, skip only the percentage check.
    """

    tokens: int = 120_000
    percent: int = 70
    window: int | None = None
    turns: int = 120
    transcript_bytes: int = 10_485_760
    compactions: int = 2
    minutes: int = 240
    debounce: int = 20

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> Thresholds:
        values = {}
        for item in fields(cls):
            raw = env.get("SAFO_CONTEXT_" + item.name.upper())
            if raw is not None:
                if not re.fullmatch("[1-9][0-9]{0,8}", raw) or (item.name == "percent" and int(raw) > 100):
                    raise ValueError("invalid context threshold")
                values[item.name] = int(raw)
        return cls(**values)


DEFAULTS = Thresholds()


@dataclass(frozen=True)
class Observation:
    turns: int
    context_tokens: int | None
    degraded: bool = False
    # Durable evidence loss (lost prefix, skipped oversized/malformed/mismatched row). Never cleared by a clean Stop.
    incomplete: bool = field(default=False, compare=False)
    transcript_bytes: int = 0


def _counter(value: Any) -> int:
    if type(value) is not int or not 0 <= value < 2**64:
        raise ValueError("invalid counter")
    return value


def observe_session(
    snapshot: Snapshot, since: int = 0, *, compact_offset: int = 0, session_id: str | None = None
) -> Observation:
    """Count new human rows by byte position. For streamed usage retain the greatest output per ID."""
    deadline = time.monotonic() + BUDGET
    turns = 0
    usage: dict[str, tuple[int, int]] = {}
    agy_aliases: tuple[dict[str, str], dict[int, str]] = ({}, {})
    position = snapshot.start
    # Any lost prefix (start beyond the cursor, including a first snapshot at 0) is incomplete evidence.
    incomplete = since < position
    degraded = bool(snapshot.lines[-1]) or len(snapshot.lines) < 2 or incomplete
    for raw in snapshot.lines[:-1]:
        if time.monotonic() >= deadline:
            raise TimeoutError
        offset = position
        position += len(raw) + 1
        if offset < compact_offset or not raw.strip():
            continue
        if len(raw) > MAX_LINE_BYTES:
            degraded = incomplete = True
            continue
        try:
            row = loads(raw)
        except ValueError:
            degraded = incomplete = True
            continue
        if not isinstance(row, dict):
            degraded = incomplete = True
            continue
        if any(row.get(key) for key in ("isSidechain", "isMeta", "isSynthetic", "isCompactSummary", "synthetic")):
            continue
        if session_id and row.get("sessionId", session_id) != session_id:
            degraded = incomplete = True
            continue
        row_type = row.get("type")
        if row_type is not None and not isinstance(row_type, str):
            degraded = incomplete = True
            continue
        if row_type == "USER_INPUT":
            if offset >= since:
                turns += 1
            continue
        if isinstance(row_type, str) and row_type in TOKEN_ROW_TYPES:
            try:
                extracted = extract_contextrot_usage(row, aliases=agy_aliases, usage=usage)
            except ValueError:
                degraded = incomplete = True
                continue
            if extracted is not None:
                agy_ident, agy_out, agy_tokens = extracted
                if agy_ident not in usage or agy_out > usage[agy_ident][0]:
                    usage.pop(agy_ident, None)
                    usage[agy_ident] = agy_out, agy_tokens
                elif agy_out == usage[agy_ident][0]:
                    usage[agy_ident] = agy_out, max(usage[agy_ident][1], agy_tokens)
            continue
        msg = row.get("message")
        if (
            not isinstance(msg, dict)
            or msg.get("model") == "<synthetic>"
            or msg.get("isMeta")
            or msg.get("isSynthetic")
        ):
            continue
        if offset >= since and is_real_prompt(row) and msg.get("role", "user") == "user":
            turns += 1
        if row.get("type") != "assistant" or msg.get("role", "assistant") != "assistant" or "usage" not in msg:
            continue
        ident, counts = msg.get("id"), msg["usage"]
        if not isinstance(ident, str) or not ident or not isinstance(counts, dict):
            degraded = incomplete = True
            continue
        try:
            tokens = _counter(counts.get("input_tokens"))
            tokens += _counter(counts.get("cache_read_input_tokens", 0))
            tokens += _counter(counts.get("cache_creation_input_tokens", 0))
            output = _counter(counts.get("output_tokens", 0))
        except ValueError:
            degraded = incomplete = True
            continue
        if ident not in usage or output > usage[ident][0]:
            usage.pop(ident, None)
            usage[ident] = output, tokens
        elif output == usage[ident][0]:
            usage[ident] = output, max(usage[ident][1], tokens)
    latest = next(reversed(usage.values()))[1] if usage else None
    transcript_bytes = max(0, snapshot.size - compact_offset)
    return Observation(turns, latest, degraded, incomplete, transcript_bytes)


def evaluate_pressure(
    observation: Observation,
    compactions: int,
    elapsed_minutes: int,
    *,
    context_window: int | None = None,
    limits: Thresholds = DEFAULTS,
) -> dict[str, Any] | None:
    """Only a trusted adapter can supply a window. Never derive one from a model name or quota."""
    reasons = []
    score = 0
    tokens = observation.context_tokens
    if tokens is not None:
        if tokens >= limits.tokens:
            reasons.append(f"{tokens:,} context tokens")
            score = 3
        if (
            type(context_window) is int
            and context_window >= tokens > 0
            and tokens * 100 >= limits.percent * context_window
        ):
            reasons.append(f"{tokens * 100 // context_window}% of context used")
            score = 3
    if observation.transcript_bytes >= limits.transcript_bytes:
        reasons.append(f"{observation.transcript_bytes:,} transcript bytes")
        score = max(score, 3)
    if observation.turns >= limits.turns:
        reasons.append(f"{observation.turns} turns since session start or compaction")
        score += 2
    if compactions >= limits.compactions:
        reasons.append(f"{compactions} compactions")
        score += 2
    if elapsed_minutes >= limits.minutes:
        reasons.append(f"{elapsed_minutes} minutes elapsed")
        score += 1
    if score < 3:
        return None
    return {
        "state": "recommend-handoff",
        "reasons": reasons,
        "compactions": compactions,
        "elapsed_minutes": elapsed_minutes,
        "context_tokens": tokens,
        "transcript_bytes": observation.transcript_bytes,
        "handoff_fields": list(HANDOFF),
    }


def format_handoff(recommendation: Mapping[str, Any]) -> str:
    reasons = ", ".join(recommendation["reasons"])
    return f"Consider a fresh session ({reasons}). Prepare a structured handoff with {', '.join(HANDOFF)}."


@dataclass(frozen=True)
class _Cursor:
    dev: int = 0
    ino: int = 0
    offset: int = 0
    compact_offset: int = 0
    compact_marker: int | None = None


@dataclass
class _State:
    session_id: str
    start_ts: int
    compactions: int = 0
    turns: int = 0
    total_turns: int = 0
    last_warning: int | None = None
    last_observation: _Cursor = _Cursor()
    degraded: bool = False


def _load(directory: int, name: str, session: str, now: int) -> _State | None:
    try:
        fd = idlecheck.safe_open(name, os.O_RDONLY, max_size=STATE_LIMIT, dir_fd=directory)
    except FileNotFoundError:
        return None
    try:
        if stat.S_IMODE(os.fstat(fd).st_mode) != 0o600:
            raise ValueError("unsafe state permissions")
        data = loads(os.read(fd, STATE_LIMIT + 1), STATE_LIMIT)
    finally:
        os.close(fd)
    if isinstance(data, dict):
        data.setdefault("degraded", False)  # state written before this field existed
    if not isinstance(data, dict) or set(data) != {f.name for f in fields(_State)} or data["session_id"] != session:
        raise ValueError("invalid state")
    if type(data["degraded"]) is not bool:
        raise ValueError("invalid degraded flag")
    cursor = data["last_observation"]
    if not isinstance(cursor, dict) or set(cursor) != {f.name for f in fields(_Cursor)}:
        raise ValueError("invalid cursor")
    for key, value in cursor.items():
        if key != "compact_marker" or value is not None:
            _counter(value)
    data["last_observation"] = _Cursor(**cursor)
    for key in ("start_ts", "turns", "total_turns", "compactions", "last_warning"):
        if key != "last_warning" or data[key] is not None:
            _counter(data[key])
    state = _State(**data)
    if (
        cursor["compact_offset"] > cursor["offset"]
        or state.start_ts > now
        or max(state.turns, state.last_warning or 0) > state.total_turns
    ):
        raise ValueError("inconsistent state")
    return state


def _transaction(
    ctx: LocalContext,
    session: Any,
    update: Callable[[_State, int, bool], str],
    *,
    create: bool = False,
) -> str:
    if not isinstance(session, str) or not re.fullmatch("[A-Za-z0-9_-]{1,128}", session):
        raise ValueError("invalid session")
    root = state_dir(ctx.env)
    if root is None:
        raise ValueError("missing state directory")
    name = session + ".json"
    now = int(ctx.now.timestamp())

    def work(cancel: threading.Event) -> str:
        directory = idlecheck.private_dir(root / "contextrot")
        if directory is None:
            raise OSError("unsafe directory")
        try:
            if stat.S_IMODE(os.fstat(directory).st_mode) != 0o700:
                raise OSError("nonprivate directory")
            fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
            state = _load(directory, name, session, now)
            if state is None:
                if not create:
                    # Before SessionStart, this session is untracked; evaluate but never write state.
                    return update(_State(session, now), now, False)
                state = _State(session, now)
            result = update(state, now, True)
            idlecheck.write_private((directory, name), asdict(state), cancel)
            return result
        finally:
            os.close(directory)

    ok, message = idlecheck.bounded(work, BUDGET)
    if not ok or not isinstance(message, str):
        raise TimeoutError
    return message


def record_start(ctx: LocalContext, payload: Mapping[str, Any]) -> None:
    def start(state: _State, now: int, tracked: bool) -> str:
        if payload.get("hook_event_name") != "SessionStart" or payload.get("source") != "compact":
            return ""
        checkpoint = state.last_observation
        path = payload.get("transcript_path")
        if isinstance(path, str) and path:
            fd = idlecheck.safe_open(path, os.O_RDONLY)
            try:
                info = os.fstat(fd)
                checkpoint = _Cursor(info.st_dev, info.st_ino, info.st_size)
            finally:
                os.close(fd)
        # Older hosts lack event IDs. Treat repeat deliveries at the same checkpoint as one.
        event = payload.get("event_id")
        marker = checkpoint.offset
        if isinstance(event, str) and event:
            marker = int.from_bytes(hashlib.sha256(event.encode()).digest()[:8])
        if marker != state.last_observation.compact_marker:
            state.last_observation = replace(checkpoint, compact_offset=checkpoint.offset, compact_marker=marker)
            state.compactions += 1
            state.turns = 0
        return ""

    _transaction(ctx, payload.get("session_id"), start, create=payload.get("hook_event_name") == "SessionStart")


def stop_message(ctx: LocalContext, payload: Mapping[str, Any], read: Callable[[], Snapshot]) -> str:
    def stop(state: _State, now: int, tracked: bool) -> str:
        snapshot = read()
        previous = state.last_observation
        complete = snapshot.size - len(snapshot.lines[-1])
        cursor = replace(previous, dev=snapshot.dev, ino=snapshot.ino, offset=complete)
        if previous.ino and (
            (previous.dev, previous.ino) != (snapshot.dev, snapshot.ino) or previous.offset > complete
        ):
            state.last_observation = replace(cursor, compact_offset=complete)
            state.degraded = True
            return DEGRADED
        seen = observe_session(
            snapshot, previous.offset, compact_offset=previous.compact_offset, session_id=state.session_id
        )
        state.last_observation = cursor
        state.turns += seen.turns
        state.total_turns += seen.turns
        state.degraded = state.degraded or seen.incomplete
        limits = Thresholds.from_env(ctx.env)
        recommendation = evaluate_pressure(
            Observation(state.turns, seen.context_tokens, transcript_bytes=seen.transcript_bytes),
            state.compactions,
            (now - state.start_ts) // 60,
            context_window=limits.window,
            limits=limits,
        )
        message = DEGRADED if tracked and (seen.degraded or state.degraded) else ""
        if recommendation and (state.last_warning is None or state.total_turns - state.last_warning >= limits.debounce):
            state.last_warning = state.total_turns
            message = (message + " " + format_handoff(recommendation)).strip()
        return message

    return _transaction(ctx, payload.get("session_id"), stop)
