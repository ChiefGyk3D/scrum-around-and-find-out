# SPDX-License-Identifier: Apache-2.0
"""Read-only, counts-only Antigravity CLI transcript UsageSource adapter (#1282).

Reads bounded Antigravity CLI JSONL transcripts (`transcript_full.jsonl` preferred over
`transcript.jsonl`) via `safo.agy_fs` (`O_NOFOLLOW`, `O_NONBLOCK`, `stat.S_ISREG`) and
`safo.bounded.loads`. Never emits prompt text, file paths, titles, or raw IDs.
"""

from __future__ import annotations

import datetime as dt
import os
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, Protocol

from safo.agy_fs import (
    AgyBoundError as AgyBoundError,
)
from safo.agy_fs import (
    AgyTranscriptConfig as AgyTranscriptConfig,
)
from safo.agy_fs import (
    ClockCheck,
    SkipSink,
    before_week,
    hash_opaque,
    iter_bounded_lines,
    model_family,
    open_regular_from_fd,
    open_root_nofollow,
    parse_moment,
    walk_antigravity_fd,
    week_key,
)
from safo.bounded import count, loads

DEFAULT_BRAIN_REL = Path(".gemini") / "antigravity-cli" / "brain"
BRAIN_ENV = "SAFO_ANTIGRAVITY_BRAIN"

MODEL_FAMILIES: tuple[str, ...] = ("gemini", "claude", "gpt", "other")
ROLES: tuple[str, ...] = ("lead", "subagent")
TOKEN_ROW_TYPES: frozenset[str] = frozenset({"PLANNER_RESPONSE", "CHECKPOINT"})
SUBAGENT_TOOLS: frozenset[str] = frozenset({"invoke_subagent", "swarm"})
HANDOFF_WORDS: tuple[bytes, ...] = (b"handoff", b"hand-off", b"handover")

SENDER_PATTERN = re.compile(r"\bsender=([A-Za-z0-9_-]{4,128})\b")

WEIGHT_INPUT = 1.0
WEIGHT_OUTPUT = 5.0
WEIGHT_CACHE_READ = 0.1
WEIGHT_CACHE_WRITE = 1.25
DEFAULT_CONFIG = AgyTranscriptConfig()


def _weighted(inp: int, out: int, cache_read: int, cache_write: int) -> float:
    return inp * WEIGHT_INPUT + out * WEIGHT_OUTPUT + cache_read * WEIGHT_CACHE_READ + cache_write * WEIGHT_CACHE_WRITE


@dataclass
class AgyTally:
    """Numeric token and turn sums for one role or model bucket."""

    inp: int = 0
    out: int = 0
    cache_read: int = 0
    cache_write: int = 0
    turns: int = 0

    def add(self, vals: tuple[int, int, int, int]) -> None:
        self.inp += vals[0]
        self.out += vals[1]
        self.cache_read += vals[2]
        self.cache_write += vals[3]
        self.turns += 1

    @property
    def weight(self) -> float:
        return _weighted(self.inp, self.out, self.cache_read, self.cache_write)


@dataclass(frozen=True)
class AgyTurn:
    """One deduplicated model step with numeric metrics only."""

    vals: tuple[int, int, int, int]
    day: dt.date | None
    when: dt.datetime | None
    model_family: str
    subagent_invocations: int = 0


@dataclass
class AgySessionResult:
    """Parsed counts-only summary of one Antigravity transcript file."""

    turns: list[AgyTurn] = field(default_factory=list)
    user_turns: int = 0
    user_turn_days: list[dt.date | None] = field(default_factory=list)
    first_day: dt.date | None = None
    start: dt.datetime | None = None
    end: dt.datetime | None = None
    is_subagent: bool = False
    parent_hash: str | None = None
    handoff: bool = False


@dataclass
class AgySection:
    """Aggregated counts-only metrics across Antigravity transcripts for a week."""

    files: int = 0
    lead_files: int = 0
    subagent_files: int = 0
    sessions: int = 0
    input_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    output_tokens: int = 0
    turns: int = 0
    user_turns: int = 0
    subagent_invocations: int = 0
    linked_subagents: int = 0
    distinct_parents: int = 0
    by_role: dict[str, AgyTally] = field(default_factory=lambda: {r: AgyTally() for r in ROLES})
    by_model: dict[str, AgyTally] = field(default_factory=lambda: {m: AgyTally() for m in MODEL_FAMILIES})

    @property
    def weight(self) -> float:
        return _weighted(self.input_tokens, self.output_tokens, self.cache_read_tokens, self.cache_write_tokens)


class UsageSource(Protocol):
    """Portable read-only, counts-only transcript usage source interface."""

    name: str

    def resolve_root(self, home: Path, env: Mapping[str, str], explicit: str = "") -> tuple[Path, bool]: ...

    def scan(self, root: Path, week: str, skips: SkipSink, clock: ClockCheck) -> AgySection: ...


def _extract_tokens(row: Mapping[str, Any]) -> tuple[int, int, int, int]:
    inp = count(row.get("input_tokens", 0))
    out = count(row.get("output_tokens", 0))
    read = count(row.get("cache_read_tokens", row.get("cache_read_input_tokens", 0)))
    write = count(row.get("cache_write_tokens", row.get("cache_creation_input_tokens", 0)))
    return inp, out, read, write


def _count_subagent_calls(row: Mapping[str, Any]) -> int:
    calls = row.get("tool_calls")
    if not isinstance(calls, list):
        return 0
    return sum(
        1 for tc in calls if isinstance(tc, dict) and isinstance(tc.get("name"), str) and tc["name"] in SUBAGENT_TOOLS
    )


def _merge_turn(prev: AgyTurn, turn: AgyTurn) -> AgyTurn:
    pv, nv = prev.vals, turn.vals
    if nv[1] < pv[1] or (nv[1] == pv[1] and nv[0] + nv[2] + nv[3] < pv[0] + pv[2] + pv[3]):
        return prev
    fam = turn.model_family if turn.model_family != "other" else prev.model_family
    return AgyTurn(
        nv, turn.day or prev.day, turn.when or prev.when, fam, max(turn.subagent_invocations, prev.subagent_invocations)
    )


def _read_agy_handle(
    handle: BinaryIO, size: int, config: AgyTranscriptConfig, skips: SkipSink, clock: ClockCheck
) -> AgySessionResult:
    if size > config.max_file_bytes:
        raise AgyBoundError("antigravity: a transcript is larger than the size cap; nothing was reported")
    result = AgySessionResult()
    best: dict[str, tuple[int, AgyTurn]] = {}
    resp_to_key: dict[str, str] = {}
    step_to_key: dict[int, str] = {}
    seen_user_steps: dict[int, int] = {}
    next_key_id = 0
    seen_user = False
    explicit_subagent = False

    for line in iter_bounded_lines(handle, config, skips, clock):
        try:
            row = loads(line, limit=config.max_line_bytes)
        except (ValueError, UnicodeError, RecursionError):
            skips.malformed += 1
            continue
        if not isinstance(row, dict):
            skips.malformed += 1
            continue

        row_type = row.get("type")
        if row_type is not None and not isinstance(row_type, str):
            skips.malformed += 1
            continue
        if row.get("is_subagent") is True or row.get("role") == "subagent":
            explicit_subagent = True
        parent_id = row.get("parent_conversation_id")
        if isinstance(parent_id, str) and parent_id:
            hashed = hash_opaque(parent_id)
            if hashed is None:
                skips.malformed += 1
                continue
            result.parent_hash = hashed
            explicit_subagent = True

        if row_type == "USER_INPUT":
            when_u = parse_moment(row.get("created_at") or row.get("timestamp"))
            day_u = when_u.date() if when_u is not None else None
            step_u = row.get("step_index")
            valid_u = step_u if type(step_u) is int and 0 <= step_u < 2**64 else None
            if valid_u is not None and valid_u in seen_user_steps:
                uidx = seen_user_steps[valid_u]
                if result.user_turn_days[uidx] is None and day_u is not None:
                    result.user_turn_days[uidx] = day_u
            else:
                if len(result.user_turn_days) >= config.max_turns_per_file:
                    raise AgyBoundError(
                        f"antigravity: a transcript exceeds {config.max_turns_per_file} turns; nothing was reported"
                    )
                if valid_u is not None:
                    seen_user_steps[valid_u] = len(result.user_turn_days)
                result.user_turn_days.append(day_u)
            if not seen_user:
                seen_user = True
                result.handoff = any(word in line.lower() for word in HANDOFF_WORDS)
            continue

        if row_type == "SYSTEM_MESSAGE":
            content = row.get("content")
            if isinstance(content, str) and "[Message]" in content:
                matched = SENDER_PATTERN.search(content)
                if matched:
                    result.parent_hash = hash_opaque(matched.group(1))
                    explicit_subagent = True
            continue

        has_token_key = any(k in row for k in ("input_tokens", "output_tokens", "cache_read_tokens"))
        if row_type not in TOKEN_ROW_TYPES and not has_token_key:
            continue

        try:
            vals = _extract_tokens(row)
        except ValueError:
            skips.malformed += 1
            continue

        when = parse_moment(row.get("created_at") or row.get("timestamp"))
        day = when.date() if when is not None else None
        if when is not None:
            result.start = when if result.start is None or when < result.start else result.start
            result.end = when if result.end is None or when > result.end else result.end
        if result.first_day is None and day is not None:
            result.first_day = day

        resp_id = row.get("response_id") or row.get("message_id")
        valid_resp = resp_id if isinstance(resp_id, str) and resp_id else None
        step_raw = row.get("step_index")
        valid_step = step_raw if type(step_raw) is int and 0 <= step_raw < 2**64 else None

        if valid_resp is not None and valid_resp in resp_to_key:
            key = resp_to_key[valid_resp]
            if valid_step is not None and valid_step in step_to_key and step_to_key[valid_step] != key:
                old_key = step_to_key[valid_step]
                if old_key in best:
                    old_order, old_turn = best.pop(old_key)
                    if key in best:
                        best[key] = (min(best[key][0], old_order), _merge_turn(old_turn, best[key][1]))
                    else:
                        best[key] = (old_order, old_turn)
                for rk, rv in resp_to_key.items():
                    if rv == old_key:
                        resp_to_key[rk] = key
                for sk, sv in step_to_key.items():
                    if sv == old_key:
                        step_to_key[sk] = key
        elif valid_step is not None and valid_step in step_to_key:
            key = step_to_key[valid_step]
        else:
            if len(best) >= config.max_turns_per_file:
                raise AgyBoundError(
                    f"antigravity: a transcript exceeds {config.max_turns_per_file} turns; nothing was reported"
                )
            key = f"k:{next_key_id}"
            next_key_id += 1
        if valid_resp is not None and valid_resp not in resp_to_key:
            if len(resp_to_key) >= config.max_turns_per_file:
                raise AgyBoundError(
                    f"antigravity: a transcript exceeds {config.max_turns_per_file} aliases; nothing was reported"
                )
            resp_to_key[valid_resp] = key
        if valid_step is not None and valid_step not in step_to_key:
            if len(step_to_key) >= config.max_turns_per_file:
                raise AgyBoundError(
                    f"antigravity: a transcript exceeds {config.max_turns_per_file} aliases; nothing was reported"
                )
            step_to_key[valid_step] = key

        turn = AgyTurn(vals, day, when, model_family(row.get("model")), _count_subagent_calls(row))
        prev = best.get(key)
        best[key] = (next_key_id, turn) if prev is None else (prev[0], _merge_turn(prev[1], turn))

    result.turns = [t for _, t in sorted(best.values(), key=lambda pair: pair[0])]
    result.user_turns = len(result.user_turn_days)
    result.is_subagent = explicit_subagent or result.user_turns == 0
    return result


def extract_contextrot_usage(
    row: Mapping[str, Any],
    *,
    aliases: tuple[dict[str, str], dict[int, str]] | None = None,
    usage: dict[str, tuple[int, int]] | None = None,
) -> tuple[str, int, int] | None:
    """Extract (dedup_id, output_tokens, context_tokens) from an Antigravity transcript row for contextrot.

    When `aliases` (resp_to_key, step_to_key) is supplied, response_id and step_index are aliased to the
    same canonical key; if `usage` is also supplied, split alias entries are merged cleanly.
    """
    row_type = row.get("type")
    if not isinstance(row_type, str) or row_type not in TOKEN_ROW_TYPES:
        return None
    if not any(k in row for k in ("input_tokens", "output_tokens", "cache_read_tokens")):
        return None
    resp_id = row.get("response_id") or row.get("message_id")
    valid_resp = resp_id if isinstance(resp_id, str) and resp_id else None
    step_raw = row.get("step_index")
    valid_step = step_raw if type(step_raw) is int and 0 <= step_raw < 2**64 else None
    if valid_resp is None and valid_step is None:
        raise ValueError("missing antigravity step identity")
    if aliases is not None:
        resp_to_key, step_to_key = aliases
        if valid_resp is not None and valid_resp in resp_to_key:
            ident = resp_to_key[valid_resp]
            if valid_step is not None and valid_step in step_to_key and step_to_key[valid_step] != ident:
                old_ident = step_to_key[valid_step]
                if usage is not None and old_ident in usage:
                    old_out, old_tok = usage.pop(old_ident)
                    if ident not in usage or old_out > usage[ident][0]:
                        usage[ident] = old_out, old_tok
                    elif old_out == usage[ident][0]:
                        usage[ident] = old_out, max(usage[ident][1], old_tok)
                for rk, rv in resp_to_key.items():
                    if rv == old_ident:
                        resp_to_key[rk] = ident
                for sk, sv in step_to_key.items():
                    if sv == old_ident:
                        step_to_key[sk] = ident
        elif valid_step is not None and valid_step in step_to_key:
            ident = step_to_key[valid_step]
        else:
            ident = f"agy:r:{valid_resp}" if valid_resp is not None else f"agy:s:{valid_step}"
        if valid_resp is not None:
            resp_to_key[valid_resp] = ident
        if valid_step is not None:
            step_to_key[valid_step] = ident
    else:
        ident = f"agy:r:{valid_resp}" if valid_resp is not None else f"agy:s:{valid_step}"
    inp, out, read, write = _extract_tokens(row)
    return ident, out, inp + read + write


class AntigravityUsageSource:
    """Read-only, counts-only Antigravity CLI UsageSource adapter."""

    name = "antigravity"

    def __init__(self, config: AgyTranscriptConfig = DEFAULT_CONFIG) -> None:
        self.config = config

    def resolve_root(self, home: Path, env: Mapping[str, str], explicit: str = "") -> tuple[Path, bool]:
        if explicit:
            return Path(explicit), True
        env_root = env.get(BRAIN_ENV, "").strip()
        if env_root:
            return Path(env_root), True
        return home / DEFAULT_BRAIN_REL, False

    def iter_sessions(
        self, root: Path, week: str, skips: SkipSink, clock: ClockCheck, *, lead_only: bool = False
    ) -> Iterator[tuple[AgySessionResult, float]]:
        root_fd = open_root_nofollow(root)
        try:
            entries = walk_antigravity_fd(root_fd, self.config, skips, clock)
            for entry in entries:
                clock.check()
                if before_week(week, entry.mtime):
                    skips.stale += 1
                    continue
                try:
                    handle, size = open_regular_from_fd(root_fd, entry.rel_parts)
                except OSError:
                    skips.refused += 1
                    continue
                with handle:
                    session = _read_agy_handle(handle, size, self.config, skips, clock)
                if lead_only and session.is_subagent:
                    continue
                yield session, entry.mtime
        finally:
            os.close(root_fd)

    def scan_sessions(
        self, root: Path, week: str, skips: SkipSink, clock: ClockCheck, *, lead_only: bool = False
    ) -> list[tuple[AgySessionResult, float]]:
        out: list[tuple[AgySessionResult, float]] = []
        retained = 0
        for session, mtime in self.iter_sessions(root, week, skips, clock, lead_only=lead_only):
            retained += len(session.turns) + len(session.user_turn_days)
            if retained > self.config.max_total_turns:
                raise AgyBoundError(
                    f"antigravity: retained turns exceed {self.config.max_total_turns}; nothing was reported"
                )
            out.append((session, mtime))
        return out

    def scan(self, root: Path, week: str, skips: SkipSink, clock: ClockCheck) -> AgySection:
        section = AgySection()
        parent_hashes: set[str] = set()
        retained = 0
        for session, mtime in self.iter_sessions(root, week, skips, clock):
            retained += len(session.turns) + len(session.user_turn_days)
            if retained > self.config.max_total_turns:
                raise AgyBoundError(
                    f"antigravity: retained turns exceed {self.config.max_total_turns}; nothing was reported"
                )
            section.files += 1
            if session.is_subagent:
                section.subagent_files += 1
            else:
                section.lead_files += 1
            fallback = session.first_day or dt.datetime.fromtimestamp(mtime, dt.UTC).date()
            in_week_turns = [t for t in session.turns if week == "all" or week_key(t.day or fallback) == week]
            if not in_week_turns:
                continue
            section.sessions += 1
            section.user_turns += sum(
                1 for uday in session.user_turn_days if week == "all" or week_key(uday or fallback) == week
            )
            role = "subagent" if session.is_subagent else "lead"
            if session.is_subagent and session.parent_hash is not None:
                section.linked_subagents += 1
                parent_hashes.add(session.parent_hash)
            for turn in in_week_turns:
                inp, out, read, write = turn.vals
                section.input_tokens += inp
                section.output_tokens += out
                section.cache_read_tokens += read
                section.cache_write_tokens += write
                section.turns += 1
                section.subagent_invocations += turn.subagent_invocations
                section.by_role[role].add(turn.vals)
                section.by_model[turn.model_family].add(turn.vals)
        section.distinct_parents = len(parent_hashes)
        return section


def antigravity_report(section: AgySection) -> dict[str, Any]:
    """Serialize an AgySection into a strictly numeric, privacy-safe JSON structure."""
    by_role = {
        role: {
            "turns": t.turns,
            "input_tokens": t.inp,
            "cache_read_tokens": t.cache_read,
            "output_tokens": t.out,
            "weighted": round(t.weight, 2),
        }
        for role, t in section.by_role.items()
    }
    by_model = {
        fam: {"turns": t.turns, "weighted": round(t.weight, 2)} for fam, t in section.by_model.items() if t.turns
    }
    linkage = {
        "invocations": section.subagent_invocations,
        "linked_subagents": section.linked_subagents,
        "distinct_parents": section.distinct_parents,
    }
    return {
        "note": "counted apart; never added to the Claude or Codex numbers",
        "files": section.files,
        "lead_files": section.lead_files,
        "subagent_files": section.subagent_files,
        "sessions": section.sessions,
        "input_tokens": section.input_tokens,
        "cache_read_tokens": section.cache_read_tokens,
        "cache_write_tokens": section.cache_write_tokens,
        "output_tokens": section.output_tokens,
        "weighted": round(section.weight, 2),
        "turns": section.turns,
        "user_turns": section.user_turns,
        "by_role": by_role,
        "by_model": by_model,
        "subagent_linkage": linkage,
    }
