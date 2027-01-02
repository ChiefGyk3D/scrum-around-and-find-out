# SPDX-License-Identifier: Apache-2.0
"""Safe file traversal, bounded JSONL reading, and sanitization helpers for spend burn (#1280)."""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import stat
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO

from safo import denialbreaker
from safo.agy_fs import (
    DEFAULT_MAX_DEPTH,
    DEFAULT_MAX_ENTRIES_PER_DIR,
    DEFAULT_MAX_FILES,
    AgyBoundError,
    AgyTranscriptConfig,
    ClockCheck,
    SkipSink,
    before_week,
    open_regular_from_fd,
    open_root_nofollow,
    walk_antigravity_fd,
    week_key,
)
from safo.bounded import MAX_BYTES, NotRegularFileError, loads
from safo.errors import ConfigError

CHARS_PER_TOKEN = 3.5
MAX_FILES = DEFAULT_MAX_FILES
MAX_ENTRIES_PER_DIR = DEFAULT_MAX_ENTRIES_PER_DIR
MAX_DEPTH = DEFAULT_MAX_DEPTH
MAX_FILE_BYTES = 512 * 1024 * 1024
MAX_LINE_BYTES = MAX_BYTES
MAX_SOAK_LOG_BYTES = 4 * 1024 * 1024
MAX_SOAK_LOG_LINES = 100_000
MAX_TOOL_BUCKETS = 200
MAX_MCP_BUCKETS = 100
MAX_CALL_MAP_PER_FILE = 10_000
MAX_EVENTS_PER_FILE = 100_000
MAX_COUNT = 10**15

TOOL_NAME_RE = re.compile(r"^[a-zA-Z0-9._:-]{1,64}$")
STAMP_SHAPE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T")
REASONING_KEYS: tuple[str, ...] = ("reasoning_output_tokens", "reasoning_tokens", "thinking_tokens")
PROVIDERS: tuple[str, ...] = ("codex", "antigravity", "claude")


class BurnBoundError(ConfigError):
    """A resource cap was reached while scanning burn telemetry."""


@dataclass
class BurnSkips:
    """Internal skip counters so burn scans do not double-count into spend.py skips."""

    malformed: int = 0
    oversize: int = 0
    refused: int = 0
    stale: int = 0


@dataclass
class ProviderReasoning:
    records_with_field: int = 0
    reasoning_tokens: int = 0
    output_tokens: int = 0


@dataclass
class PayloadBucket:
    calls: int = 0
    payload_bytes: int = 0
    measured_payloads: int = 0
    unmeasured_payloads: int = 0
    errors: int = 0


@dataclass
class BurnSummary:
    reasoning: dict[str, ProviderReasoning] = field(default_factory=lambda: {p: ProviderReasoning() for p in PROVIDERS})
    tool_buckets: dict[str, PayloadBucket] = field(default_factory=dict)
    mcp_buckets: dict[str, PayloadBucket] = field(default_factory=dict)
    transcript_tool_rows: int = 0
    tool_errors: int = 0
    tool_error_retries: int = 0
    retry_burn_tokens: int = 0
    retry_token_records: int = 0
    retry_burn_estimated_tokens: int = 0
    retry_measured_payloads: int = 0
    retry_unmeasured_payloads: int = 0
    guard_log_found: bool = False
    guard_decisions: int = 0
    guard_denials: int = 0
    guard_warnings: int = 0
    guard_breaker_rules: int = 0
    breaker_streak_bursts: int = 0
    breaker_window_bursts: int = 0
    breaker_mode: str = denialbreaker.DEFAULT_MODE
    soak_log_found: bool = False
    soak_would_trip: int = 0
    soak_state_corrupt: int = 0
    skips: BurnSkips = field(default_factory=BurnSkips)


def strict_count(value: Any) -> int:
    """Strict non-negative bounded integer; rejects bool, float, negative, and overflow."""
    if type(value) is not int or value < 0 or value > MAX_COUNT:
        raise ValueError("expected bounded non-negative integer")
    return value


def sanitize_name(raw: Any) -> str:
    """Allow only bounded ASCII tool/MCP names without workflow-command '::'; else 'other'."""
    if type(raw) is not str or "::" in raw or not TOOL_NAME_RE.fullmatch(raw):
        return "other"
    return raw


def extract_mcp_server(raw_tool: Any, explicit_server: Any = None) -> str | None:
    """Extract a sanitized MCP server name from an explicit field or tool prefix."""
    if type(explicit_server) is str and explicit_server:
        return sanitize_name(explicit_server)
    if type(raw_tool) is not str:
        return None
    for sep in ("__", ":"):
        prefix = f"mcp{sep}"
        if raw_tool.startswith(prefix):
            parts = raw_tool.split(sep)
            if len(parts) >= 3 and parts[1]:
                return sanitize_name(parts[1])
    return None


def payload_bytes_of(obj: Any) -> int | None:
    """Compute UTF-8 byte length of a payload object, or None when absent/unmeasurable."""
    if obj is None:
        return None
    if type(obj) is str:
        return len(obj.encode("utf-8", "replace"))
    if type(obj) in (bool, int, float):
        return len(str(obj))
    if isinstance(obj, dict | list):
        return len(json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8", "replace"))
    return None


def utc_day(stamp: Any) -> dt.date | None:
    if type(stamp) is not str or len(stamp) > 40 or not STAMP_SHAPE.match(stamp):
        return None
    try:
        moment = dt.datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        return moment.date() if moment.tzinfo is None else moment.astimezone(dt.UTC).date()
    except (ValueError, OverflowError):
        return None


def local_day(stamp: Any) -> dt.date | None:
    if type(stamp) is not str or len(stamp) > 40 or not STAMP_SHAPE.match(stamp):
        return None
    try:
        return dt.date.fromisoformat(stamp[:10])
    except ValueError:
        return None


def in_week(week: str, day: dt.date | None) -> bool:
    return day is not None and (week == "all" or week_key(day) == week)


def open_regular_nofollow(path: Path) -> tuple[BinaryIO, int]:
    """Open a regular file read-only by traversing every parent component with O_NOFOLLOW."""
    resolved = path if path.is_absolute() else Path.cwd() / path
    if not resolved.name or resolved.name in (".", ".."):
        raise NotRegularFileError(0, "not a regular file")
    parent_fd = open_root_nofollow(resolved.parent)
    try:
        return open_regular_from_fd(parent_fd, (resolved.name,))
    finally:
        os.close(parent_fd)


def iter_jsonl_rows(
    handle: BinaryIO,
    max_file_bytes: int,
    max_line_bytes: int,
    skips: SkipSink,
    clock: ClockCheck,
    max_lines: int | None = None,
) -> Iterator[dict[str, Any]]:
    total = seen = 0
    while True:
        clock.check()
        line = handle.readline(max_line_bytes + 1)
        if not line:
            return
        total += len(line)
        if total > max_file_bytes:
            raise BurnBoundError("spend-burn: a file grew past the size cap while read; nothing was reported")
        if len(line) > max_line_bytes:
            if not line.endswith(b"\n"):
                while True:
                    clock.check()
                    rest = handle.readline(max_line_bytes)
                    total += len(rest)
                    if total > max_file_bytes:
                        raise BurnBoundError(
                            "spend-burn: a file grew past the size cap while read; nothing was reported"
                        )
                    if not rest or rest.endswith(b"\n"):
                        break
            skips.oversize += 1
            continue
        if not line.strip():
            continue
        seen += 1
        if max_lines is not None and seen > max_lines:
            raise BurnBoundError("spend-burn: a log file has more lines than the cap; nothing was reported")
        try:
            row = loads(line, limit=max_line_bytes)
        except (ValueError, UnicodeError, RecursionError):
            skips.malformed += 1
            continue
        if not isinstance(row, dict):
            skips.malformed += 1
            continue
        yield row


def _walk_jsonl_fd(root_fd: int, skips: SkipSink, clock: ClockCheck) -> list[tuple[tuple[str, ...], float]]:
    found: list[tuple[tuple[str, ...], float]] = []

    def _descend(dir_fd: int, rel_parts: tuple[str, ...], depth: int) -> None:
        clock.check()
        try:
            raw_entries: list[os.DirEntry[str]] = []
            with os.scandir(dir_fd) as it:
                for idx, item in enumerate(it, 1):
                    if idx > MAX_ENTRIES_PER_DIR:
                        raise BurnBoundError(f"spend-burn: folder exceeds {MAX_ENTRIES_PER_DIR} entries")
                    raw_entries.append(item)
            entries = sorted(raw_entries, key=lambda e: e.name)
        except OSError:
            skips.refused += 1
            return
        subdirs: list[str] = []
        for entry in entries:
            try:
                if entry.is_symlink():
                    skips.refused += 1
                    continue
                info = entry.stat(follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    if depth + 1 > MAX_DEPTH:
                        raise BurnBoundError(f"spend-burn: folders nest deeper than {MAX_DEPTH} levels")
                    subdirs.append(entry.name)
                elif stat.S_ISREG(info.st_mode):
                    if entry.name.endswith(".jsonl"):
                        found.append(((*rel_parts, entry.name), info.st_mtime))
                        if len(found) > MAX_FILES:
                            raise BurnBoundError(f"spend-burn: more than {MAX_FILES} transcript files")
                else:
                    skips.refused += 1
            except OSError:
                skips.refused += 1
        for name in subdirs:
            try:
                child_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
            except OSError:
                skips.refused += 1
                continue
            try:
                if stat.S_ISDIR(os.fstat(child_fd).st_mode):
                    _descend(child_fd, (*rel_parts, name), depth + 1)
                else:
                    skips.refused += 1
            finally:
                os.close(child_fd)

    _descend(root_fd, (), 0)
    return sorted(found, key=lambda item: item[0])


def iter_opened_jsonl(
    root: Path, week: str, skips: SkipSink, clock: ClockCheck, *, antigravity: bool = False
) -> Iterator[tuple[BinaryIO, float]]:
    """Yield (open regular file handle, mtime) under root using descriptor-relative O_NOFOLLOW."""
    root_fd = open_root_nofollow(root)
    try:
        if antigravity:
            cfg = AgyTranscriptConfig(
                max_files=MAX_FILES,
                max_entries_per_dir=MAX_ENTRIES_PER_DIR,
                max_depth=MAX_DEPTH,
                max_file_bytes=MAX_FILE_BYTES,
                max_line_bytes=MAX_LINE_BYTES,
            )
            try:
                pairs = [(e.rel_parts, e.mtime) for e in walk_antigravity_fd(root_fd, cfg, skips, clock)]
            except AgyBoundError as exc:
                raise BurnBoundError(str(exc)) from None
        else:
            pairs = _walk_jsonl_fd(root_fd, skips, clock)
        for rel_parts, mtime in pairs:
            if before_week(week, mtime):
                skips.stale += 1
                continue
            try:
                handle, size = open_regular_from_fd(root_fd, rel_parts)
            except OSError:
                skips.refused += 1
                continue
            if size > MAX_FILE_BYTES:
                handle.close()
                raise BurnBoundError("spend-burn: a transcript file exceeds the size cap")
            yield handle, mtime
    finally:
        os.close(root_fd)
