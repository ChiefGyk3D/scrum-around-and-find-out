# SPDX-License-Identifier: Apache-2.0
"""Safe descriptor-relative filesystem traversal and bounded line reading for Antigravity transcripts."""

from __future__ import annotations

import datetime as dt
import errno
import hashlib
import os
import re
import stat
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Protocol

from safo.bounded import MAX_BYTES, NotRegularFileError
from safo.errors import ConfigError

DEFAULT_FILENAMES: tuple[str, ...] = ("transcript_full.jsonl", "transcript.jsonl")
DEFAULT_SKIP_DIRS: frozenset[str] = frozenset(
    {"scratch", ".user_uploaded", ".tempmediaStorage", ".git", ".venv", "node_modules"}
)
DEFAULT_MAX_FILES = 50_000
DEFAULT_MAX_ENTRIES_PER_DIR = 50_000
DEFAULT_MAX_TURNS_PER_FILE = 100_000
DEFAULT_MAX_TOTAL_TURNS = 1_000_000
DEFAULT_MAX_DEPTH = 8
DEFAULT_MAX_FILE_BYTES = 512 * 1024 * 1024
DEFAULT_MAX_LINE_BYTES = MAX_BYTES  # 1 MiB, aligned with safo.bounded.MAX_BYTES
STAMP_SHAPE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T")


def week_key(day: dt.date) -> str:
    iso = day.isocalendar()
    return f"{iso.year}-W{iso.week:02d}"


def before_week(week: str, mtime: float) -> bool:
    if week == "all":
        return False
    start = dt.date.fromisocalendar(int(week[:4]), int(week[6:]), 1)
    return dt.datetime.fromtimestamp(mtime, dt.UTC).date() < start - dt.timedelta(days=1)


def parse_moment(stamp: Any) -> dt.datetime | None:
    if type(stamp) is not str or len(stamp) > 40 or not STAMP_SHAPE.match(stamp):
        return None
    try:
        moment = dt.datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        return moment.astimezone(dt.UTC) if moment.tzinfo is not None else moment.replace(tzinfo=dt.UTC)
    except (ValueError, OverflowError):
        return None


def model_family(model: Any) -> str:
    if type(model) is not str or not model:
        return "other"
    lowered = model.lower()
    if "gemini" in lowered:
        return "gemini"
    if any(tok in lowered for tok in ("claude", "sonnet", "opus", "haiku")):
        return "claude"
    if "gpt" in lowered:
        return "gpt"
    return "other"


def hash_opaque(raw_id: str) -> str | None:
    try:
        return hashlib.sha256(raw_id.encode("utf-8")).hexdigest()[:16]
    except UnicodeEncodeError:
        return None


class AgyBoundError(ConfigError):
    """A resource cap was reached while scanning Antigravity transcripts."""


class SkipSink(Protocol):
    malformed: int
    oversize: int
    refused: int
    stale: int


class ClockCheck(Protocol):
    def check(self) -> None: ...


@dataclass(frozen=True)
class AgyTranscriptConfig:
    """Configurable bounds and filenames for portable UsageSource reuse."""

    filenames: tuple[str, ...] = DEFAULT_FILENAMES
    skip_dirs: frozenset[str] = DEFAULT_SKIP_DIRS
    max_files: int = DEFAULT_MAX_FILES
    max_entries_per_dir: int = DEFAULT_MAX_ENTRIES_PER_DIR
    max_turns_per_file: int = DEFAULT_MAX_TURNS_PER_FILE
    max_total_turns: int = DEFAULT_MAX_TOTAL_TURNS
    max_depth: int = DEFAULT_MAX_DEPTH
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES


@dataclass(frozen=True)
class FoundTranscript:
    """A discovered regular transcript file relative to the brain root."""

    rel_parts: tuple[str, ...]
    mtime: float


def _open_dir_nofollow(parent_fd: int, name: str) -> int:
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode):
            raise NotRegularFileError(errno.ENOTDIR, "not a directory")
        return fd
    except BaseException:
        os.close(fd)
        raise


def open_root_nofollow(root: Path) -> int:
    """Open the brain root directory by walking every component with O_NOFOLLOW."""
    resolved = root if root.is_absolute() else Path.cwd() / root
    parts = [p for p in resolved.parts if p not in ("", "/")]
    cur_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in parts:
            if part == ".":
                continue
            if part == "..":
                raise NotRegularFileError(errno.EINVAL, "parent traversal not allowed")
            next_fd = _open_dir_nofollow(cur_fd, part)
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def open_regular_from_fd(root_fd: int, rel_parts: tuple[str, ...]) -> tuple[BinaryIO, int]:
    """Traverse every component from an already-opened root_fd with O_NOFOLLOW and open with O_NONBLOCK."""
    cur_fd = root_fd
    owned = False
    try:
        for part in rel_parts[:-1]:
            next_fd = _open_dir_nofollow(cur_fd, part)
            if owned:
                os.close(cur_fd)
            cur_fd = next_fd
            owned = True
        file_fd = os.open(rel_parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=cur_fd)
    finally:
        if owned:
            os.close(cur_fd)
    try:
        info = os.fstat(file_fd)
        if not stat.S_ISREG(info.st_mode):
            raise NotRegularFileError(errno.EINVAL, "not a regular file")
        return os.fdopen(file_fd, "rb"), info.st_size
    except BaseException:
        os.close(file_fd)
        raise


def walk_antigravity_fd(
    root_fd: int,
    config: AgyTranscriptConfig,
    skips: SkipSink,
    clock: ClockCheck,
) -> list[FoundTranscript]:
    """Discover transcript files under an opened root_fd, refusing symlinks and special files."""
    found: list[FoundTranscript] = []
    priority = {name: idx for idx, name in enumerate(config.filenames)}

    def _descend(dir_fd: int, rel_parts: tuple[str, ...], depth: int) -> None:
        clock.check()
        try:
            raw_entries: list[os.DirEntry[str]] = []
            with os.scandir(dir_fd) as it:
                for idx, item in enumerate(it, 1):
                    if idx % 2000 == 0:
                        clock.check()
                    if idx > config.max_entries_per_dir:
                        raise AgyBoundError(
                            f"antigravity: a folder has more than {config.max_entries_per_dir} entries; "
                            "nothing was reported"
                        )
                    raw_entries.append(item)
            entries = sorted(raw_entries, key=lambda e: e.name)
        except OSError:
            skips.refused += 1
            return
        candidates: list[tuple[int, str, float]] = []
        subdirs: list[str] = []
        for entry in entries:
            clock.check()
            try:
                if entry.is_symlink():
                    skips.refused += 1
                    continue
                info = entry.stat(follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    if entry.name in config.skip_dirs:
                        continue
                    if depth + 1 > config.max_depth:
                        raise AgyBoundError(
                            f"antigravity: folders nest deeper than {config.max_depth} levels; nothing was reported"
                        )
                    subdirs.append(entry.name)
                elif stat.S_ISREG(info.st_mode):
                    if entry.name in priority:
                        candidates.append((priority[entry.name], entry.name, info.st_mtime))
                else:
                    skips.refused += 1
            except OSError:
                skips.refused += 1
        if candidates:
            # Prefer transcript_full.jsonl over transcript.jsonl in the same folder to avoid double-counting.
            candidates.sort(key=lambda item: item[0])
            _, chosen_name, chosen_mtime = candidates[0]
            found.append(FoundTranscript((*rel_parts, chosen_name), chosen_mtime))
            if len(found) > config.max_files:
                raise AgyBoundError(f"antigravity: more than {config.max_files} transcript files; nothing was reported")
        for name in subdirs:
            try:
                child_fd = _open_dir_nofollow(dir_fd, name)
            except OSError:
                skips.refused += 1
                continue
            try:
                _descend(child_fd, (*rel_parts, name), depth + 1)
            finally:
                os.close(child_fd)

    _descend(root_fd, (), 0)
    return sorted(found, key=lambda item: item.rel_parts)


def iter_bounded_lines(
    handle: BinaryIO,
    config: AgyTranscriptConfig,
    skips: SkipSink,
    clock: ClockCheck,
) -> Iterator[bytes]:
    """Yield complete non-empty lines up to max_line_bytes, enforcing max_file_bytes."""
    total = 0
    cap = config.max_line_bytes
    while True:
        clock.check()
        line = handle.readline(cap + 1)
        if not line:
            return
        total += len(line)
        if total > config.max_file_bytes:
            raise AgyBoundError("antigravity: a transcript grew past the size cap while read; nothing was reported")
        if len(line) > cap:
            if not line.endswith(b"\n"):
                while True:
                    clock.check()
                    rest = handle.readline(cap)
                    total += len(rest)
                    if total > config.max_file_bytes:
                        raise AgyBoundError(
                            "antigravity: a transcript grew past the size cap while read; nothing was reported"
                        )
                    if not rest or rest.endswith(b"\n"):
                        break
            skips.oversize += 1
            continue
        if not line.strip():
            continue
        yield line
