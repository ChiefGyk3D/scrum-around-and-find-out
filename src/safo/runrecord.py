# SPDX-License-Identifier: Apache-2.0
"""Read body-bound local call evidence from the current log and its two rotations."""

from __future__ import annotations

import errno
import hashlib
import os
import re
import stat
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Literal

from safo import bounded

_FILE_LIMIT = 8 * 1024 * 1024
_LINE_LIMIT = 64 * 1024
_K = 32
_SHA256 = re.compile("[0-9a-f]{64}")
Kind = Literal["exact", "derived", "absent", "store-missing", "store-unsafe", "store-unreadable", "store-corrupt"]


@dataclass(frozen=True)
class Verdict:
    kind: Kind
    call_id: str | None = None
    age_s: float | None = None
    note: str = ""


def sketch(answer: bytes) -> list[int]:
    """Bottom-32 MinHash, shared with the writer.

    Decode UTF-8 with replacement, lowercase, split on Unicode whitespace and
    join each consecutive five words with one ASCII space. Hash the UTF-8
    shingle with SHA-256. Return the smallest 32 distinct unsigned big-endian
    64-bit prefixes in ascending order. Shorter than five words gives [].
    """
    words = answer.decode("utf-8", errors="replace").lower().split()
    hashes: set[int] = set()
    for i in range(len(words) - 4):
        shingle = " ".join(words[i : i + 5]).encode()
        hashes.add(int.from_bytes(hashlib.sha256(shingle).digest()[:8], "big"))
        if len(hashes) >= 2 * _K:
            hashes = set(sorted(hashes)[:_K])
    return sorted(hashes)[:_K]


def _values(raw: object, minimum: int = 0) -> set[int] | None:
    if not isinstance(raw, list) or not minimum <= len(raw) <= _K:
        return None
    if any(type(v) is not int or not 0 <= v < 2**64 for v in raw):
        return None
    return set(raw)


def _overlaps(left: set[int], right: set[int]) -> bool:
    """Estimate Jaccard on the bottom k of the union, at least 0.50.

    Larger values may have fallen out of one sketch even when present in both
    texts.
    """
    if not left or not right:
        return False
    sample = sorted(left | right)[:_K]
    return 2 * len(left.intersection(right, sample)) >= len(sample)


def _derived(row: dict[str, object], body_sketch: set[int], length: int) -> bool:
    size = row.get("output_bytes")
    if type(size) is not int or size * 5 < length * 2:
        return False
    output = _values(row.get("sketch"), 1)
    return output is not None and _overlaps(body_sketch, output)


def _echo(row: dict[str, object]) -> bool:
    """True when the answer is the input handed over, possibly padded.

    The writer sets echo when the normalized answer contains the normalized
    input. The reader also rejects a high sketch overlap of input and answer.
    A row without a valid input_sketch cannot prove it is not an echo.
    """
    source = _values(row.get("input_sketch"))
    answer = _values(row.get("sketch"))
    return row.get("echo") is True or source is None or (answer is not None and _overlaps(source, answer))


def _match(row: dict[str, object], digest: str, shingles: set[int], length: int, age: float) -> Verdict | None:
    task, call_id = row.get("task"), row.get("id")
    source, answer = row.get("input_sha256"), row.get("output_sha256")
    if (
        row.get("kind") != "call"
        or row.get("status") != "ok"
        or not isinstance(task, str)
        or not task.strip()
        or not isinstance(call_id, str)
        or not call_id
        or not isinstance(source, str)
        or not _SHA256.fullmatch(source)
        or not isinstance(answer, str)
        or not _SHA256.fullmatch(answer)
        or source == answer
        or _echo(row)
    ):
        return None
    exact = answer == digest
    if not exact and not _derived(row, shingles, length):
        return None
    note = "" if row.get("caller") in (None, "", "lead") else "llm-local-other-caller"
    return Verdict("exact" if exact else "derived", call_id, age, note)


class _Unsafe(OSError):
    pass


@contextmanager
def _open(path: Path) -> Iterator[tuple[int, int]]:
    """Walk by descriptor as in localusage, with no private-group exception for files."""
    path = path.absolute()
    if ".." in path.parts or not path.name:
        raise _Unsafe
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    directory = os.open("/", flags | os.O_DIRECTORY)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, flags | os.O_DIRECTORY, dir_fd=directory)
            os.close(directory)
            directory = child
            info = os.fstat(directory)
            # Permit root-owned sticky ancestors such as /tmp.
            if info.st_uid not in (0, os.getuid()) or (
                info.st_mode & 0o022 and not (info.st_uid == 0 and info.st_mode & stat.S_ISVTX)
            ):
                raise _Unsafe
        fd = os.open(path.name, flags, dir_fd=directory)
    finally:
        os.close(directory)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise _Unsafe
        yield fd, info.st_size
    finally:
        os.close(fd)


def _check_time(deadline: float) -> None:
    if time.monotonic() >= deadline:
        raise TimeoutError


def _lines(fd: int, end: int, deadline: float) -> Iterator[bytes | None]:
    """Reverse blocks, carrying one partial line. None marks an oversized row."""
    start = max(0, end - _FILE_LIMIT)
    carry: bytes | None = b""
    while end > start:
        _check_time(deadline)
        size = min(end - start, _LINE_LIMIT)
        end -= size
        block = os.pread(fd, size, end)
        if len(block) != size:
            raise OSError
        parts = block.split(b"\n")
        for index in reversed(range(len(parts))):
            part = parts[index]
            carry = None if carry is None or len(part) + len(carry) > _LINE_LIMIT else part + carry
            if index:
                if carry != b"":
                    yield carry
                carry = b""
    # A byte cap can cut through a row. Never parse the fragment.
    if not start and carry != b"":
        yield carry


def find_record(body: bytes, *, now: float, window: int = 4 * 3600, store: Path) -> Verdict:
    """Return the newest strongest match, checking corruption even after a hit."""
    if not store.name:
        return Verdict("store-unsafe")
    deadline = time.monotonic() + 2
    window = min(window, 24 * 3600)
    body = body.strip()
    digest = hashlib.sha256(body).hexdigest()
    shingles = set(sketch(body))
    best = Verdict("absent")
    total = malformed = 0
    try:
        for path in (store, store.with_name(store.name + ".1"), store.with_name(store.name + ".2")):
            _check_time(deadline)
            try:
                with _open(path) as (fd, size):
                    for line in _lines(fd, size, deadline):
                        _check_time(deadline)
                        total += 1
                        try:
                            row = bounded.loads(line, _LINE_LIMIT) if line is not None else None
                        except ValueError:
                            row = None
                        if not isinstance(row, dict):
                            malformed += 1
                            continue
                        schema, epoch = row.get("schema"), row.get("epoch")
                        if type(schema) is not int or schema < 2 or type(epoch) is not int or epoch < 0:
                            continue
                        if epoch > now:
                            continue
                        if epoch < now - window:
                            break
                        if best.kind != "exact":
                            hit = _match(row, digest, shingles, len(body), now - epoch)
                            if hit and (best.kind == "absent" or hit.kind == "exact"):
                                best = hit
                    else:
                        continue
                    break  # The cutoff also excludes every older generation.
            except FileNotFoundError:
                if path == store:
                    return Verdict("store-missing")
        _check_time(deadline)
    except OSError as exc:
        if isinstance(exc, _Unsafe) or exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.ENXIO):
            return Verdict("store-unsafe")
        return Verdict("store-unreadable", note="deadline" if isinstance(exc, TimeoutError) else "read")
    if malformed:
        counts = f"malformed={malformed} rows={total}"
        if malformed * 20 > total:
            return Verdict("store-corrupt", note=counts)
        return replace(best, note=f"{best.note} {counts}".strip())
    return best
