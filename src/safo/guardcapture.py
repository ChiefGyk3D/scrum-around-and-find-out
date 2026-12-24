# SPDX-License-Identifier: Apache-2.0
"""Owner-only, opt-in stage-0 capture of redacted guard commands."""

from __future__ import annotations

import contextlib
import datetime as dt
import errno
import fcntl
import hashlib
import json
import os
import stat
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from safo import localdraft

TEXT_CAP = 64 * 1024
REDACTED = "[REDACTED]"
FILE_PREFIX = "capture-"
FILE_SUFFIX = ".jsonl"
LOCK_NAME = ".capture.lock"
COUNTER_NAME = ".capture.counter"
DEFAULT_MAX_BYTES = 8 * 1024 * 1024
DEFAULT_RETENTION_DAYS = 7
FILE_CAP = 1024 * 1024
SCAN_TIMEOUT_SECONDS = 0.025


@dataclass(frozen=True)
class Config:
    enabled: bool = False
    max_bytes: int = DEFAULT_MAX_BYTES
    retention_days: int = DEFAULT_RETENTION_DAYS
    directory: Path = field(default_factory=lambda: Path.home() / ".local" / "state" / "safo" / "guard-capture")


@dataclass(frozen=True)
class Status:
    files: int
    records: int
    bytes: int

    def render(self) -> str:
        return f"guard capture: files={self.files} records={self.records} bytes={self.bytes}"


@dataclass
class FailureCounter:
    value: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def add(self) -> None:
        with self._lock:
            self.value += 1


FAILURES = FailureCounter()


def text_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "strict")).hexdigest()[:20]


def redact(text: str, deny: Sequence[localdraft.DenyEntry] = ()) -> str:
    from safo import briefscan

    return briefscan.redact_text(text, REDACTED, deny)


def _scan(text: str, deny: Sequence[localdraft.DenyEntry]) -> tuple[str, str]:
    answer: list[str] = []
    failed = threading.Event()

    def work() -> None:
        try:
            answer.append(redact(text, deny))
        except Exception:
            failed.set()

    worker = threading.Thread(target=work, daemon=True, name="safo-capture-redact")
    worker.start()
    worker.join(SCAN_TIMEOUT_SECONDS)
    if worker.is_alive():
        return "", "scan-timeout"
    if failed.is_set() or not answer:
        return "", "scan-error"
    return answer[0], ""


def _directory(path: Path, *, create: bool) -> int:
    """Open the capture directory one path component at a time, each with O_NOFOLLOW, so no ancestor or the directory
    itself can be a symlink that redirects the capture. Creates missing components when `create` is set."""
    parts = path.absolute().parts
    dflags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(parts[0], os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for index, name in enumerate(parts[1:], 1):
            try:
                child = os.open(name, dflags, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                # Concurrent recorders race on the first create; a component another thread just made is fine.
                with contextlib.suppress(FileExistsError):
                    os.mkdir(name, 0o700 if index == len(parts) - 1 else 0o755, dir_fd=fd)
                child = os.open(name, dflags, dir_fd=fd)
            except OSError as problem:
                if problem.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise PermissionError("capture directory path is not a real directory") from None
                raise
            os.close(fd)
            fd = child
        actual = os.fstat(fd)
        if not stat.S_ISDIR(actual.st_mode) or actual.st_uid != os.geteuid() or actual.st_mode & 0o077:
            raise PermissionError("capture directory must be owned by the user and mode 0700")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _open_regular(dfd: int, name: str, flags: int, mode: int = 0o600) -> int:
    fd = os.open(name, flags | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0), mode, dir_fd=dfd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise PermissionError("capture file is not owner-only regular data")
    except BaseException:
        os.close(fd)
        raise
    return fd


@contextlib.contextmanager
def _locked(dfd: int):  # type: ignore[no-untyped-def]
    try:
        fd = _open_regular(dfd, LOCK_NAME, os.O_RDWR | os.O_CREAT | os.O_EXCL)
    except FileExistsError:
        fd = _open_regular(dfd, LOCK_NAME, os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _counter(dfd: int) -> int:
    try:
        fd = _open_regular(dfd, COUNTER_NAME, os.O_RDWR | os.O_CREAT | os.O_EXCL)
    except FileExistsError:
        fd = _open_regular(dfd, COUNTER_NAME, os.O_RDWR)
    try:
        raw = os.read(fd, 64)
        value = int(raw or b"0") + 1
        os.lseek(fd, 0, os.SEEK_SET)
        os.ftruncate(fd, 0)
        os.write(fd, str(value).encode("ascii"))
        os.fsync(fd)
        return value
    finally:
        os.close(fd)


def _names(dfd: int) -> list[str]:
    return sorted(
        name
        for name in os.listdir(dfd)
        if name.startswith(FILE_PREFIX) and name.endswith(FILE_SUFFIX) and "/" not in name
    )


def _stamp(name: str) -> dt.datetime | None:
    try:
        return dt.datetime.strptime(name[len(FILE_PREFIX) : len(FILE_PREFIX) + 15], "%Y%m%dT%H%M%S").replace(
            tzinfo=dt.UTC
        )
    except ValueError:
        return None


def _prune(dfd: int, now: dt.datetime, retention_days: int, max_bytes: int) -> None:
    cutoff = now - dt.timedelta(days=retention_days)
    kept: list[tuple[str, int]] = []
    for name in _names(dfd):
        try:
            info = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            valid = stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
            expired = (stamp := _stamp(name)) is not None and stamp < cutoff
            if valid and expired:
                os.unlink(name, dir_fd=dfd)
            elif valid:
                kept.append((name, info.st_size))
        except OSError:
            continue
    total = sum(size for _, size in kept)
    for name, size in kept:
        if total <= max_bytes:
            break
        os.unlink(name, dir_fd=dfd)
        total -= size


def _write_all(fd: int, raw: bytes) -> None:
    view = memoryview(raw)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError("capture write made no progress")
        view = view[written:]


def record(
    config: Config,
    text: str,
    tool: str,
    verdict: str,
    rule: str,
    now: dt.datetime,
    deny: Sequence[localdraft.DenyEntry] = (),
) -> None:
    if not config.enabled:
        return
    if now.tzinfo is None:
        raise ValueError("capture time must be timezone-aware")
    now = now.astimezone(dt.UTC).replace(microsecond=0)
    omitted = ""
    if len(text.encode("utf-8", "replace")) > TEXT_CAP:
        clean = ""
        omitted = "oversize"
    else:
        clean, omitted = _scan(text, deny)
    dfd = _directory(config.directory, create=True)
    try:
        with _locked(dfd):
            counter = _counter(dfd)
            basis = clean if not omitted else ""
            row: dict[str, object] = {
                "id": f"{text_hash(basis)}-{counter}",
                "ts": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "tool": tool,
                "verdict": verdict,
                "rule": rule,
            }
            if omitted:
                row["text_omitted"] = omitted
            else:
                row["text"] = clean
            raw = (json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
            if len(raw) > config.max_bytes:
                raise ValueError("capture record exceeds corpus cap")
            base = now.strftime("capture-%Y%m%dT%H%M%S")
            names = _names(dfd)
            name = names[-1] if names else ""
            fd = -1
            if name and (file_stamp := _stamp(name)) is not None and file_stamp.date() == now.date():
                try:
                    info = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                    if info.st_size + len(raw) <= min(FILE_CAP, config.max_bytes):
                        fd = _open_regular(dfd, name, os.O_WRONLY | os.O_APPEND)
                except OSError:
                    fd = -1
            suffix = 0
            while fd < 0:
                name = f"{base}-{suffix:03d}.jsonl"
                try:
                    fd = _open_regular(dfd, name, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_EXCL)
                except FileExistsError:
                    suffix += 1
            try:
                _write_all(fd, raw)
                os.fsync(fd)
            finally:
                os.close(fd)
            _prune(dfd, now, config.retention_days, config.max_bytes)
    finally:
        os.close(dfd)


def safe_record(
    config: Config,
    text: str,
    tool: str,
    verdict: str,
    rule: str,
    now: dt.datetime,
    writer: Callable[..., None] = record,
    failures: FailureCounter = FAILURES,
) -> None:
    try:
        writer(config, text, tool, verdict, rule, now)
    except Exception:
        failures.add()


def wipe(directory: Path) -> int:
    try:
        dfd = _directory(directory, create=False)
    except FileNotFoundError:
        return 0
    removed = 0
    try:
        with _locked(dfd):
            for name in _names(dfd):
                try:
                    info = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                    if stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid():
                        os.unlink(name, dir_fd=dfd)
                        removed += 1
                except OSError:
                    continue
    finally:
        os.close(dfd)
    return removed


def status(directory: Path) -> Status:
    try:
        dfd = _directory(directory, create=False)
    except FileNotFoundError:
        return Status(0, 0, 0)
    files = records = size = 0
    try:
        with _locked(dfd):
            for name in _names(dfd):
                try:
                    fd = _open_regular(dfd, name, os.O_RDONLY)
                except OSError:
                    continue
                try:
                    file_size = file_records = 0
                    while chunk := os.read(fd, 64 * 1024):
                        file_size += len(chunk)
                        file_records += chunk.count(b"\n")
                    files += 1
                    size += file_size
                    records += file_records
                finally:
                    os.close(fd)
    finally:
        os.close(dfd)
    return Status(files, records, size)
