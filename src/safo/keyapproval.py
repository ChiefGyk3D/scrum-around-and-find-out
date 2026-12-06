# SPDX-License-Identifier: Apache-2.0
"""Strict parsing for signed model approvals; a parsed record is not an authorization."""

from __future__ import annotations

import datetime as dt
import fcntl
import os
import re
import stat
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path

from safo import bounded, gemini, geminisign
from safo.broker.records import parse_stamp

MAX_RECORD_BYTES = 4096
_FIELDS = {"version", "purpose", "model", "reason_sha256", "created", "expires_at", "nonce"}
_HEX = re.compile(r"[0-9a-f]{64}")
_NONCE = re.compile(r"[0-9a-f]{32,64}")


@dataclass(frozen=True)
class Record:
    model: str
    reason_sha256: str
    created: dt.datetime
    expires_at: dt.datetime
    nonce: str


def parse(text: object) -> Record:
    """Parse the exact ASCII text that must later be verified."""
    if type(text) is not str or not 0 < len(text) <= MAX_RECORD_BYTES or not text.isascii():
        raise ValueError("invalid approval record")
    try:
        data = bounded.loads(text, MAX_RECORD_BYTES)
        if type(data) is not dict or set(data) != _FIELDS or geminisign.canonical(data) != text:
            raise ValueError
        if type(data["version"]) is not int or data["version"] != 1:
            raise ValueError
        if data["purpose"] != geminisign.MODEL_APPROVAL_NAMESPACE:
            raise ValueError
        for key, pattern in (
            ("model", gemini.MODEL_NAME),
            ("reason_sha256", _HEX),
            ("nonce", _NONCE),
        ):
            if type(data[key]) is not str or pattern.fullmatch(data[key]) is None:
                raise ValueError
        created, expires = parse_stamp(data["created"]), parse_stamp(data["expires_at"])
        if created is None or expires is None or not created < expires <= created + dt.timedelta(minutes=15):
            raise ValueError
        return Record(data["model"], data["reason_sha256"], created, expires, data["nonce"])
    except (ValueError, TypeError, RecursionError):
        raise ValueError("invalid approval record") from None


@dataclass(frozen=True)
class Approval:
    id: str
    record: Record


class Store:
    """Owner-only model approval records, keyed by the signed nonce."""

    def __init__(self, directory: Path, signers: Path, revoked: Path) -> None:
        self.directory = Path(directory)
        self.trust = geminisign.Trust(signers, revoked)
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        with self._directory() as fd:
            with suppress(FileExistsError):
                os.mkdir("consumed", 0o700, dir_fd=fd)
            with self._child(fd):
                pass

    @staticmethod
    def _check(fd: int, directory: bool = False) -> None:
        info = os.fstat(fd)
        kind = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
        if not kind or info.st_uid != os.getuid() or info.st_mode & 0o077 or (not directory and info.st_nlink != 1):
            raise ValueError("unsafe approval state")

    @contextmanager
    def _directory(self) -> Iterator[int]:
        fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            self._check(fd, True)
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield fd
        finally:
            os.close(fd)

    @contextmanager
    def _child(self, fd: int) -> Iterator[int]:
        child = os.open("consumed", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
        try:
            self._check(child, True)
            yield child
        finally:
            os.close(child)

    @staticmethod
    def _read(fd: int, name: str) -> tuple[str, str]:
        file = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd)
        try:
            Store._check(file)
            data = os.read(file, MAX_RECORD_BYTES + geminisign.SIGNATURE_BYTES + 1025)
            if len(data) > MAX_RECORD_BYTES + geminisign.SIGNATURE_BYTES + 1024:
                raise ValueError("oversize approval")
            obj = bounded.loads(data.decode("ascii"), MAX_RECORD_BYTES + geminisign.SIGNATURE_BYTES + 1024)
            if type(obj) is not dict or set(obj) != {"payload", "signature"}:
                raise ValueError("invalid approval")
            if type(obj["payload"]) is not str or type(obj["signature"]) is not str:
                raise ValueError("invalid approval")
            if len(obj["signature"]) > geminisign.SIGNATURE_BYTES:
                raise ValueError("invalid signature")
            return obj["payload"], obj["signature"]
        finally:
            os.close(file)

    def put(self, payload: str, signature: str) -> str:
        record = parse(payload)
        if type(signature) is not str or not signature.isascii() or len(signature) > geminisign.SIGNATURE_BYTES:
            raise ValueError("invalid signature")
        data = geminisign.canonical({"payload": payload, "signature": signature}).encode("ascii")
        with self._directory() as fd, self._child(fd) as consumed:
            try:
                os.stat(record.nonce, dir_fd=consumed, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise ValueError("approval already consumed")
            file = os.open(record.nonce, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
            try:
                view = memoryview(data)
                while view:
                    view = view[os.write(file, view) :]
                os.fsync(file)
            finally:
                os.close(file)
            os.fsync(fd)
        return record.nonce

    def find_valid(self, model: str, now: dt.datetime) -> Approval | None:
        found: list[Approval] = []
        with self._directory() as fd, self._child(fd) as consumed:
            for name in os.listdir(fd):
                if _NONCE.fullmatch(name) is None:
                    continue
                try:
                    try:
                        os.stat(name, dir_fd=consumed, follow_symlinks=False)
                    except FileNotFoundError:
                        pass
                    else:
                        continue
                    payload, signature = self._read(fd, name)
                    record = parse(payload)
                    if record.nonce != name or record.model != model or not record.created <= now < record.expires_at:
                        continue
                    verified = geminisign.verify(
                        self.trust,
                        payload.encode("ascii"),
                        signature,
                        namespace=geminisign.MODEL_APPROVAL_NAMESPACE,
                        now=now,
                    )
                    if verified.hardware and verified.user_present is True:
                        found.append(Approval(name, record))
                except (OSError, ValueError, UnicodeError, gemini.RefusedError):
                    continue
        return max(found, key=lambda item: (item.record.created, item.id), default=None)

    def consume(self, ident: str) -> bool:
        if type(ident) is not str or _NONCE.fullmatch(ident) is None:
            return False
        try:
            with self._directory() as fd, self._child(fd) as consumed:
                self._read(fd, ident)
                marker = os.open(ident, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=consumed)
                os.close(marker)
                os.fsync(consumed)
                os.rename(ident, ident, src_dir_fd=fd, dst_dir_fd=consumed)
                os.fsync(consumed)
                os.fsync(fd)
                return True
        except (OSError, ValueError, UnicodeError):
            return False

    def sweep_expired(self, now: dt.datetime | None = None) -> None:
        now = now or dt.datetime.now(dt.UTC)
        with self._directory() as fd:
            for name in os.listdir(fd):
                if _NONCE.fullmatch(name) is None:
                    continue
                try:
                    payload, _ = self._read(fd, name)
                    if parse(payload).expires_at <= now:
                        os.unlink(name, dir_fd=fd)
                except (OSError, ValueError, UnicodeError):
                    continue
            os.fsync(fd)
