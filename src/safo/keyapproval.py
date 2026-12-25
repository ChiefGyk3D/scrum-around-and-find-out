# SPDX-License-Identifier: Apache-2.0
"""Strict parsing for signed model approvals; a parsed record is not an authorization."""

from __future__ import annotations

import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import stat
import time
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path

from safo import bounded, gemini, geminisign, trust
from safo.broker.records import parse_stamp
from safo.errors import ConfigError

CHALLENGE_LIFE_MINUTES = 15
USED_LOG = "used-nonces"
USED_LOG_CAP = 1_048_576
MAX_RECORD_BYTES = 4096
PENDING_CAP = 256
PENDING_GRACE = dt.timedelta(hours=24)
_FIELDS = {"version", "purpose", "model", "brief_digest", "reason_sha256", "created", "expires_at", "nonce"}
_HEX = re.compile(r"[0-9a-f]{64}")
_NONCE = re.compile(r"[0-9a-f]{32,64}")


@dataclass(frozen=True)
class Record:
    model: str
    brief_digest: str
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
            ("brief_digest", _HEX),
            ("reason_sha256", _HEX),
            ("nonce", _NONCE),
        ):
            if type(data[key]) is not str or pattern.fullmatch(data[key]) is None:
                raise ValueError
        created, expires = parse_stamp(data["created"]), parse_stamp(data["expires_at"])
        if created is None or expires is None or not created < expires <= created + dt.timedelta(minutes=15):
            raise ValueError
        return Record(data["model"], data["brief_digest"], data["reason_sha256"], created, expires, data["nonce"])
    except (ValueError, TypeError, RecursionError):
        raise ValueError("invalid approval record") from None


def digest(model: str, prompt: str) -> str:
    """Hash an unambiguous encoding of the model and exact prompt."""
    return hashlib.sha256(geminisign.canonical({"model": model, "prompt": prompt}).encode("ascii")).hexdigest()


@dataclass(frozen=True)
class Challenge:
    model: str
    brief_digest: str
    excerpt: str
    issue: str
    created: str

    @property
    def id(self) -> str:
        return self.brief_digest[:16]


@dataclass(frozen=True)
class Approval:
    id: str
    record: Record
    signer: str


class StoreUnavailable(ValueError):
    """The used nonce log cannot be trusted."""


class Store:
    """Owner-only model approval records, keyed by the signed nonce."""

    def __init__(self, directory: Path, signers: Path, revoked: Path) -> None:
        self.last_replay_skipped = False
        self.directory = Path(directory).absolute()
        self.trust = geminisign.Trust(signers, revoked)
        with self._directory(create=True) as fd:
            for name in ("consumed", "pending"):
                with suppress(FileExistsError):
                    os.mkdir(name, 0o700, dir_fd=fd)
            with self._child(fd):
                pass

    @staticmethod
    def _check(fd: int, directory: bool = False) -> None:
        info = os.fstat(fd)
        kind = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
        if not kind or info.st_uid != os.getuid() or info.st_mode & 0o077 or (not directory and info.st_nlink != 1):
            raise ValueError("unsafe approval state")

    def _open_directory(self, *, create: bool) -> int:
        """Only descend or create beneath a checked, pinned parent."""
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        parts = self.directory.parts
        if ".." in parts:
            raise StoreUnavailable("unsafe approval state")
        fd = None
        try:
            fd = os.open("/", flags)
            for name in parts[1:]:
                trust._check_directory(fd, allow_private_group=True)
                try:
                    child = os.open(name, flags, dir_fd=fd)
                except FileNotFoundError:
                    if not create:
                        raise
                    with suppress(FileExistsError):
                        os.mkdir(name, 0o700, dir_fd=fd)
                    child = os.open(name, flags, dir_fd=fd)
                os.close(fd)
                fd = child
            trust._check_directory(fd, allow_private_group=True)
            self._check(fd, True)
        except (ConfigError, OSError, ValueError) as exc:
            if fd is not None:
                os.close(fd)
            raise StoreUnavailable("unsafe approval state") from exc
        return fd

    @contextmanager
    def _directory(self, *, create: bool = False) -> Iterator[int]:
        fd = self._open_directory(create=create)
        try:
            deadline = time.monotonic() + 0.5
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise StoreUnavailable("approval store unavailable") from None
                    time.sleep(min(0.01, remaining))
            yield fd
        finally:
            os.close(fd)

    @contextmanager
    def _child(self, fd: int, name: str = "consumed") -> Iterator[int]:
        child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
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

    def challenge_records(self, prefix: str = "") -> list[Challenge]:
        """Read validated challenge records without changing the store."""
        with self._directory() as fd, self._child(fd, "pending") as pending:
            return self._challenge_records(pending, prefix)

    def _challenge_records(self, pending: int, prefix: str = "") -> list[Challenge]:
        result: list[Challenge] = []
        for name in os.listdir(pending):
            if re.fullmatch(r"[0-9a-f]{64}", name) is None or not name.startswith(prefix):
                continue
            try:
                file = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=pending)
                try:
                    self._check(file)
                    raw = os.read(file, MAX_RECORD_BYTES + 1)
                finally:
                    os.close(file)
                obj = bounded.loads(raw.decode("ascii"), MAX_RECORD_BYTES)
                if type(obj) is not dict or set(obj) != {"model", "brief_digest", "excerpt", "issue", "created"}:
                    continue
                if any(type(v) is not str for v in obj.values()):
                    continue
                challenge = Challenge(**obj)
                if (
                    _HEX.fullmatch(challenge.brief_digest)
                    and challenge.brief_digest == name
                    and gemini.MODEL_NAME.fullmatch(challenge.model)
                    and len(challenge.excerpt) <= 1200
                    and len(challenge.issue) <= 1200
                ):
                    result.append(challenge)
            except (OSError, ValueError, UnicodeError, TypeError):
                continue
        return result

    def challenges(self, now: dt.datetime) -> list[Challenge]:
        return [
            item
            for item in self.challenge_records()
            if (created := parse_stamp(item.created)) is not None
            and created <= now < created + dt.timedelta(minutes=CHALLENGE_LIFE_MINUTES)
        ]

    def challenge(self, model: str, prompt: str, now: dt.datetime) -> Challenge:
        brief_digest = digest(model, prompt)
        excerpt = json.dumps(prompt[:200], ensure_ascii=True)[1:-1]
        issue = next((line for line in prompt.splitlines() if line.lower().startswith("issue:")), "")[:200]
        issue = json.dumps(issue, ensure_ascii=True)[1:-1]
        challenge = Challenge(
            model, brief_digest, excerpt, issue, now.isoformat(timespec="seconds").replace("+00:00", "Z")
        )
        data = geminisign.canonical(vars(challenge)).encode("ascii")
        with self._directory() as fd, self._child(fd, "pending") as pending:
            records = {item.brief_digest: item for item in self._challenge_records(pending)}
            # Prune only safe regular files while holding the store lock.
            retained: list[tuple[dt.datetime, str]] = []
            for name in os.listdir(pending):
                if _HEX.fullmatch(name) is None:
                    continue
                try:
                    entry = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=pending)
                    try:
                        self._check(entry)
                    finally:
                        os.close(entry)
                    item = records.get(name)
                    created = parse_stamp(item.created) if item else None
                    if created is None or created + dt.timedelta(minutes=CHALLENGE_LIFE_MINUTES) + PENDING_GRACE <= now:
                        os.unlink(name, dir_fd=pending)
                    elif name != challenge.brief_digest:
                        retained.append((created, name))
                except FileNotFoundError:
                    continue
            for _, name in sorted(retained)[: max(0, len(retained) - PENDING_CAP + 1)]:
                os.unlink(name, dir_fd=pending)
            # Replace only an ordinary owner-only record; never follow a link.
            try:
                existing = os.open(challenge.brief_digest, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=pending)
            except FileNotFoundError:
                pass
            else:
                try:
                    self._check(existing)
                finally:
                    os.close(existing)
                os.unlink(challenge.brief_digest, dir_fd=pending)
            file = os.open(
                challenge.brief_digest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=pending
            )
            try:
                view = memoryview(data)
                while view:
                    view = view[os.write(file, view) :]
                os.fsync(file)
            finally:
                os.close(file)
            os.fsync(pending)
        return challenge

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

    @staticmethod
    def _used_read(fd: int) -> frozenset[str]:
        try:
            try:
                file = os.open(USED_LOG, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            except FileNotFoundError:
                return frozenset()
            try:
                Store._check(file)
                if os.fstat(file).st_size > USED_LOG_CAP:
                    raise ValueError
                data = os.read(file, USED_LOG_CAP).decode("ascii")
                if data and not data.endswith("\n"):
                    raise ValueError
                lines = data.split("\n")
                if any(line and _NONCE.fullmatch(line) is None for line in lines):
                    raise ValueError
                return frozenset(line for line in lines if line)
            finally:
                os.close(file)
        except (OSError, ValueError, UnicodeError):
            raise StoreUnavailable("approval store unavailable") from None

    @staticmethod
    def _used_append(fd: int, nonce: str) -> None:
        if _NONCE.fullmatch(nonce) is None:
            raise ValueError("invalid approval nonce")
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
        file = os.open(USED_LOG, flags, 0o600, dir_fd=fd)
        try:
            Store._check(file)
            if os.fstat(file).st_size + len(nonce) + 1 > USED_LOG_CAP:
                os.rename(USED_LOG, USED_LOG + ".1", src_dir_fd=fd, dst_dir_fd=fd)
                os.close(file)
                file = os.open(USED_LOG, flags | os.O_EXCL, 0o600, dir_fd=fd)
                Store._check(file)
            view = memoryview((nonce + "\n").encode("ascii"))
            while view:
                written = os.write(file, view)
                if written <= 0:
                    raise OSError("short write")
                view = view[written:]
            os.fsync(file)
            os.fsync(fd)
        finally:
            os.close(file)

    def find_valid(
        self, model: str, brief_digest: str, now: dt.datetime, *, deadline: float | None = None
    ) -> Approval | None:
        self.last_replay_skipped = False
        found: list[Approval] = []
        with self._directory() as fd, self._child(fd) as consumed:
            try:
                used = self._used_read(fd)
            except ValueError:
                raise StoreUnavailable("approval store unavailable") from None
            for name in os.listdir(fd):
                if deadline is not None and time.monotonic() >= deadline:
                    raise StoreUnavailable("approval store unavailable")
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
                    if (
                        record.nonce != name
                        or record.model != model
                        or record.brief_digest != brief_digest
                        or not record.created <= now < record.expires_at
                    ):
                        continue
                    if name in used:
                        self.last_replay_skipped = True
                        continue
                    verified = geminisign.verify(
                        self.trust,
                        payload.encode("ascii"),
                        signature,
                        namespace=geminisign.MODEL_APPROVAL_NAMESPACE,
                        now=now,
                        **({"deadline": deadline} if deadline is not None else {}),
                    )
                    if verified.hardware and verified.user_present is True and verified.user_verified is True:
                        found.append(Approval(name, record, verified.label))
                except (OSError, ValueError, UnicodeError, gemini.RefusedError):
                    if deadline is not None and time.monotonic() >= deadline - 0.2:
                        raise StoreUnavailable("approval store unavailable") from None
                    continue
        if deadline is not None and time.monotonic() >= deadline:
            raise StoreUnavailable("approval store unavailable")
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
                self._used_append(fd, ident)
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
