# SPDX-License-Identifier: Apache-2.0
"""A local append-only audit log with a separately preservable checkpoint."""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import secrets
import stat
import sys
import time
from collections.abc import Iterator, Sequence
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import Any, BinaryIO

from safo import bounded, output, trust
from safo.errors import ConfigError

_LIMIT = 16 * 1024
_GENESIS = "0" * 64
_SUFFIX = ".checkpoint.json"
_SECRET = re.compile(r"token|secret|password|privatekey|apikey")
Record = dict[str, Any]


class AuditChainError(Exception):
    """The audit record or its storage cannot be trusted."""


def _canonical(data: Record) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def _digest(data: Record) -> str:
    return hashlib.sha256(_canonical(data)).hexdigest()


def _detail(value: object) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str) or _SECRET.search(re.sub("[^a-z]", "", key.casefold())):
                raise AuditChainError("invalid or secret-shaped detail key")
            _detail(key)
            _detail(child)
    elif isinstance(value, list):
        for child in value:
            _detail(child)
    elif isinstance(value, str):
        if "\0" in value:
            raise AuditChainError("NUL in detail")
    elif value is not None and not isinstance(value, (int, float, bool)):
        raise AuditChainError("invalid JSON detail")


def _validate(data: Record) -> None:
    for field in ("event", "actor"):
        name = data[field]
        if not isinstance(name, str) or not name or output.inner(name) != name:
            raise AuditChainError("invalid event or actor")
    if type(data["ts"]) is not int or not isinstance(data["detail"], dict):
        raise AuditChainError("invalid timestamp or detail")
    _detail(data["detail"])


def _decode(raw: bytes) -> Record:
    data = bounded.loads(raw, _LIMIT)
    if not isinstance(data, dict) or raw != _canonical(data) + b"\n":
        raise AuditChainError("expected one canonical JSON line")
    return data


@contextmanager
def _locked(path: Path) -> Iterator[int]:
    """Pin the entire path and serialize the scan and mutation under one directory lock."""
    try:
        with ExitStack() as stack:
            directory = None
            for part in path.absolute().parent.parts:
                directory = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
                stack.callback(os.close, directory)
                trust._check_directory(directory, allow_private_group=True)
            if directory is None or not path.name or ".." in path.parts:
                raise AuditChainError("invalid ledger path")
            info = os.fstat(directory)
            mode = stat.S_IMODE(info.st_mode)
            if info.st_uid != trust.effective_uid() or not (
                mode == 0o700
                or (mode in (0o750, 0o770) and info.st_gid == os.getegid() and trust.private_group(info.st_gid))
            ):
                raise AuditChainError("ledger directory must be private")
            fcntl.flock(directory, fcntl.LOCK_EX)
            yield directory
    except (ConfigError, OSError, ValueError, TypeError, RecursionError, OverflowError) as exc:
        raise AuditChainError("unsafe or unreadable audit storage or invalid JSON") from exc


def _open(directory: int, name: str, flags: int = os.O_RDONLY) -> BinaryIO:
    fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=directory)
    try:
        if flags & os.O_EXCL:
            os.fchmod(fd, 0o600)
        info = trust._check_file(fd)
        if stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1:
            raise AuditChainError("expected an unshared mode 0600 file")
        return os.fdopen(fd, "r+b" if flags & os.O_RDWR else "rb")
    except BaseException:
        os.close(fd)
        raise


def _anchor(directory: int, name: str) -> Record | None:
    try:
        stream = _open(directory, name + _SUFFIX)
    except FileNotFoundError:
        return None
    with stream:
        data = _decode(stream.read(_LIMIT + 1))
    integers = ("schema", "entry_count", "tip_seq", "created_at")
    if (
        data.keys() != {*integers, "tip_hash"}
        or any(type(data[k]) is not int for k in integers)
        or data["schema"] != 1
        or data["entry_count"] != data["tip_seq"]
        or data["tip_seq"] < 1
    ):
        raise AuditChainError("invalid checkpoint")
    return data


def _scan(stream: BinaryIO, anchor: Record | None, after: int | None = None) -> tuple[Record, list[Record]]:
    seq, tip = 0, _GENESIS
    records = []
    while raw := stream.readline(_LIMIT + 1):
        record = _decode(raw)
        seq += 1
        if (
            record.keys() != {"seq", "ts", "event", "actor", "detail", "prev_hash", "entry_hash"}
            or type(record["seq"]) is not int
            or record["seq"] != seq
            or record["prev_hash"] != tip
        ):
            raise AuditChainError(f"invalid chain at entry {seq}")
        _validate(record)
        tip = _digest({k: v for k, v in record.items() if k != "entry_hash"})
        if record["entry_hash"] != tip:
            raise AuditChainError(f"hash mismatch at entry {seq}")
        if anchor and seq == anchor["tip_seq"] and tip != anchor["tip_hash"]:
            raise AuditChainError("checkpoint mismatch")
        if after is not None and seq > after:
            records.append(record)
    if not seq or (anchor and seq < anchor["tip_seq"]):
        raise AuditChainError("empty or rolled back ledger")
    return {"entry_count": seq, "tip_seq": seq, "tip_hash": tip}, records


def append(ledger_path: Path | str, event: str, actor: str, detail: Record | None = None) -> Record:
    """Verify the existing prefix before extending it."""
    path = Path(ledger_path)
    with _locked(path) as directory, ExitStack() as stack:
        anchor = _anchor(directory, path.name)
        flags = os.O_RDWR | os.O_APPEND
        seq, prev = 1, _GENESIS
        stream = None
        try:
            stream = stack.enter_context(_open(directory, path.name, flags))
        except FileNotFoundError:
            if anchor:
                raise AuditChainError("missing checkpointed ledger") from None
        else:
            summary, _ = _scan(stream, anchor)
            seq, prev = summary["tip_seq"] + 1, summary["tip_hash"]
        record: Record = {
            "seq": seq,
            "ts": int(time.time()),
            "event": event,
            "actor": actor,
            "detail": {} if detail is None else detail,
            "prev_hash": prev,
        }
        _validate(record)
        record["entry_hash"] = _digest(record)
        raw = _canonical(record) + b"\n"
        # Apply the reader's size and nesting limits before creating or extending the file.
        record = _decode(raw)
        if stream is None:
            stream = stack.enter_context(_open(directory, path.name, flags | os.O_CREAT | os.O_EXCL))
        view = memoryview(raw)
        written = 0
        while written < len(view):
            chunk = os.write(stream.fileno(), view[written:])
            if chunk <= 0:
                raise AuditChainError("short ledger write")
            written += chunk
        os.fsync(stream.fileno())
        if seq == 1:
            os.fsync(directory)
        return record


def _read(directory: int, name: str, after: int | None = None) -> tuple[Record, list[Record]]:
    with _open(directory, name) as stream:
        return _scan(stream, _anchor(directory, name), after)


def verify(ledger_path: Path | str) -> Record:
    path = Path(ledger_path)
    with _locked(path) as directory:
        return _read(directory, path.name)[0]


def checkpoint(ledger_path: Path | str) -> Record:
    path = Path(ledger_path)
    with _locked(path) as directory:
        summary, _ = _read(directory, path.name)
        data = {"schema": 1, **summary, "created_at": int(time.time())}
        temp = ".audit-" + secrets.token_hex(16)
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
        try:
            with os.fdopen(fd, "wb") as out:
                os.fchmod(fd, 0o600)
                out.write(_canonical(data) + b"\n")
                out.flush()
                os.fsync(fd)
            os.replace(temp, path.name + _SUFFIX, src_dir_fd=directory, dst_dir_fd=directory)
        except BaseException:
            os.unlink(temp, dir_fd=directory)
            raise
        os.fsync(directory)
        return data


def export_since(ledger_path: Path | str, after_seq: int = 0) -> list[Record]:
    """Return a verified snapshot without reopening the ledger after verification."""
    if type(after_seq) is not int or after_seq < 0:
        raise AuditChainError("expected a nonnegative sequence")
    path = Path(ledger_path)
    with _locked(path) as directory:
        return _read(directory, path.name, after_seq)[1]


def format_syslog_event(record: Record) -> str:
    """Return a single JSON message for an external forwarder."""
    return _canonical(record).decode("ascii")


def _emit(record: Record) -> None:
    # Keep JSON valid when output.write protects workflow command delimiters.
    output.write(sys.stdout, format_syslog_event(record).replace("::", r"\u003a\u003a"))


def run_cli(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="safo-audit-chain")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("append", "verify", "checkpoint", "export"):
        command = commands.add_parser(name)
        command.add_argument("--ledger", type=Path, required=True)
        if name == "export":
            command.add_argument("--after-seq", type=int, default=0)
        else:
            command.add_argument("--json", action="store_true")
        if name == "append":
            command.add_argument("--event", required=True)
            command.add_argument("--actor", required=True)
            command.add_argument("--detail", default="{}")
    args = parser.parse_args(argv)
    try:
        if args.command == "export":
            for entry in export_since(args.ledger, args.after_seq):
                _emit(entry)
            return 0
        if args.command == "append":
            detail = bounded.loads(args.detail, _LIMIT)
            if not isinstance(detail, dict):
                raise AuditChainError("expected a detail object")
            result = append(args.ledger, args.event, args.actor, detail)
        elif args.command == "checkpoint":
            result = checkpoint(args.ledger)
        else:
            result = verify(args.ledger)
        if args.json:
            _emit(result)
        else:
            output.write(sys.stdout, f"{args.command} OK at sequence {result.get('seq', result.get('tip_seq'))}")
    except AuditChainError as exc:
        output.write(sys.stderr, f"audit chain operation failed: {exc}")
        return 2
    except (ValueError, OSError):
        output.write(sys.stderr, "audit chain operation failed: check input, permissions and chain integrity")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(run_cli())
