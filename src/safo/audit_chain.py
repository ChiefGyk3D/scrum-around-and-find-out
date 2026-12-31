# SPDX-License-Identifier: Apache-2.0
"""A local append-only audit log with a separately preservable checkpoint."""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import math
import os
import re
import secrets
import stat
import sys
import time
from collections.abc import Callable, Iterator, Sequence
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


def lock_exclusive(fd: int, timeout: float | None) -> None:
    """Acquire until descriptor close. Existing audit clients wait indefinitely."""
    if timeout is None:
        fcntl.flock(fd, fcntl.LOCK_EX)
        return
    if not math.isfinite(timeout) or timeout < 0:
        raise AuditChainError("invalid lock timeout")
    deadline = time.monotonic() + timeout
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AuditChainError("lock busy") from None
            time.sleep(min(remaining, 0.01))


@contextmanager
def _locked(path: Path, lock_timeout: float | None = None) -> Iterator[int]:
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
            lock_exclusive(directory, lock_timeout)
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


def _scan(
    stream: BinaryIO,
    anchor: Record | None,
    after: int | None = None,
    limit: int = 0,
    expected_seq: int | None = None,
    expected_hash: str | None = None,
    *,
    recover: bool = False,
    latest: Callable[[Record], bool] | None = None,
) -> tuple[Record, list[Record]]:
    if not recover and anchor is None:
        raise AuditChainError("missing checkpoint")
    if (expected_seq is not None or expected_hash is not None) and (
        type(expected_seq) is not int
        or expected_seq < 1
        or not isinstance(expected_hash, str)
        or not re.fullmatch("[0-9a-f]{64}", expected_hash)
    ):
        raise AuditChainError("anchor requires a positive sequence and a lowercase 64-hex hash")
    if recover and (expected_seq is None or expected_hash is None):
        raise AuditChainError("recovery requires both expected_seq and expected_hash")
    seq, tip = 0, _GENESIS
    anchor_seen = False
    records: list[Record] = []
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
        if anchor is not None and seq == anchor["tip_seq"]:
            if tip != anchor["tip_hash"]:
                raise AuditChainError("checkpoint mismatch")
            anchor_seen = True
        if seq == expected_seq and tip != expected_hash:
            raise AuditChainError("external anchor mismatch")
        if latest is not None and latest(record):
            records[:] = [record]
        elif after is not None and seq > after and len(records) < limit:
            records.append(record)
    if seq < 1:
        raise AuditChainError("empty or rolled back ledger")
    if anchor is not None:
        if seq < anchor["tip_seq"] or not anchor_seen:
            raise AuditChainError("empty or rolled back ledger")
        if not recover and seq > anchor["tip_seq"]:
            raise AuditChainError(
                "ledger tip ahead of published checkpoint; run checkpoint recovery with trusted anchor"
            )
        if not recover and tip != anchor["tip_hash"]:
            raise AuditChainError("checkpoint mismatch")
    if expected_seq is not None and seq < expected_seq:
        raise AuditChainError("external anchor ahead of ledger tip")
    if recover and (seq != expected_seq or tip != expected_hash):
        raise AuditChainError("external anchor must match ledger tip for checkpoint recovery")
    if after is not None and after > seq:
        raise AuditChainError("cursor ahead of ledger tip")
    return _summary(seq, tip), records


def _summary(seq: int, tip: str) -> Record:
    return {"entry_count": seq, "tip_seq": seq, "tip_hash": tip}


def latest_matching(
    ledger_path: Path | str, predicate: Callable[[Record], bool], *, lock_timeout: float
) -> Record | None:
    """Verify the entire chain while retaining only the latest matching entry."""
    path = Path(ledger_path)
    with _locked(path, lock_timeout) as directory, _open(directory, path.name) as stream:
        _, matches = _scan(stream, _anchor(directory, path.name), latest=predicate)
        return matches[0] if matches else None


def append(
    ledger_path: Path | str, event: str, actor: str, detail: Record | None = None, *, lock_timeout: float | None = None
) -> Record:
    """Verify the existing prefix before extending it."""
    path = Path(ledger_path)
    with _locked(path, lock_timeout) as directory, ExitStack() as stack:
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
        was_new = stream is None
        if stream is None:
            stream = stack.enter_context(_open(directory, path.name, flags | os.O_CREAT | os.O_EXCL))
        fd = stream.fileno()
        prior_size = 0 if was_new else os.fstat(fd).st_size
        try:
            view = memoryview(raw)
            written = 0
            while written < len(view):
                chunk = os.write(fd, view[written:])
                if chunk <= 0:
                    raise AuditChainError("short ledger write")
                written += chunk
            os.fsync(fd)
            if was_new:
                os.fsync(directory)
            _publish(directory, path.name, _summary(seq, record["entry_hash"]))
        except Exception as exc:
            rollback_err: Exception | None = None
            try:
                if was_new:
                    _rollback_unanchored(directory, path.name)
                elif _anchor(directory, path.name) == anchor:
                    # A final directory sync failure can leave the new checkpoint visible.
                    os.ftruncate(fd, prior_size)
                    os.fsync(fd)
            except (OSError, AuditChainError) as rb_exc:
                rollback_err = rb_exc
            if rollback_err is not None:
                raise AuditChainError(
                    "could not publish audit checkpoint and rollback failed; run recover with trusted anchor"
                ) from rollback_err
            raise AuditChainError("could not publish audit checkpoint") from exc
        return record


def _rollback_unanchored(directory: int, name: str) -> None:
    # The final directory sync can fail after the checkpoint is visible.
    try:
        os.stat(name + _SUFFIX, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        os.unlink(name, dir_fd=directory)
        os.fsync(directory)


def _read(
    directory: int,
    name: str,
    after: int | None = None,
    limit: int = 0,
    expected_seq: int | None = None,
    expected_hash: str | None = None,
    *,
    recover: bool = False,
) -> tuple[Record, list[Record]]:
    with _open(directory, name) as stream:
        return _scan(
            stream,
            _anchor(directory, name),
            after,
            limit,
            expected_seq,
            expected_hash,
            recover=recover,
        )


def verify(ledger_path: Path | str, expected_seq: int | None = None, expected_hash: str | None = None) -> Record:
    path = Path(ledger_path)
    with _locked(path) as directory:
        return _read(directory, path.name, expected_seq=expected_seq, expected_hash=expected_hash)[0]


def checkpoint(
    ledger_path: Path | str,
    expected_seq: int | None = None,
    expected_hash: str | None = None,
) -> Record:
    """Publish a checkpoint. Pass both expected_seq and expected_hash to recover an uncheckpointed tip."""
    recover_mode = expected_seq is not None or expected_hash is not None
    path = Path(ledger_path)
    with _locked(path) as directory:
        summary, _ = _read(
            directory,
            path.name,
            expected_seq=expected_seq,
            expected_hash=expected_hash,
            recover=recover_mode,
        )
        return _publish(directory, path.name, summary)


def recover(ledger_path: Path | str, expected_seq: int, expected_hash: str) -> Record:
    """Verify the prefix through a trusted external anchor, truncate any uncheckpointed tail, and republish.

    Pass expected_seq=0 and expected_hash="0"*64 to clear an unanchored failed first-append ledger.
    """
    if (
        type(expected_seq) is not int
        or expected_seq < 0
        or not isinstance(expected_hash, str)
        or not re.fullmatch("[0-9a-f]{64}", expected_hash)
    ):
        raise AuditChainError("anchor requires a nonnegative sequence and a lowercase 64-hex hash")
    if expected_seq == 0 and expected_hash != _GENESIS:
        raise AuditChainError("genesis recovery requires the all-zero hash")
    path = Path(ledger_path)
    with _locked(path) as directory:
        anchor = _anchor(directory, path.name)
        if expected_seq == 0:
            if anchor is not None:
                raise AuditChainError("recovery anchor behind published checkpoint")
            with _open(directory, path.name, os.O_RDONLY):
                pass
            os.unlink(path.name, dir_fd=directory)
            os.fsync(directory)
            return _summary(0, _GENESIS)
        with _open(directory, path.name, os.O_RDWR) as stream:
            if anchor is not None and expected_seq < anchor["tip_seq"]:
                raise AuditChainError("recovery anchor behind published checkpoint")
            seq, tip = 0, _GENESIS
            anchor_seen = anchor is None
            good_offset = 0
            while seq < expected_seq:
                raw = stream.readline(_LIMIT + 1)
                if not raw:
                    raise AuditChainError("external anchor ahead of ledger tip")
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
                if anchor is not None and seq == anchor["tip_seq"]:
                    if tip != anchor["tip_hash"]:
                        raise AuditChainError("checkpoint mismatch")
                    anchor_seen = True
                good_offset = stream.tell()
            if not anchor_seen:
                raise AuditChainError("empty or rolled back ledger")
            if tip != expected_hash:
                raise AuditChainError("external anchor mismatch")
            fd = stream.fileno()
            if os.fstat(fd).st_size > good_offset:
                os.ftruncate(fd, good_offset)
                os.fsync(fd)
            return _publish(directory, path.name, _summary(seq, tip))


def _publish(directory: int, name: str, summary: Record) -> Record:
    data = {"schema": 1, **summary, "created_at": int(time.time())}
    temp = ".audit-" + secrets.token_hex(16)
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as out:
            os.fchmod(fd, 0o600)
            out.write(_canonical(data) + b"\n")
            out.flush()
            os.fsync(fd)
        os.replace(temp, name + _SUFFIX, src_dir_fd=directory, dst_dir_fd=directory)
    except BaseException:
        os.unlink(temp, dir_fd=directory)
        raise
    os.fsync(directory)
    return data


def export_since(
    ledger_path: Path | str,
    after_seq: int = 0,
    limit: int = 1000,
    expected_seq: int | None = None,
    expected_hash: str | None = None,
) -> list[Record]:
    """Return a verified snapshot without reopening the ledger after verification."""
    if type(limit) is not int or not 1 <= limit <= 10_000:
        raise AuditChainError("export limit must be between 1 and 10000")
    if type(after_seq) is not int or after_seq < 0:
        raise AuditChainError("expected a nonnegative sequence")
    path = Path(ledger_path)
    with _locked(path) as directory:
        return _read(directory, path.name, after_seq, limit, expected_seq, expected_hash)[1]


def format_syslog_event(record: Record) -> str:
    """Return a single JSON message for an external forwarder."""
    return _canonical(record).decode("ascii")


def _emit(record: Record) -> None:
    # Keep JSON valid when output.write protects workflow command delimiters.
    output.write(sys.stdout, format_syslog_event(record).replace("::", r"\u003a\u003a"))


def run_cli(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="safo-audit-chain")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("append", "verify", "checkpoint", "recover", "export"):
        command = commands.add_parser(name)
        command.add_argument("--ledger", type=Path, required=True)
        if name in ("verify", "export", "checkpoint"):
            command.add_argument("--anchor-seq", type=int)
            command.add_argument("--anchor-hash")
        if name == "recover":
            command.add_argument("--anchor-seq", type=int, required=True)
            command.add_argument("--anchor-hash", required=True)
        if name == "export":
            command.add_argument("--limit", type=int, default=1000)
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
            for entry in export_since(args.ledger, args.after_seq, args.limit, args.anchor_seq, args.anchor_hash):
                _emit(entry)
            return 0
        if args.command == "append":
            detail = bounded.loads(args.detail, _LIMIT)
            if not isinstance(detail, dict):
                raise AuditChainError("expected a detail object")
            result = append(args.ledger, args.event, args.actor, detail)
        elif args.command == "checkpoint":
            result = checkpoint(args.ledger, args.anchor_seq, args.anchor_hash)
        elif args.command == "recover":
            result = recover(args.ledger, args.anchor_seq, args.anchor_hash)
        else:
            result = verify(args.ledger, args.anchor_seq, args.anchor_hash)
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
