# SPDX-License-Identifier: Apache-2.0
"""Portable hash-chained hunt ledger with pinned dir_fd I/O and independent head receipt (SAFO #1388 / SHIT #482)."""

from __future__ import annotations

import errno
import fcntl
import os
import secrets
import stat
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any

from safo import bounded
from safo.hunt_ledger_schema import (
    ATTACK_ID_RE,
    CLEAN_WORD_RE,
    COMPLETENESS_VALUES,
    COVERAGE_STATUSES,
    DATE_UTC_RE,
    ENVELOPE_KEYS,
    EVENT_TYPES,
    GENESIS_HASH,
    HEX64_RE,
    MAX_EXCERPT_CHARS,
    MAX_LEDGER_BYTES,
    MAX_LINE_BYTES,
    PAYLOAD_KEYS,
    RECEIPT_KEYS,
    SCHEMA_VERSION,
    SESSION_ID_RE,
    ZERO_CLAIM_RE,
    HuntLedgerError,
    HuntSchemaError,
    LedgerIntegrityError,
    RestrictedReadAuth,
    SensitiveDataError,
    UntrustedInstructionError,
    _ne,
    _req,
    _uint,
    assert_clean_payload,
    canonical_json,
    detect_sensitive,
    evaluate_fp_budget,
    event_digest,
    extract_restricted_findings,
    filter_ordinary_report,
    format_query_outcome,
    is_instruction_like,
    project_for_model,
    redact_sensitive,
    summarize_coverage,
    validate_attack_id,
    validate_payload,
)

__all__ = [
    "ATTACK_ID_RE",
    "CLEAN_WORD_RE",
    "COMPLETENESS_VALUES",
    "COVERAGE_STATUSES",
    "DATE_UTC_RE",
    "ENVELOPE_KEYS",
    "EVENT_TYPES",
    "GENESIS_HASH",
    "HEX64_RE",
    "MAX_EXCERPT_CHARS",
    "MAX_LEDGER_BYTES",
    "MAX_LINE_BYTES",
    "PAYLOAD_KEYS",
    "RECEIPT_KEYS",
    "SCHEMA_VERSION",
    "SESSION_ID_RE",
    "ZERO_CLAIM_RE",
    "HuntLedger",
    "HuntLedgerError",
    "HuntSchemaError",
    "LedgerIntegrityError",
    "RestrictedReadAuth",
    "SensitiveDataError",
    "UntrustedInstructionError",
    "assert_clean_payload",
    "canonical_json",
    "detect_sensitive",
    "evaluate_fp_budget",
    "event_digest",
    "extract_restricted_findings",
    "filter_ordinary_report",
    "format_query_outcome",
    "is_instruction_like",
    "project_for_model",
    "redact_sensitive",
    "summarize_coverage",
    "validate_attack_id",
    "validate_payload",
]

_MODE_FILE = stat.S_IRUSR | stat.S_IWUSR
_MODE_DIR = stat.S_IRWXU
_DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _open_verified_dir(
    path: Path, *, create: bool = False, expected_id: tuple[int, int] | None = None
) -> tuple[int, tuple[int, int]]:
    """Walk every path component from / with O_NOFOLLOW|O_DIRECTORY, rejecting symlinked ancestors."""
    _req(path.is_absolute(), "ledger directory path must be absolute", LedgerIntegrityError)
    parts = [p for p in path.parts if p != "/"]
    _req(bool(parts), "ledger directory cannot be root /", LedgerIntegrityError)
    cur_fd = os.open("/", _DIR_OPEN_FLAGS)
    try:
        for idx, comp in enumerate(parts):
            _req(comp not in ("", ".", ".."), "invalid directory path component", LedgerIntegrityError)
            is_leaf = idx == len(parts) - 1
            try:
                next_fd = os.open(comp, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            except FileNotFoundError as exc:
                if not create:
                    raise LedgerIntegrityError("ledger directory missing") from exc
                os.mkdir(comp, _MODE_DIR, dir_fd=cur_fd)
                os.fsync(cur_fd)
                next_fd = os.open(comp, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
                os.fchmod(next_fd, _MODE_DIR)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise LedgerIntegrityError("symlinked or non-directory ancestor rejected") from exc
                raise
            os.close(cur_fd)
            cur_fd = next_fd
            if is_leaf:
                st = os.fstat(cur_fd)
                ok = stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == _MODE_DIR
                _req(ok, "ledger dir must be a real owner-only rwx directory", LedgerIntegrityError)
                dir_id = (st.st_dev, st.st_ino)
                if expected_id is not None:
                    _req(dir_id == expected_id, "ledger directory identity changed (TOCTOU)", LedgerIntegrityError)
                return cur_fd, dir_id
        raise LedgerIntegrityError("unreachable directory walk")
    except BaseException:
        os.close(cur_fd)
        raise


def _verify_file_0600(fd: int) -> int:
    st = os.fstat(fd)
    ok = stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == _MODE_FILE
    _req(ok and st.st_nlink == 1, "file must be unshared regular owner-only rw", LedgerIntegrityError)
    return fd


def _open_0600(dir_fd: int, name: str, flags: int) -> int:
    try:
        fd = os.open(name, flags | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, _MODE_FILE, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise LedgerIntegrityError("symlink or non-regular ledger file rejected") from exc
        raise
    try:
        return _verify_file_0600(fd)
    except BaseException:
        os.close(fd)
        raise


def _lstat_entry(dir_fd: int, name: str) -> os.stat_result | None:
    try:
        st = os.lstat(name, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(st.st_mode):
        raise LedgerIntegrityError("symlink forbidden in ledger directory")
    if not stat.S_ISREG(st.st_mode):
        raise LedgerIntegrityError("non-regular file forbidden in ledger directory")
    return st


def _atomic_write(dir_fd: int, name: str, data: bytes) -> None:
    tmp_name = f".{name}.tmp.{secrets.token_hex(8)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    fd = os.open(tmp_name, flags, _MODE_FILE, dir_fd=dir_fd)
    try:
        os.fchmod(fd, _MODE_FILE)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:
        with suppress(FileNotFoundError):
            os.unlink(tmp_name, dir_fd=dir_fd)
        raise
    os.fsync(dir_fd)


class HuntLedger:
    """Append-only, hash-chained JSONL hunt ledger with pinned dir_fd I/O and independent head receipt."""

    def __init__(
        self,
        ledger_dir: Path,
        session_id: str,
        receipt_dir: Path | None = None,
        retention_until_utc: int = 0,
        legal_hold: bool = False,
    ) -> None:
        _req(bool(SESSION_ID_RE.fullmatch(session_id)) and _uint(retention_until_utc), "invalid session_id/retention")
        _req(type(legal_hold) is bool, "legal_hold must be bool")
        rdir = receipt_dir or ledger_dir
        self.session_id = session_id
        self.retention_until_utc = retention_until_utc
        self.legal_hold = legal_hold
        self._ledger_dir = ledger_dir
        self._receipt_dir = rdir
        self._ledger_name = f"{session_id}.jsonl"
        self._lock_name = f"{session_id}.lock"
        self._receipt_name = f"{session_id}.receipt.json"
        self.ledger_path = ledger_dir / self._ledger_name
        self.lock_path = ledger_dir / self._lock_name
        self.receipt_path = rdir / self._receipt_name
        lfd, self._ledger_dir_id = _open_verified_dir(ledger_dir, create=True)
        os.close(lfd)
        rfd, self._receipt_dir_id = _open_verified_dir(rdir, create=True)
        os.close(rfd)

    @contextmanager
    def _locked(self) -> Iterator[tuple[int, int]]:
        lfd, _ = _open_verified_dir(self._ledger_dir, expected_id=self._ledger_dir_id)
        rfd: int | None = None
        try:
            if self._receipt_dir == self._ledger_dir:
                rfd = lfd
            else:
                rfd, _ = _open_verified_dir(self._receipt_dir, expected_id=self._receipt_dir_id)
            with os.fdopen(_open_0600(lfd, self._lock_name, os.O_RDWR | os.O_CREAT), "r+b") as fh:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
                yield lfd, rfd
        finally:
            if rfd is not None and rfd != lfd:
                os.close(rfd)
            os.close(lfd)

    def _load(self, raw: bytes, keys: frozenset[str], label: str) -> dict[str, Any]:
        try:
            d = bounded.loads(raw, MAX_LINE_BYTES)
        except (ValueError, UnicodeError) as exc:
            raise LedgerIntegrityError(f"invalid JSON in {label}") from exc
        _req(isinstance(d, dict) and set(d) == keys and raw == canonical_json(d), f"bad {label}", LedgerIntegrityError)
        return {str(k): v for k, v in d.items()}

    def _read_receipt(self, rfd: int) -> dict[str, Any] | None:
        if _lstat_entry(rfd, self._receipt_name) is None:
            return None
        with os.fdopen(_open_0600(rfd, self._receipt_name, os.O_RDONLY), "rb") as fh:
            rraw = fh.read(MAX_LINE_BYTES + 1)
        _req(0 < len(rraw) <= MAX_LINE_BYTES and rraw.endswith(b"\n"), "corrupt receipt", LedgerIntegrityError)
        r = self._load(rraw[:-1], RECEIPT_KEYS, "head receipt")
        ok = type(r["schema_version"]) is int and r["schema_version"] == SCHEMA_VERSION
        ok = ok and r["session_id"] == self.session_id and _uint(r["head_seq"]) and r["head_seq"] >= 1
        ok = ok and _uint(r["entry_count"]) and r["entry_count"] == r["head_seq"] and _uint(r["updated_utc"])
        ok = ok and _uint(r["retention_until_utc"]) and type(r["legal_hold"]) is bool
        ok = ok and isinstance(r["head_hash"], str) and bool(HEX64_RE.fullmatch(r["head_hash"]))
        _req(ok, "bad receipt", LedgerIntegrityError)
        return r

    def _read_chain(self, lfd: int) -> list[dict[str, Any]]:
        with os.fdopen(_open_0600(lfd, self._ledger_name, os.O_RDONLY), "rb") as fh:
            raw = fh.read(MAX_LEDGER_BYTES + 1)
        _req(0 < len(raw) <= MAX_LEDGER_BYTES and raw.endswith(b"\n"), "ledger truncated/empty", LedgerIntegrityError)
        events: list[dict[str, Any]] = []
        prev, prev_hold, prev_ret = GENESIS_HASH, False, 0
        for idx, lb in enumerate(raw.split(b"\n")[:-1], start=1):
            _req(0 < len(lb) <= MAX_LINE_BYTES, f"bad line size at seq {idx}", LedgerIntegrityError)
            e = self._load(lb, ENVELOPE_KEYS, f"seq {idx}")
            ok = type(e["schema_version"]) is int and e["schema_version"] == SCHEMA_VERSION
            ok = ok and e["session_id"] == self.session_id and type(e["seq"]) is int and e["seq"] == idx
            ok = ok and _uint(e["utc_ts"]) and _ne(e["actor_alias"]) and _ne(e["operation_id"])
            ok = ok and e["event_type"] in EVENT_TYPES and isinstance(e["payload"], dict)
            ok = ok and type(e["legal_hold"]) is bool and _uint(e["retention_until_utc"])
            ok = ok and (not prev_hold or e["legal_hold"]) and e["retention_until_utc"] >= prev_ret
            ok = ok and e["prev_hash"] == prev and e["event_hash"] == event_digest(e)
            ok = ok and isinstance(e["policy_digest"], str) and bool(HEX64_RE.fullmatch(e["policy_digest"]))
            _req(ok, f"hash chain or envelope mismatch at seq {idx}", LedgerIntegrityError)
            try:
                assert_clean_payload({"actor_alias": e["actor_alias"], "operation_id": e["operation_id"]})
                validate_payload(e["event_type"], e["payload"])
            except HuntLedgerError as exc:
                raise LedgerIntegrityError(f"invalid event metadata or payload at seq {idx}") from exc
            prev, prev_hold, prev_ret = e["event_hash"], e["legal_hold"], e["retention_until_utc"]
            events.append(e)
        return events

    def _verify_locked(self, lfd: int, rfd: int) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
        rcpt = self._read_receipt(rfd)
        if _lstat_entry(lfd, self._ledger_name) is None:
            _req(rcpt is None, "ledger missing while head receipt exists", LedgerIntegrityError)
            return [], None
        if rcpt is None:
            raise LedgerIntegrityError("independent head receipt unavailable for existing ledger")
        events = self._read_chain(lfd)
        h = events[-1]
        ok_h = (
            len(events) == rcpt["entry_count"]
            and h["seq"] == rcpt["head_seq"]
            and h["event_hash"] == rcpt["head_hash"]
            and rcpt["updated_utc"] == h["utc_ts"]
            and rcpt["retention_until_utc"] == h["retention_until_utc"]
            and rcpt["legal_hold"] == h["legal_hold"]
        )
        _req(ok_h, "ledger head or receipt metadata mismatch", LedgerIntegrityError)
        return events, rcpt

    def _write_receipt(
        self, rfd: int, seq: int, head_hash: str, utc_ts: int, retention: int, hold: bool
    ) -> dict[str, Any]:
        rcpt: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "session_id": self.session_id,
            "head_seq": seq,
            "head_hash": head_hash,
            "entry_count": seq,
            "updated_utc": utc_ts,
            "retention_until_utc": retention,
            "legal_hold": hold,
        }
        _atomic_write(rfd, self._receipt_name, canonical_json(rcpt) + b"\n")
        return rcpt

    def append(
        self,
        event_type: str,
        payload: Mapping[str, Any],
        actor_alias: str,
        operation_id: str,
        policy_digest: str,
        utc_ts: int,
    ) -> dict[str, Any]:
        """Validate, hash-chain, fsync, and commit an event plus atomic independent head receipt."""
        ok_m = _ne(actor_alias) and _ne(operation_id) and isinstance(policy_digest, str) and _uint(utc_ts)
        _req(ok_m and bool(HEX64_RE.fullmatch(policy_digest)), "invalid envelope metadata")
        assert_clean_payload({"actor_alias": actor_alias, "operation_id": operation_id})
        validate_payload(event_type, payload)
        with self._locked() as (lfd, rfd):
            events, prev_rcpt = self._verify_locked(lfd, rfd)
            if prev_rcpt is not None:
                if prev_rcpt["legal_hold"] and not self.legal_hold:
                    raise LedgerIntegrityError("cannot downgrade legal_hold on existing ledger")
                if self.retention_until_utc < prev_rcpt["retention_until_utc"]:
                    raise LedgerIntegrityError("cannot lower retention_until_utc on existing ledger")
            seq = len(events) + 1
            prev = events[-1]["event_hash"] if events else GENESIS_HASH
            rec: dict[str, Any] = {
                "schema_version": SCHEMA_VERSION,
                "session_id": self.session_id,
                "seq": seq,
                "utc_ts": utc_ts,
                "actor_alias": actor_alias,
                "operation_id": operation_id,
                "event_type": event_type,
                "policy_digest": policy_digest,
                "retention_until_utc": self.retention_until_utc,
                "legal_hold": self.legal_hold,
                "payload": dict(payload),
                "prev_hash": prev,
            }
            rec["event_hash"] = event_digest(rec)
            line = canonical_json(rec) + b"\n"
            _req(len(line) <= MAX_LINE_BYTES, "serialized ledger event exceeds MAX_LINE_BYTES")
            st = _lstat_entry(lfd, self._ledger_name)
            cur_size = st.st_size if st is not None else 0
            _req(
                cur_size + len(line) <= MAX_LEDGER_BYTES, "ledger append exceeds MAX_LEDGER_BYTES", LedgerIntegrityError
            )
            with os.fdopen(_open_0600(lfd, self._ledger_name, os.O_WRONLY | os.O_CREAT | os.O_APPEND), "ab") as fh:
                fh.write(line)
                fh.flush()
                os.fsync(fh.fileno())
            if st is None:
                os.fsync(lfd)
            self._write_receipt(rfd, seq, rec["event_hash"], utc_ts, self.retention_until_utc, self.legal_hold)
            return rec

    def record_instruction_finding(
        self, *, evidence_id: str, line_number: int, finding_type: str, raw_line: str, **meta: Any
    ) -> dict[str, Any]:
        """Record instruction-like log text as a restricted, canary-redacted untrusted_data finding."""
        p: dict[str, Any] = {
            "evidence_id": evidence_id,
            "line_number": line_number,
            "finding_type": finding_type,
            "untrusted_data": True,
            "restricted": True,
            "sanitized_excerpt": redact_sensitive(raw_line)[:MAX_EXCERPT_CHARS],
        }
        return self.append(event_type="instruction_finding", payload=p, **meta)

    def verify(self, *, now_utc: int | None = None) -> dict[str, Any]:
        """Verify ledger chain, permissions, independent head receipt, and retention schedule (fail-closed)."""
        if now_utc is not None:
            _req(_uint(now_utc), "now_utc must be a non-negative integer")
        with self._locked() as (lfd, rfd):
            events, rcpt = self._verify_locked(lfd, rfd)
            overdue = rcpt is not None and now_utc is not None and 0 < rcpt["retention_until_utc"] < now_utc
            _req(not overdue, "ledger retention review is overdue", LedgerIntegrityError)
            h = events[-1] if events else None
            return {
                "session_id": self.session_id,
                "entry_count": len(events),
                "events": events,
                "head_seq": h["seq"] if h else 0,
                "head_hash": h["event_hash"] if h else GENESIS_HASH,
                "receipt": rcpt,
            }

    def recover_receipt(self) -> dict[str, Any]:
        """Operator-invoked bounded crash recovery for exactly 1 fsynced-but-unreceipted trailing event."""
        with self._locked() as (lfd, rfd):
            _req(_lstat_entry(lfd, self._ledger_name) is not None, "no ledger to recover", LedgerIntegrityError)
            prev_rcpt = self._read_receipt(rfd)
            events = self._read_chain(lfd)
            if prev_rcpt is None:
                _req(
                    len(events) == 1 and events[0]["seq"] == 1,
                    "cannot recover >1 unreceipted genesis entries",
                    LedgerIntegrityError,
                )
            else:
                pseq = prev_rcpt["head_seq"]
                ok_prefix = len(events) == pseq + 1 and events[pseq - 1]["event_hash"] == prev_rcpt["head_hash"]
                _req(
                    ok_prefix,
                    "refusing recovery: ledger does not extend previous receipt by exactly 1 event",
                    LedgerIntegrityError,
                )
            head = events[-1]
            validate_payload(head["event_type"], head["payload"])
            rec_hold = bool(head["legal_hold"]) or (bool(prev_rcpt["legal_hold"]) if prev_rcpt else False)
            rec_ret = max(int(head["retention_until_utc"]), int(prev_rcpt["retention_until_utc"]) if prev_rcpt else 0)
            if rec_hold and not self.legal_hold:
                raise LedgerIntegrityError("cannot downgrade legal_hold during recovery")
            if self.retention_until_utc < rec_ret:
                raise LedgerIntegrityError("cannot lower retention_until_utc during recovery")
            return self._write_receipt(
                rfd, head["seq"], head["event_hash"], head["utc_ts"], head["retention_until_utc"], head["legal_hold"]
            )

    def read_restricted_findings(
        self,
        *,
        auth: RestrictedReadAuth,
        authorizer: Callable[[RestrictedReadAuth], bool],
    ) -> list[dict[str, Any]]:
        """Read restricted instruction_finding excerpts only with explicit authorizer approval."""
        return extract_restricted_findings(
            self.verify()["events"], auth=auth, authorizer=authorizer, expected_session_id=self.session_id
        )

    def dispose(self, *, now_utc: int) -> None:
        """Verify and securely dispose ledger + receipt only when past retention and not under legal_hold."""
        _req(_uint(now_utc), "now_utc must be a non-negative integer")
        with self._locked() as (lfd, rfd):
            _, rcpt = self._verify_locked(lfd, rfd)
            if rcpt is not None:
                ok_d = not rcpt["legal_hold"] and 0 < rcpt["retention_until_utc"] <= now_utc
                _req(ok_d, "refusing disposal under legal_hold or before retention", LedgerIntegrityError)
                os.unlink(self._ledger_name, dir_fd=lfd)
                os.unlink(self._receipt_name, dir_fd=rfd)
                os.fsync(lfd)
                if rfd != lfd:
                    os.fsync(rfd)
