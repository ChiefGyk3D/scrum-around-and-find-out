# SPDX-License-Identifier: Apache-2.0
"""Hardware-signed task leases. Only consume_lease commits an authorization."""

from __future__ import annotations

import hashlib
import json
import os
import pwd
import re
import secrets
import stat
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import TYPE_CHECKING, Any

from safo import bounded, geminisign, output

if TYPE_CHECKING:
    from safo.approvalbroker.lease_signer import LeaseSigner

# lease_cli.dispatch handles approve consume ID --scope branch-push --issue REF.
# Paid overflow scopes cover Kimi (#1358), SubQ (#1389) and OpenRouter (#1399).
# repo-add requires single-use hardware-key approval. Merges, guard edits and
# production secrets never accept leases.
ALLOWED_LEASE_SCOPES = frozenset({"kimi-api-overflow", "subq-api-overflow", "openrouter-api-overflow", "branch-push"})
FORBIDDEN_LEASE_SCOPES = frozenset({"merge", "guard-edit", "prd-secrets", "exemptions", "admin", "*"})
SSH_WRITE_SCOPE_RE = re.compile(r"ssh-write:[a-z0-9][a-z0-9_-]{0,31}")
_ID = re.compile("[0-9a-f]{32}")
_ISSUE = re.compile(r"(?=[^/]{1,39}/)[A-Za-z0-9](?:-?[A-Za-z0-9])*/(?!\.{1,2}#)[A-Za-z0-9_.-]{1,100}#[1-9][0-9]{0,17}")
_SIGNED = {
    "subject_uid",
    "lease_id",
    "scope",
    "issues",
    "created_at",
    "expires_at",
    "budget_usd_cap",
    "max_calls",
    "note_sha256",
}
_FIELDS = _SIGNED | {"revoked_at", "budget_usd_spent", "calls_used", "signer_meta"}
_META = {"canonical_digest", "signature", "key_fingerprint", "firmware_generation"}
_BROKER_DIRECTORY = Path("/var/lib/safo-approval-broker")
_LIMIT = 64 * 1024
_MAX = 2**53 - 1
Record = dict[str, Any]


class LeaseError(ValueError):
    """Fixed failure reason safe to show on a terminal."""


def _canonical(data: Record) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _payload(record: Record) -> bytes:
    return _canonical({"purpose": "safo-lease-v1", **{key: record[key] for key in _SIGNED}})


def _usd(text: str) -> int:
    if type(text) is not str or not re.fullmatch(r"(?:0|[1-9][0-9]{0,9})(?:\.[0-9]{1,6})?", text):
        raise LeaseError("invalid USD amount")
    dollars, _, fraction = text.partition(".")
    amount = int(dollars) * 1_000_000 + int(fraction.ljust(6, "0"))
    if amount > _MAX:
        raise LeaseError("USD amount too large")
    return amount


def _seconds(ttl: str) -> int:
    if type(ttl) is not str or not re.fullmatch("[1-9][0-9]{0,8}[smh]", ttl):
        raise LeaseError("invalid lease TTL")
    return int(ttl[:-1]) * {"s": 1, "m": 60, "h": 3600}[ttl[-1]]


def is_allowed_lease_scope(value: Any) -> bool:
    """True for static brokered scopes and strictly-shaped dynamic ssh-write:<alias> scopes."""
    return (
        type(value) is str
        and value not in FORBIDDEN_LEASE_SCOPES
        and (value in ALLOWED_LEASE_SCOPES or bool(SSH_WRITE_SCOPE_RE.fullmatch(value)))
    )


def _scope(value: str) -> None:
    if not is_allowed_lease_scope(value):
        raise LeaseError("forbidden or unknown lease scope")


def _scopes(values: list[str]) -> list[str]:
    if type(values) is not list or not 1 <= len(values) <= 128:
        raise LeaseError("expected lease scopes")
    for value in values:
        _scope(value)
    return sorted(set(values))


def _issues(values: list[str]) -> list[str]:
    if type(values) is not list or not 1 <= len(values) <= 128:
        raise LeaseError("expected lease issues")
    if any(type(value) is not str or not _ISSUE.fullmatch(value) for value in values):
        raise LeaseError("invalid lease issue")
    return sorted(set(values))


def _validate(record: Record, lease_id: str, max_ttl: int, subject_uid: int) -> None:
    if type(record) is not dict or record.keys() != _FIELDS or record["lease_id"] != lease_id:
        raise LeaseError("invalid lease schema")
    if type(record["subject_uid"]) is not int or record["subject_uid"] != subject_uid:
        raise LeaseError("lease subject UID mismatch")
    if record["scope"] != _scopes(record["scope"]) or record["issues"] != _issues(record["issues"]):
        raise LeaseError("invalid scope or issue list")
    note = record["note_sha256"]
    if note is not None and (type(note) is not str or not re.fullmatch("[0-9a-f]{64}", note)):
        raise LeaseError("invalid lease note digest")
    for key in ("created_at", "expires_at", "budget_usd_cap", "budget_usd_spent", "max_calls", "calls_used"):
        if type(record[key]) is not int or not 0 <= record[key] <= _MAX:
            raise LeaseError("invalid lease integer")
    if not 0 < record["expires_at"] - record["created_at"] <= max_ttl:
        raise LeaseError("lease TTL outside policy")
    revoked = record["revoked_at"]
    if revoked is not None and (type(revoked) is not int or not record["created_at"] <= revoked <= _MAX):
        raise LeaseError("invalid revocation timestamp")
    if record["budget_usd_spent"] > record["budget_usd_cap"]:
        raise LeaseError("invalid lease budget")
    if record["max_calls"] == 0 or record["calls_used"] > record["max_calls"]:
        raise LeaseError("invalid lease call limit")


def _check_metadata(record: Record) -> None:
    meta = record["signer_meta"]
    payload = _payload(record)
    if (
        type(meta) is not dict
        or meta.keys() != _META
        or any(type(value) is not str or not value.strip() for value in meta.values())
        or meta["firmware_generation"] not in {"5.7", "5.8", "pre-5.8"}
        or not geminisign.FINGERPRINT.fullmatch(meta["key_fingerprint"])
        or meta["canonical_digest"] != hashlib.sha256(payload).hexdigest()
    ):
        raise LeaseError("invalid lease signature")


def validate_record(record: Record) -> None:
    """Validate the schema and digest of a broker reply for this caller."""
    lease_id = record.get("lease_id") if type(record) is dict else None
    if type(lease_id) is not str or not _ID.fullmatch(lease_id):
        raise LeaseError("invalid lease ID")
    _validate(record, lease_id, 43200, os.geteuid())
    _check_metadata(record)


def signed_grant(
    signer: LeaseSigner,
    scope: str | list[str],
    issues: list[str],
    ttl: str,
    budget_usd: str,
    max_calls: int,
    note: str | None = None,
    *,
    max_ttl_seconds: int = 43200,
) -> Record:
    """Sign on the interactive client without opening or creating lease state."""
    if type(max_ttl_seconds) is not int or not 0 < max_ttl_seconds <= _MAX:
        raise LeaseError("invalid maximum lease TTL")
    lease_id = secrets.token_hex(16)
    if note is not None and (type(note) is not str or len(note) > 4096):
        raise LeaseError("invalid lease note")
    now = int(time.time())
    record: Record = {
        "lease_id": lease_id,
        "subject_uid": os.geteuid(),
        "scope": _scopes([scope] if isinstance(scope, str) else scope),
        "issues": _issues(issues),
        "created_at": now,
        "expires_at": now + _seconds(ttl),
        "revoked_at": None,
        "budget_usd_cap": _usd(budget_usd),
        "budget_usd_spent": 0,
        "max_calls": max_calls,
        "calls_used": 0,
        "note_sha256": None if note is None else hashlib.sha256(note.encode()).hexdigest(),
        "signer_meta": None,
    }
    _validate(record, lease_id, max_ttl_seconds, os.geteuid())
    try:
        record["signer_meta"] = signer.sign(_payload(record))
    except (ValueError, OSError):
        raise LeaseError("lease signing unavailable") from None
    return record


def _check_broker_directory(directory: Path, uid: int) -> None:
    if directory != _BROKER_DIRECTORY or os.geteuid() != uid:
        raise LeaseError("invalid broker storage identity")
    try:
        for parent in reversed(directory.parents):
            info = parent.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                raise LeaseError("unsafe broker storage ancestor")
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
            raise LeaseError("expected private broker storage")
    except OSError:
        raise LeaseError("broker storage unavailable") from None


def broker_store(peer_uid: int) -> LeaseStore:
    """Server only. The caller supplies the kernel-authenticated socket peer UID."""
    from safo.approvalbroker.client import DEFAULT_PEER_USER
    from safo.approvalbroker.lease_signer import HardwareSigner

    uid = os.geteuid()
    if type(peer_uid) is not int or not 0 < peer_uid < 2**32 - 1 or peer_uid == uid:
        raise LeaseError("lease store requires a separate broker UID")
    try:
        if uid != 0 and uid != pwd.getpwnam(DEFAULT_PEER_USER).pw_uid:
            raise LeaseError("unexpected lease broker UID")
    except (KeyError, OSError):
        raise LeaseError("lease broker account unavailable") from None
    _check_broker_directory(_BROKER_DIRECTORY, uid)
    store = LeaseStore(_BROKER_DIRECTORY / str(peer_uid), HardwareSigner())
    store._subject_uid = peer_uid
    store._broker_uid = uid
    return store


class LeaseStore:
    # The guard imports lease validation through the broker client. Keep the
    # argparse dependencies of audit_chain and key_ux local to storage operations.
    def __init__(
        self,
        directory: Path,
        signer: LeaseSigner,
        *,
        max_ttl_seconds: int = 43200,
        lock_timeout: float = 2.0,
        allow_same_uid_for_tests: bool = False,
    ):
        if type(max_ttl_seconds) is not int or not 0 < max_ttl_seconds <= _MAX:
            raise LeaseError("invalid maximum lease TTL")
        if type(lock_timeout) not in (int, float) or not 0 <= lock_timeout <= 60:
            raise LeaseError("invalid lock timeout")
        self.directory = directory.absolute()
        self.ledger = self.directory / "audit.jsonl"
        self.signer = signer
        self.max_ttl_seconds = max_ttl_seconds
        self.lock_timeout = lock_timeout
        self._broker_uid: int | None = None
        self._subject_uid = os.geteuid()
        self._test_only = allow_same_uid_for_tests is True
        if self._test_only:
            output.write(sys.stderr, "WARNING: same-UID lease store enabled for tests only")

    def _require_access(self) -> None:
        if self._test_only:
            return
        if self._broker_uid is None:
            raise LeaseError("lease store requires a separate broker UID")
        if self.directory != _BROKER_DIRECTORY / str(self._subject_uid):
            raise LeaseError("invalid lease directory")
        _check_broker_directory(_BROKER_DIRECTORY, self._broker_uid)

    def _audit(self, event: str, detail: Record) -> None:
        from safo import audit_chain

        try:
            audit_chain.append(self.ledger, "lease." + event, "safo", detail, lock_timeout=self.lock_timeout)
        except audit_chain.AuditChainError:
            raise LeaseError("lease audit unavailable") from None

    @contextmanager
    def _operation(self, action: str, lease_id: str | None = None) -> Iterator[int]:
        from safo import audit_chain, key_ux

        self._require_access()
        try:
            with key_ux._replay_directory(self.directory) as root:
                if stat.S_IMODE(os.fstat(root).st_mode) != 0o700:
                    raise LeaseError("lease directory requires mode 0700")
                valid_id = type(lease_id) is str and bool(_ID.fullmatch(lease_id))
                try:
                    if action != "list" and not valid_id:
                        raise LeaseError("invalid lease ID")
                    yield root
                except (OSError, ValueError, TypeError, RecursionError, OverflowError, audit_chain.AuditChainError):
                    self._audit("refuse", {"action": action, "lease_id": lease_id if valid_id else None})
                    raise
        except LeaseError:
            raise
        except (OSError, ValueError, TypeError, RecursionError, OverflowError, audit_chain.AuditChainError):
            raise LeaseError("lease verification or storage unavailable") from None

    @contextmanager
    def _lock(self, root: int, lease_id: str, *, new: bool = False) -> Iterator[None]:
        from safo import audit_chain, key_ux

        flags = os.O_RDWR | (os.O_CREAT | os.O_EXCL if new else 0)
        with key_ux._private_fd(lease_id + ".lock", flags, root) as fd:
            audit_chain.lock_exclusive(fd, self.lock_timeout)
            yield

    def _verify_signature(self, record: Record) -> None:
        _check_metadata(record)
        if self.signer.verify(_payload(record), record["signer_meta"].copy()) is not True:
            raise LeaseError("invalid lease signature")

    def _read(self, root: int, lease_id: str) -> Record:
        from safo import audit_chain, key_ux

        with key_ux._private_fd(lease_id + ".json", os.O_RDONLY, root) as fd:
            raw = key_ux._read_fd(fd, _LIMIT)
        record: Record = bounded.loads(raw, _LIMIT)
        _validate(record, lease_id, self.max_ttl_seconds, self._subject_uid)
        if raw != _canonical(record) + b"\n":
            raise LeaseError("invalid lease encoding")
        self._verify_signature(record)
        latest = audit_chain.latest_matching(
            self.ledger,
            lambda row: (
                row["event"] in {"lease.grant", "lease.consume", "lease.revoke"}
                and row["detail"].get("lease_id") == lease_id
            ),
            lock_timeout=self.lock_timeout,
        )
        if latest is None or latest["detail"].get("state_sha256") != hashlib.sha256(raw).hexdigest():
            raise LeaseError("lease state disagrees with audit")
        return record

    def _publish(self, root: int, record: Record, action: str, **detail: Any) -> None:
        from safo import key_ux

        raw = _canonical(record) + b"\n"
        if len(raw) > _LIMIT:
            raise LeaseError("lease too large")
        lease_id = record["lease_id"]
        name = lease_id + ".json"
        temp = "." + secrets.token_hex(16) + ".tmp"
        with key_ux._private_fd(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, root) as fd:
            try:
                with os.fdopen(fd, "wb", closefd=False) as stream:
                    stream.write(raw)
                os.fsync(fd)
                # Commit audit first. Interrupted publication leaves the older state unusable.
                self._audit(action, {"lease_id": lease_id, "state_sha256": hashlib.sha256(raw).hexdigest(), **detail})
                if action == "grant":
                    os.link(temp, name, src_dir_fd=root, dst_dir_fd=root, follow_symlinks=False)
                    os.unlink(temp, dir_fd=root)
                else:
                    os.replace(temp, name, src_dir_fd=root, dst_dir_fd=root)
                os.fsync(root)
            finally:
                with suppress(FileNotFoundError):
                    os.unlink(temp, dir_fd=root)

    def grant(
        self,
        scope: str | list[str],
        issues: list[str],
        ttl: str,
        budget_usd: str,
        max_calls: int,
        note: str | None = None,
    ) -> Record:
        self._require_access()
        record = signed_grant(
            self.signer, scope, issues, ttl, budget_usd, max_calls, note, max_ttl_seconds=self.max_ttl_seconds
        )
        return self.import_grant(record)

    def import_grant(self, record: Record) -> Record:
        """Accept a new signed grant once, never importing mutable state from the caller."""
        from safo import audit_chain

        lease_id = record.get("lease_id", "") if type(record) is dict else ""
        with self._operation("grant", lease_id) as root:
            _validate(record, lease_id, self.max_ttl_seconds, self._subject_uid)
            if record["calls_used"] or record["budget_usd_spent"] or record["revoked_at"] is not None:
                raise LeaseError("expected a pristine lease grant")
            self._verify_signature(record)
            self._active(record)
            with self._lock(root, lease_id, new=True):
                # The exclusive lock prevents concurrent grants. Preserve the audit
                # history as a second check if the original files were removed.
                if (
                    self.ledger.exists()
                    and audit_chain.latest_matching(
                        self.ledger,
                        lambda row: row["event"] == "lease.grant" and row["detail"].get("lease_id") == lease_id,
                        lock_timeout=self.lock_timeout,
                    )
                    is not None
                ):
                    raise LeaseError("lease ID already granted")
                self._active(record)
                self._publish(root, record, "grant")
            return record

    @staticmethod
    def _active(record: Record) -> None:
        if record["revoked_at"] is not None:
            raise LeaseError("lease revoked")
        if not record["created_at"] <= int(time.time()) < record["expires_at"]:
            raise LeaseError("lease expired or not yet valid")

    def _use(self, lease_id: str, scope: str, issue: str, cost_usd: str, *, consume: bool) -> Record:
        action = "consume" if consume else "verify"
        with self._operation(action, lease_id) as root, self._lock(root, lease_id):
            _scope(scope)
            _issues([issue])
            cost = _usd(cost_usd)
            record = self._read(root, lease_id)
            self._active(record)
            if scope not in record["scope"] or issue not in record["issues"]:
                raise LeaseError("lease scope or issue mismatch")
            if record["calls_used"] >= record["max_calls"]:
                raise LeaseError("lease call limit exhausted")
            if record["budget_usd_spent"] + cost > record["budget_usd_cap"]:
                raise LeaseError("lease budget exceeded")
            if consume:
                record["calls_used"] += 1
                record["budget_usd_spent"] += cost
                self._publish(root, record, action, scope=scope, issue=issue, cost_usd=cost)
            return record

    def verify(self, lease_id: str, scope: str, issue: str, cost_usd: str = "0") -> Record:
        """Inspect eligibility. A successful check reserves nothing."""
        return self._use(lease_id, scope, issue, cost_usd, consume=False)

    def consume_lease(self, lease_id: str, scope: str, issue: str, cost_usd: str = "0") -> Record:
        return self._use(lease_id, scope, issue, cost_usd, consume=True)

    def revoke(self, lease_id: str) -> Record:
        with self._operation("revoke", lease_id) as root, self._lock(root, lease_id):
            record = self._read(root, lease_id)
            if record["revoked_at"] is None:
                record["revoked_at"] = int(time.time())
                _validate(record, lease_id, self.max_ttl_seconds, self._subject_uid)
                self._publish(root, record, "revoke")
            return record

    def list(self) -> list[Record]:
        with self._operation("list") as root:
            records = []
            for name in sorted(os.listdir(root)):
                if name.endswith(".json") and _ID.fullmatch(name[:-5]):
                    with self._lock(root, name[:-5]):
                        records.append(self._read(root, name[:-5]))
            return records
