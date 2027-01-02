# SPDX-License-Identifier: Apache-2.0
"""Copy-only, TOCTOU-hardened evidence preservation and manifest verification (Refs #1388).

Portable contract shared by SAFO and SHIT: walks path components with O_NOFOLLOW, enforces
source-root confinement and single-mount st_dev invariants, opens leaves with O_NONBLOCK,
requires single-link regular files, verifies pre/post fstat snapshots and byte counts, writes
exclusive 0600 opaque copies in 0700 staging directories, and seals/re-hashes an exact canonical
JSON manifest before releasing any result.
"""

from __future__ import annotations

import contextlib
import dataclasses
import fcntl
import hashlib
import json
import os
import re
import secrets
import stat
import time
from pathlib import Path
from typing import Any

from safo import bounded
from safo.errors import SafoError

SCHEMA_VERSION = 1
MANIFEST_FILENAME = "manifest.json"
DEFAULT_MAX_FILE_BYTES = 20 * 1024 * 1024
DEFAULT_MAX_STAGING_BYTES = 100 * 1024 * 1024
DEFAULT_MAX_FILES = 256
DEFAULT_MAX_MANIFEST_BYTES = 1 * 1024 * 1024
CHUNK_SIZE = 65_536

DIR_MODE = stat.S_IRWXU
FILE_MODE = stat.S_IRUSR | stat.S_IWUSR
_DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_CREATE_EXCL_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
_VIRTUAL_FS_ROOTS = frozenset({"proc", "sys", "dev"})

_ARTIFACT_ID_RE = re.compile(r"^[a-f0-9]{16,64}$")
_ALIAS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
_MANIFEST_KEYS = frozenset({"schema_version", "artifacts", "manifest_sha256"})
_ARTIFACT_KEYS = frozenset({"artifact_id", "source_alias", "filename", "size_bytes", "sha256", "preserved_at_utc"})


class EvidenceError(SafoError):
    """Base error for evidence preservation and custody verification failures."""


class EvidenceQuotaError(EvidenceError):
    """Raised when a file or staging directory exceeds configured byte or count caps."""


class EvidenceIntegrityError(EvidenceError):
    """Raised when a source mutates mid-read or a preserved copy/manifest fails verification."""


class CustodyRecoveryError(EvidenceError):
    """Raised when post-commit rollback fails and staging custody requires operator recovery."""


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


@dataclasses.dataclass(frozen=True)
class EvidenceQuota:
    """Byte and count limits enforced before and during evidence preservation."""

    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
    max_staging_bytes: int = DEFAULT_MAX_STAGING_BYTES
    max_files: int = DEFAULT_MAX_FILES

    def __post_init__(self) -> None:
        if any(not _is_int(v) or v <= 0 for v in (self.max_file_bytes, self.max_staging_bytes, self.max_files)):
            raise EvidenceError("quota limits must be positive integers")
        if self.max_file_bytes > self.max_staging_bytes:
            raise EvidenceError("max_file_bytes cannot exceed max_staging_bytes")


@dataclasses.dataclass(frozen=True)
class PreservedArtifact:
    """Metadata for one preserved copy recorded in manifest.json."""

    artifact_id: str
    source_alias: str
    filename: str
    size_bytes: int
    sha256: str
    preserved_at_utc: int


@dataclasses.dataclass(frozen=True)
class EvidenceManifest:
    """Verified contents of a staging directory manifest."""

    schema_version: int
    artifacts: tuple[PreservedArtifact, ...]
    manifest_sha256: str


def _canonical_json(payload: Any) -> bytes:
    opts: dict[str, Any] = {"sort_keys": True, "separators": (",", ":"), "ensure_ascii": True, "allow_nan": False}
    return json.dumps(payload, **opts).encode("ascii")


def _reject_floats(value: Any) -> None:
    if isinstance(value, float):
        raise EvidenceIntegrityError("manifest must not contain floating-point numbers")
    if isinstance(value, dict | list):
        for item in value.values() if isinstance(value, dict) else value:
            _reject_floats(item)


def _parse_manifest_bytes(raw: bytes) -> dict[str, Any]:
    try:
        parsed = bounded.loads(raw, limit=DEFAULT_MAX_MANIFEST_BYTES)
    except bounded.DuplicateKeyError as exc:
        raise EvidenceIntegrityError("manifest contains duplicate JSON keys") from exc
    except (UnicodeDecodeError, ValueError, SafoError) as exc:
        raise EvidenceIntegrityError("manifest is not valid canonical JSON") from exc
    _reject_floats(parsed)
    if not isinstance(parsed, dict):
        raise EvidenceIntegrityError("manifest root must be a JSON object")
    if raw != _canonical_json(parsed):
        raise EvidenceIntegrityError("manifest bytes are not exact canonical JSON")
    return parsed


def _stat_snapshot(info: os.stat_result) -> tuple[int, ...]:
    s = info
    return (s.st_dev, s.st_ino, s.st_nlink, s.st_size, s.st_mode, s.st_uid, s.st_mtime_ns, s.st_ctime_ns)


def _open_dir_chain(path: Path) -> int:
    if ".." in path.parts or not path.absolute().parts:
        raise EvidenceError("path must be valid and contain no parent traversal")
    parts = path.absolute().parts
    dir_fd: int | None = None
    try:
        dir_fd = os.open(parts[0], _DIR_OPEN_FLAGS)
        for part in parts[1:]:
            nxt = os.open(part, _DIR_OPEN_FLAGS, dir_fd=dir_fd)
            os.close(dir_fd)
            dir_fd = nxt
        return dir_fd
    except (OSError, ValueError) as exc:
        if dir_fd is not None:
            os.close(dir_fd)
        raise EvidenceError("directory cannot be opened without following a symbolic link") from exc


def _check_private_dir(dir_fd: int) -> None:
    info = os.fstat(dir_fd)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != DIR_MODE:
        raise EvidenceError("staging directory must be an owner-only (0700) directory without special bits")


def _open_or_create_staging_dir(staging_dir: Path) -> int:
    absolute = staging_dir.absolute()
    if ".." in staging_dir.parts or len(absolute.parts) < 2:
        raise EvidenceError("staging path must be a valid non-root path without parent traversal")
    parent_fd = _open_dir_chain(absolute.parent)
    try:
        with contextlib.suppress(FileExistsError):
            os.mkdir(absolute.name, DIR_MODE, dir_fd=parent_fd)
        staging_fd = os.open(absolute.name, _DIR_OPEN_FLAGS, dir_fd=parent_fd)
    except (OSError, ValueError) as exc:
        raise EvidenceError("cannot create or open staging directory safely") from exc
    finally:
        os.close(parent_fd)
    try:
        _check_private_dir(staging_fd)
        return staging_fd
    except BaseException:
        os.close(staging_fd)
        raise


def _open_pinned_regular(
    dir_fd: int, filename: str, err_cls: type[EvidenceError], *, require_private: bool = False
) -> tuple[int, os.stat_result]:
    try:
        fd = os.open(filename, _FILE_OPEN_FLAGS, dir_fd=dir_fd)
    except (OSError, ValueError) as exc:
        raise err_cls("file cannot be opened without following a symbolic link") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise err_cls("file is not a regular file")
        if info.st_nlink != 1:
            raise err_cls("file must have exactly one link")
        if require_private and (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != FILE_MODE):
            raise err_cls("staged file must be owned by the current user with exact 0600 permissions")
        return fd, info
    except BaseException:
        os.close(fd)
        raise


def _reject_virtual_fs(path: Path) -> None:
    absolute = path.absolute()
    if absolute.anchor.startswith("//") or absolute.as_posix().lstrip("/").split("/", 1)[0] in _VIRTUAL_FS_ROOTS:
        raise EvidenceError("refusing virtual filesystem source path")


def _open_source_confined(source: Path, source_root: Path | None) -> tuple[int, os.stat_result]:
    if ".." in source.parts:
        raise EvidenceError("source path must name a file without parent traversal")
    if source_root is not None:
        if ".." in source_root.parts:
            raise EvidenceError("source_root must not contain parent traversal")
        _reject_virtual_fs(source_root)
        try:
            rel = source.relative_to(source_root.absolute()) if source.is_absolute() else source
        except ValueError as exc:
            raise EvidenceError("source path escapes authorized source_root") from exc
        if not rel.parts:
            raise EvidenceError("source path must name a file beneath source_root")
        _reject_virtual_fs(source_root.absolute() / rel)
        dir_fd = _open_dir_chain(source_root)
        try:
            root_dev = os.fstat(dir_fd).st_dev
            for part in rel.parts[:-1]:
                try:
                    nxt = os.open(part, _DIR_OPEN_FLAGS, dir_fd=dir_fd)
                except (OSError, ValueError) as exc:
                    raise EvidenceError("directory cannot be opened without following a symbolic link") from exc
                os.close(dir_fd)
                dir_fd = nxt
                if os.fstat(dir_fd).st_dev != root_dev:
                    raise EvidenceError("source path crosses filesystem mount boundary")
            src_fd, info = _open_pinned_regular(dir_fd, rel.parts[-1], EvidenceError)
            if info.st_dev != root_dev:
                os.close(src_fd)
                raise EvidenceError("source file crosses filesystem mount boundary")
            return src_fd, info
        finally:
            os.close(dir_fd)
    absolute = source.absolute()
    if len(absolute.parts) < 2:
        raise EvidenceError("source path must name a file without parent traversal")
    _reject_virtual_fs(absolute)
    parent_fd = _open_dir_chain(absolute.parent)
    try:
        parent_dev = os.fstat(parent_fd).st_dev
        src_fd, info = _open_pinned_regular(parent_fd, absolute.name, EvidenceError)
        if info.st_dev != parent_dev:
            os.close(src_fd)
            raise EvidenceError("source file crosses filesystem mount boundary")
        return src_fd, info
    finally:
        os.close(parent_fd)


def _read_or_hash_staged(
    dir_fd: int, filename: str, limit: int, *, exact_size: bool, collect: bool
) -> tuple[bytes, str]:
    fd, before = _open_pinned_regular(dir_fd, filename, EvidenceIntegrityError, require_private=True)
    try:
        if (exact_size and before.st_size != limit) or (not exact_size and before.st_size > limit):
            raise EvidenceIntegrityError("staged file size does not satisfy limit")
        hasher, chunks, total = hashlib.sha256(), [], 0
        while chunk := os.read(fd, min(CHUNK_SIZE, limit + 1 - total)):
            total += len(chunk)
            if total > limit:
                raise EvidenceIntegrityError("staged file exceeded size bound during read")
            hasher.update(chunk)
            if collect:
                chunks.append(chunk)
        if _stat_snapshot(before) != _stat_snapshot(os.fstat(fd)) or total != before.st_size:
            raise EvidenceIntegrityError("staged file changed during verification")
        return (b"".join(chunks) if collect else b""), hasher.hexdigest()
    except OSError as exc:
        raise EvidenceIntegrityError("failed to read staged file") from exc
    finally:
        os.close(fd)


def _parse_artifact_entry(raw: Any) -> PreservedArtifact:
    if not isinstance(raw, dict) or set(raw.keys()) != _ARTIFACT_KEYS:
        raise EvidenceIntegrityError("manifest artifact entry has invalid fields")
    aid, alias, fname = raw["artifact_id"], raw["source_alias"], raw["filename"]
    size, digest, ts = raw["size_bytes"], raw["sha256"], raw["preserved_at_utc"]
    ok = isinstance(aid, str) and bool(_ARTIFACT_ID_RE.fullmatch(aid)) and fname == f"{aid}.bin"
    ok = ok and isinstance(alias, str) and bool(_ALIAS_RE.fullmatch(alias))
    ok = ok and isinstance(digest, str) and bool(_SHA256_RE.fullmatch(digest))
    if not (ok and _is_int(size) and size >= 0 and _is_int(ts) and ts >= 0):
        raise EvidenceIntegrityError("manifest artifact entry has invalid field values")
    return PreservedArtifact(aid, alias, fname, size, digest, ts)


def _manifest_digest(artifacts: tuple[PreservedArtifact, ...]) -> str:
    body = {"artifacts": [dataclasses.asdict(a) for a in artifacts], "schema_version": SCHEMA_VERSION}
    return hashlib.sha256(_canonical_json(body)).hexdigest()


def _verify_staging_fd(
    staging_fd: int, *, max_files: int = DEFAULT_MAX_FILES, max_total_bytes: int = DEFAULT_MAX_STAGING_BYTES
) -> EvidenceManifest:
    if not (_is_int(max_files) and max_files > 0 and _is_int(max_total_bytes) and max_total_bytes > 0):
        raise EvidenceError("verification quota limits must be positive integers")
    raw, _ = _read_or_hash_staged(
        staging_fd, MANIFEST_FILENAME, DEFAULT_MAX_MANIFEST_BYTES, exact_size=False, collect=True
    )
    data = _parse_manifest_bytes(raw)
    if (
        set(data.keys()) != _MANIFEST_KEYS
        or not _is_int(data["schema_version"])
        or data["schema_version"] != SCHEMA_VERSION
        or not isinstance(data["artifacts"], list)
    ):
        raise EvidenceIntegrityError("manifest header is invalid")
    artifacts = tuple(_parse_artifact_entry(item) for item in data["artifacts"])
    if len(artifacts) > max_files:
        raise EvidenceQuotaError("manifest exceeds maximum file count")
    if sum(a.size_bytes for a in artifacts) > max_total_bytes:
        raise EvidenceQuotaError("manifest exceeds maximum total bytes")
    expected_digest = _manifest_digest(artifacts)
    if len({a.artifact_id for a in artifacts}) != len(artifacts) or data["manifest_sha256"] != expected_digest:
        raise EvidenceIntegrityError("manifest_sha256 digest mismatch or duplicate artifact_id")
    try:
        actual_names = set(os.listdir(staging_fd))
    except OSError as exc:
        raise EvidenceIntegrityError("cannot list staging directory") from exc
    if actual_names != {MANIFEST_FILENAME, *(a.filename for a in artifacts)}:
        raise EvidenceIntegrityError("staging directory contents do not match manifest")
    for a in artifacts:
        if _read_or_hash_staged(staging_fd, a.filename, a.size_bytes, exact_size=True, collect=False)[1] != a.sha256:
            raise EvidenceIntegrityError("preserved artifact SHA-256 mismatch")
    return EvidenceManifest(SCHEMA_VERSION, artifacts, expected_digest)


def verify_manifest(
    staging_dir: Path, *, max_files: int = DEFAULT_MAX_FILES, max_total_bytes: int = DEFAULT_MAX_STAGING_BYTES
) -> EvidenceManifest:
    """Independently verify manifest.json and re-hash every preserved copy in staging_dir."""
    staging_fd = _open_dir_chain(staging_dir)
    try:
        _check_private_dir(staging_fd)
        fcntl.flock(staging_fd, fcntl.LOCK_SH)
        try:
            return _verify_staging_fd(staging_fd, max_files=max_files, max_total_bytes=max_total_bytes)
        finally:
            with contextlib.suppress(OSError):
                fcntl.flock(staging_fd, fcntl.LOCK_UN)
    finally:
        os.close(staging_fd)


def _write_all(fd: int, data: bytes) -> None:
    view, written = memoryview(data), 0
    while written < len(view):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise EvidenceError("short write while writing evidence file")
        written += n


def _write_manifest_atomic(
    staging_fd: int, artifacts: tuple[PreservedArtifact, ...], committed: list[bool] | None = None
) -> None:
    body = {"artifacts": [dataclasses.asdict(a) for a in artifacts], "schema_version": SCHEMA_VERSION}
    encoded = _canonical_json({**body, "manifest_sha256": hashlib.sha256(_canonical_json(body)).hexdigest()})
    tmp_name = f".manifest.{secrets.token_hex(8)}.tmp"
    tmp_fd = os.open(tmp_name, _CREATE_EXCL_FLAGS, FILE_MODE, dir_fd=staging_fd)
    try:
        _write_all(tmp_fd, encoded)
        os.fsync(tmp_fd)
        os.close(tmp_fd)
        tmp_fd = -1
        os.replace(tmp_name, MANIFEST_FILENAME, src_dir_fd=staging_fd, dst_dir_fd=staging_fd)
        if committed is not None:
            committed.append(True)
        os.fsync(staging_fd)
    except BaseException:
        if tmp_fd >= 0:
            os.close(tmp_fd)
        with contextlib.suppress(OSError):
            os.unlink(tmp_name, dir_fd=staging_fd)
        raise


def _rollback_committed(staging_fd: int, dest_name: str, existing: tuple[PreservedArtifact, ...]) -> None:
    try:
        if existing:
            _write_manifest_atomic(staging_fd, existing)
        else:
            os.unlink(MANIFEST_FILENAME, dir_fd=staging_fd)
        os.unlink(dest_name, dir_fd=staging_fd)
        os.fsync(staging_fd)
    except (OSError, EvidenceError) as rb_exc:
        raise CustodyRecoveryError("post-commit rollback failed; staging custody requires recovery") from rb_exc


def preserve_file(
    source: Path,
    staging_dir: Path,
    *,
    source_alias: str,
    quota: EvidenceQuota | None = None,
    artifact_id: str | None = None,
    source_root: Path | None = None,
) -> PreservedArtifact:
    """Copy a single regular file into staging_dir with TOCTOU checks, quotas, and manifest verification.

    Full multi-component st_dev mount-crossing confinement requires passing source_root (as modes/hunt.py
    enforces from HuntGrant.scope.evidence_roots); when omitted, only leaf.st_dev == parent.st_dev is checked.
    """
    limits = quota or EvidenceQuota()
    resolved_id = secrets.token_hex(16) if artifact_id is None else artifact_id
    if not _ALIAS_RE.fullmatch(source_alias):
        raise EvidenceError("source_alias must be an opaque identifier without paths or secrets")
    if not _ARTIFACT_ID_RE.fullmatch(resolved_id):
        raise EvidenceError("artifact_id must be 16 to 64 lowercase hex characters")
    dest_name = f"{resolved_id}.bin"

    src_fd, before = _open_source_confined(source, source_root)
    staging_fd, dst_fd, created_dest = -1, -1, False
    existing: tuple[PreservedArtifact, ...] = ()
    committed: list[bool] = []
    try:
        if before.st_size > limits.max_file_bytes:
            raise EvidenceQuotaError("source file exceeds per-file byte quota")
        staging_fd = _open_or_create_staging_dir(staging_dir)
        fcntl.flock(staging_fd, fcntl.LOCK_EX)
        try:
            os.stat(MANIFEST_FILENAME, dir_fd=staging_fd, follow_symlinks=False)
            existing = _verify_staging_fd(
                staging_fd, max_files=limits.max_files, max_total_bytes=limits.max_staging_bytes
            ).artifacts
        except FileNotFoundError:
            existing = ()
        if len(existing) >= limits.max_files:
            raise EvidenceQuotaError("staging directory reached maximum file count")
        remaining = min(limits.max_file_bytes, limits.max_staging_bytes - sum(a.size_bytes for a in existing))
        if before.st_size > remaining:
            raise EvidenceQuotaError("source file exceeds remaining staging byte quota")
        try:
            dst_fd = os.open(dest_name, _CREATE_EXCL_FLAGS, FILE_MODE, dir_fd=staging_fd)
            created_dest = True
        except FileExistsError as exc:
            raise EvidenceError("destination artifact already exists") from exc

        hasher, total = hashlib.sha256(), 0
        while chunk := os.read(src_fd, min(CHUNK_SIZE, remaining + 1 - total)):
            total += len(chunk)
            if total > remaining:
                raise EvidenceQuotaError("source exceeded byte quota while streaming")
            _write_all(dst_fd, chunk)
            hasher.update(chunk)
        if _stat_snapshot(before) != _stat_snapshot(os.fstat(src_fd)) or total != before.st_size:
            raise EvidenceIntegrityError("source file changed during preservation")
        os.fsync(dst_fd)
        os.close(dst_fd)
        dst_fd = -1

        digest = hasher.hexdigest()
        if _read_or_hash_staged(staging_fd, dest_name, total, exact_size=True, collect=False)[1] != digest:
            raise EvidenceIntegrityError("preserved artifact failed pre-manifest verification")
        artifact = PreservedArtifact(resolved_id, source_alias, dest_name, total, digest, int(time.time()))
        _write_manifest_atomic(staging_fd, (*existing, artifact), committed)
        verified = _verify_staging_fd(staging_fd, max_files=limits.max_files, max_total_bytes=limits.max_staging_bytes)
        if artifact not in verified.artifacts:
            raise EvidenceIntegrityError("preserved artifact failed post-write verification")
        return artifact
    except BaseException as exc:
        if dst_fd >= 0:
            os.close(dst_fd)
        if created_dest and staging_fd >= 0:
            if not committed:
                with contextlib.suppress(OSError):
                    os.unlink(dest_name, dir_fd=staging_fd)
            else:
                _rollback_committed(staging_fd, dest_name, existing)
        if isinstance(exc, OSError):
            raise EvidenceError("I/O error during evidence preservation") from exc
        raise
    finally:
        os.close(src_fd)
        if staging_fd >= 0:
            with contextlib.suppress(OSError):
                fcntl.flock(staging_fd, fcntl.LOCK_UN)
            os.close(staging_fd)
