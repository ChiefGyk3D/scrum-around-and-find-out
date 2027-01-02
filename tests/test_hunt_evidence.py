# SPDX-License-Identifier: Apache-2.0
"""Revert-proof R4 tests for copy-only TOCTOU-hardened evidence preservation (Refs #1388)."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import time
from pathlib import Path

import pytest

import safo.hunt_evidence as he
from safo.hunt_evidence import (
    CHUNK_SIZE,
    DIR_MODE,
    FILE_MODE,
    MANIFEST_FILENAME,
    CustodyRecoveryError,
    EvidenceError,
    EvidenceIntegrityError,
    EvidenceQuota,
    EvidenceQuotaError,
    preserve_file,
    verify_manifest,
)


def _private_staging(tmp_path: Path, name: str = "staging") -> Path:
    staging = tmp_path / name
    os.mkdir(staging, DIR_MODE)
    return staging


def test_preserve_regular_file_copy_only_and_verify_manifest(tmp_path: Path) -> None:
    source = tmp_path / "auth.log"
    payload = b"2026-12-01T00:00:00Z host-a user-a login-ok\n" * 10
    source.write_bytes(payload)
    before_stat = source.stat()

    staging = tmp_path / "evidence-stage"
    artifact = preserve_file(source, staging, source_alias="auth-log-01")

    # Original file is completely untouched (copy-only).
    after_stat = source.stat()
    assert after_stat.st_ino == before_stat.st_ino
    assert after_stat.st_mtime_ns == before_stat.st_mtime_ns
    assert after_stat.st_mode == before_stat.st_mode
    assert source.read_bytes() == payload

    # Staging directory is 0700 and preserved copy + manifest are 0600.
    assert stat.S_IMODE(staging.stat().st_mode) == DIR_MODE
    copied = staging / artifact.filename
    assert stat.S_IMODE(copied.stat().st_mode) == FILE_MODE
    assert copied.read_bytes() == payload
    assert artifact.size_bytes == len(payload)
    assert artifact.sha256 == hashlib.sha256(payload).hexdigest()
    assert artifact.source_alias == "auth-log-01"

    manifest_path = staging / MANIFEST_FILENAME
    assert stat.S_IMODE(manifest_path.stat().st_mode) == FILE_MODE
    raw_manifest = manifest_path.read_text(encoding="ascii")
    assert str(source) not in raw_manifest
    assert "auth.log" not in raw_manifest

    # Independent verification succeeds.
    verified = verify_manifest(staging)
    assert verified.schema_version == 1
    assert verified.artifacts == (artifact,)


def test_preserve_multiple_files_and_empty_file(tmp_path: Path) -> None:
    staging = tmp_path / "multi-stage"
    empty_src = tmp_path / "empty.log"
    empty_src.write_bytes(b"")
    second_src = tmp_path / "second.log"
    second_src.write_bytes(b"second-payload")

    first = preserve_file(empty_src, staging, source_alias="empty-01")
    second = preserve_file(second_src, staging, source_alias="second-02")

    assert stat.S_IMODE(staging.stat().st_mode) == DIR_MODE
    assert first.size_bytes == 0
    assert first.sha256 == hashlib.sha256(b"").hexdigest()
    verified = verify_manifest(staging)
    assert verified.artifacts == (first, second)


def test_refuses_symlink_leaf_and_symlink_parent(tmp_path: Path) -> None:
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    target = real_dir / "target.log"
    target.write_bytes(b"secret-log-data")

    leaf_link = tmp_path / "leaf-link.log"
    leaf_link.symlink_to(target)

    parent_link = tmp_path / "parent-link"
    parent_link.symlink_to(real_dir)

    staging = _private_staging(tmp_path)
    with pytest.raises(EvidenceError, match="symbolic link"):
        preserve_file(leaf_link, staging, source_alias="leaf-link")
    with pytest.raises(EvidenceError, match="symbolic link"):
        preserve_file(parent_link / "target.log", staging, source_alias="parent-link")

    assert list(staging.iterdir()) == []


def test_refuses_fifo_immediately_without_blocking(tmp_path: Path) -> None:
    fifo_path = tmp_path / "trap.fifo"
    os.mkfifo(fifo_path)
    staging = _private_staging(tmp_path)

    started = time.monotonic()
    with pytest.raises(EvidenceError, match="regular file"):
        preserve_file(fifo_path, staging, source_alias="fifo-source")
    elapsed = time.monotonic() - started

    assert elapsed < 2.0
    assert list(staging.iterdir()) == []


def test_refuses_directory_hardlink_and_parent_traversal(tmp_path: Path) -> None:
    subdir = tmp_path / "subdir"
    subdir.mkdir()
    regular = subdir / "data.log"
    regular.write_bytes(b"hello")
    hardlink = tmp_path / "hardlink.log"
    os.link(regular, hardlink)

    staging = _private_staging(tmp_path)
    with pytest.raises(EvidenceError, match="regular file"):
        preserve_file(subdir, staging, source_alias="dir-source")
    with pytest.raises(EvidenceError, match="one link"):
        preserve_file(hardlink, staging, source_alias="hardlink-source")
    with pytest.raises(EvidenceError, match="parent traversal"):
        preserve_file(subdir / ".." / "subdir" / "data.log", staging, source_alias="dotdot-source")

    assert list(staging.iterdir()) == []


def test_refuses_occupied_destination_without_overwriting(tmp_path: Path) -> None:
    source = tmp_path / "fresh.log"
    source.write_bytes(b"new-evidence-bytes")
    staging = _private_staging(tmp_path)

    aid = "0123456789abcdef0123456789abcdef"
    occupied = staging / f"{aid}.bin"
    sentinel = b"existing-sentinel-do-not-overwrite"
    occupied.write_bytes(sentinel)

    with pytest.raises(EvidenceError, match="already exists"):
        preserve_file(source, staging, source_alias="occupied-test", artifact_id=aid)

    assert occupied.exists()
    assert occupied.read_bytes() == sentinel


def test_refuses_occupied_destination_when_manifest_present(tmp_path: Path) -> None:
    first_src = tmp_path / "first.log"
    first_src.write_bytes(b"original-copy-bytes")
    second_src = tmp_path / "second.log"
    second_src.write_bytes(b"replacement-attempt")
    staging = _private_staging(tmp_path)

    aid = "abcdef0123456789abcdef0123456789"
    first = preserve_file(first_src, staging, source_alias="first-copy", artifact_id=aid)

    with pytest.raises(EvidenceError, match="already exists"):
        preserve_file(second_src, staging, source_alias="second-copy", artifact_id=aid)

    assert (staging / first.filename).read_bytes() == b"original-copy-bytes"
    assert verify_manifest(staging).artifacts == (first,)


def test_detects_toctou_source_mutation_during_read_and_cleans_partial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "mutating.log"
    source.write_bytes(b"A" * (CHUNK_SIZE + 128))
    staging = _private_staging(tmp_path)

    real_read = os.read
    mutated = False

    def mutating_read(fd: int, size: int) -> bytes:
        nonlocal mutated
        data = real_read(fd, size)
        if not mutated and data:
            mutated = True
            # Mutate the source file mid-stream (same size, updated mtime/ctime and bytes).
            with open(source, "r+b") as handle:
                handle.seek(0)
                handle.write(b"B" * 16)
                handle.flush()
        return data

    monkeypatch.setattr(os, "read", mutating_read)

    with pytest.raises(EvidenceIntegrityError, match="changed during preservation"):
        preserve_file(source, staging, source_alias="mutating-src")

    assert mutated
    assert list(staging.iterdir()) == []


def test_cleans_partial_file_on_interrupted_copy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = tmp_path / "interrupt.log"
    source.write_bytes(b"Z" * (CHUNK_SIZE + 64))
    staging = _private_staging(tmp_path)

    real_read = os.read
    calls = 0

    def failing_read(fd: int, size: int) -> bytes:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("simulated I/O interruption")
        return real_read(fd, size)

    monkeypatch.setattr(os, "read", failing_read)

    with pytest.raises(EvidenceError, match="I/O error"):
        preserve_file(source, staging, source_alias="interrupt-src")

    assert list(staging.iterdir()) == []


def test_enforces_per_file_cumulative_and_streaming_quotas(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    staging = _private_staging(tmp_path)
    quota = EvidenceQuota(max_file_bytes=100, max_staging_bytes=150, max_files=2)

    too_big = tmp_path / "too-big.log"
    too_big.write_bytes(b"X" * 101)
    with pytest.raises(EvidenceQuotaError, match="per-file"):
        preserve_file(too_big, staging, source_alias="too-big", quota=quota)
    assert list(staging.iterdir()) == []

    first = tmp_path / "first.log"
    first.write_bytes(b"1" * 90)
    preserved_first = preserve_file(first, staging, source_alias="first-ok", quota=quota)

    second_over = tmp_path / "second-over.log"
    second_over.write_bytes(b"2" * 61)
    with pytest.raises(EvidenceQuotaError, match="remaining staging"):
        preserve_file(second_over, staging, source_alias="second-over", quota=quota)
    assert verify_manifest(staging).artifacts == (preserved_first,)

    # File count limit enforced too.
    second_ok = tmp_path / "second-ok.log"
    second_ok.write_bytes(b"2" * 10)
    preserve_file(second_ok, staging, source_alias="second-ok", quota=quota)
    third_src = tmp_path / "third.log"
    third_src.write_bytes(b"3" * 5)
    with pytest.raises(EvidenceQuotaError, match="maximum file count"):
        preserve_file(third_src, staging, source_alias="third-over", quota=quota)

    # Streaming quota enforcement when file grows after initial fstat.
    growing = tmp_path / "growing.log"
    growing.write_bytes(b"G" * 10)
    grow_staging = _private_staging(tmp_path, "grow-stage")
    small_quota = EvidenceQuota(max_file_bytes=15, max_staging_bytes=15, max_files=2)

    real_read = os.read
    grew = False

    def growing_read(fd: int, size: int) -> bytes:
        nonlocal grew
        if not grew:
            grew = True
            with open(growing, "ab") as handle:
                handle.write(b"G" * 20)
        return real_read(fd, size)

    monkeypatch.setattr(os, "read", growing_read)
    with pytest.raises(EvidenceQuotaError, match="while streaming"):
        preserve_file(growing, grow_staging, source_alias="growing-src", quota=small_quota)
    assert list(grow_staging.iterdir()) == []


def test_verify_manifest_detects_corrupted_missing_extra_and_tampered_files(tmp_path: Path) -> None:
    source = tmp_path / "sample.log"
    source.write_bytes(b"immutable-evidence-payload")
    staging = _private_staging(tmp_path)
    artifact = preserve_file(source, staging, source_alias="sample-01")
    copied = staging / artifact.filename
    manifest_path = staging / MANIFEST_FILENAME
    original_copy = copied.read_bytes()
    original_manifest = manifest_path.read_bytes()

    # 1. Corrupt a single byte in the preserved copy (same length, wrong SHA-256).
    corrupted = bytearray(original_copy)
    corrupted[0] ^= 0xFF
    copied.write_bytes(bytes(corrupted))
    with pytest.raises(EvidenceIntegrityError, match="SHA-256 mismatch"):
        verify_manifest(staging)
    copied.write_bytes(original_copy)

    # 2. Truncate preserved copy (size mismatch).
    copied.write_bytes(original_copy[:-1])
    with pytest.raises(EvidenceIntegrityError, match="size"):
        verify_manifest(staging)
    copied.write_bytes(original_copy)

    # 3. Drop an extra tampered file in staging directory.
    extra = staging / "rogue.bin"
    extra.write_bytes(b"injected")
    with pytest.raises(EvidenceIntegrityError, match="contents do not match"):
        verify_manifest(staging)
    extra.unlink()

    # 4. Tamper with manifest field without matching manifest_sha256.
    tampered = json.loads(original_manifest.decode("ascii"))
    tampered["artifacts"][0]["source_alias"] = "tampered-alias"
    manifest_path.write_bytes(json.dumps(tampered, sort_keys=True, separators=(",", ":")).encode("ascii"))
    with pytest.raises(EvidenceIntegrityError, match="manifest_sha256"):
        verify_manifest(staging)

    # 5. Duplicate keys in manifest JSON rejected.
    manifest_path.write_bytes(b'{"schema_version":1,"schema_version":1,"artifacts":[],"manifest_sha256":"a"}')
    with pytest.raises(EvidenceIntegrityError, match="duplicate"):
        verify_manifest(staging)

    # 6. Float in manifest JSON rejected.
    manifest_path.write_bytes(b'{"schema_version":1.0,"artifacts":[],"manifest_sha256":"a"}')
    with pytest.raises(EvidenceIntegrityError, match="floating-point"):
        verify_manifest(staging)

    # 7. Restore manifest and delete the preserved copy -> missing file rejected.
    manifest_path.write_bytes(original_manifest)
    copied.unlink()
    with pytest.raises(EvidenceIntegrityError, match="contents do not match"):
        verify_manifest(staging)


def test_post_write_verification_blocks_release_on_corruption(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = tmp_path / "release-check.log"
    source.write_bytes(b"verify-before-release")
    staging = _private_staging(tmp_path)

    real_write_manifest = he._write_manifest_atomic

    def corrupt_after_manifest(
        staging_fd: int, artifacts: tuple[he.PreservedArtifact, ...], committed: list[bool] | None = None
    ) -> None:
        real_write_manifest(staging_fd, artifacts, committed)
        (staging / artifacts[-1].filename).write_bytes(b"CORRUPTED-AFTER-WRITE")

    monkeypatch.setattr(he, "_write_manifest_atomic", corrupt_after_manifest)

    with pytest.raises(EvidenceIntegrityError, match="SHA-256 mismatch"):
        preserve_file(source, staging, source_alias="release-gate")
    # Failed initial preservation with no prior manifest removes both manifest.json and dest_name cleanly.
    assert list(staging.iterdir()) == []


def test_post_commit_failure_preserves_prior_artifacts_intact(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    first_src = tmp_path / "first.log"
    first_src.write_bytes(b"prior-artifact-bytes")
    second_src = tmp_path / "second.log"
    second_src.write_bytes(b"second-artifact-bytes")
    staging = _private_staging(tmp_path)

    first = preserve_file(first_src, staging, source_alias="first-ok")
    real_write_manifest = he._write_manifest_atomic
    triggered = False

    def fail_after_commit(
        staging_fd: int, artifacts: tuple[he.PreservedArtifact, ...], committed: list[bool] | None = None
    ) -> None:
        nonlocal triggered
        real_write_manifest(staging_fd, artifacts, committed)
        if not triggered:
            triggered = True
            raise OSError("simulated post-commit fsync failure")

    monkeypatch.setattr(he, "_write_manifest_atomic", fail_after_commit)

    with pytest.raises(EvidenceError, match="I/O error"):
        preserve_file(second_src, staging, source_alias="second-fail")

    assert triggered
    verified = verify_manifest(staging)
    assert verified.artifacts == (first,)
    assert (staging / first.filename).read_bytes() == b"prior-artifact-bytes"


def test_verify_manifest_enforces_quota_before_hashing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    first_src = tmp_path / "a.log"
    first_src.write_bytes(b"A" * 40)
    second_src = tmp_path / "b.log"
    second_src.write_bytes(b"B" * 40)
    staging = _private_staging(tmp_path)

    preserve_file(first_src, staging, source_alias="a-01")
    preserve_file(second_src, staging, source_alias="b-02")

    real_read_or_hash = he._read_or_hash_staged
    hashed_files: list[str] = []

    def tracking_read_or_hash(
        dir_fd: int, filename: str, limit: int, *, exact_size: bool, collect: bool
    ) -> tuple[bytes, str]:
        if filename != MANIFEST_FILENAME:
            hashed_files.append(filename)
        return real_read_or_hash(dir_fd, filename, limit, exact_size=exact_size, collect=collect)

    monkeypatch.setattr(he, "_read_or_hash_staged", tracking_read_or_hash)

    with pytest.raises(EvidenceQuotaError, match="maximum file count"):
        verify_manifest(staging, max_files=1)
    with pytest.raises(EvidenceQuotaError, match="maximum total bytes"):
        verify_manifest(staging, max_total_bytes=50)
    assert hashed_files == []


def test_refuses_symlinked_staging_dir_and_parent_and_nul_and_unsafe_staged_file(tmp_path: Path) -> None:
    source = tmp_path / "ok.log"
    source.write_bytes(b"data")

    real_stage = _private_staging(tmp_path, "real-stage")
    link_stage = tmp_path / "link-stage"
    link_stage.symlink_to(real_stage)
    with pytest.raises(EvidenceError, match="staging directory safely"):
        preserve_file(source, link_stage, source_alias="link-stage")
    with pytest.raises(EvidenceError, match="symbolic link"):
        verify_manifest(link_stage)

    real_parent = tmp_path / "real-parent"
    real_parent.mkdir()
    link_parent = tmp_path / "link-parent"
    link_parent.symlink_to(real_parent)
    with pytest.raises(EvidenceError, match="symbolic link"):
        preserve_file(source, link_parent / "child-stage", source_alias="link-parent")
    with pytest.raises(EvidenceError, match="symbolic link"):
        verify_manifest(link_parent / "child-stage")

    # Embedded NUL byte in path raises EvidenceError, not raw ValueError.
    with pytest.raises(EvidenceError):
        preserve_file(Path(f"{source}\x00evil"), real_stage, source_alias="nul-src")
    with pytest.raises(EvidenceError):
        verify_manifest(Path(f"{real_stage}\x00evil"))

    # Staged artifact with unsafe permissions (0644) is rejected by verify_manifest.
    artifact = preserve_file(source, real_stage, source_alias="perm-check")
    os.chmod(real_stage / artifact.filename, FILE_MODE | stat.S_IRGRP | stat.S_IROTH)
    with pytest.raises(EvidenceIntegrityError, match="0600"):
        verify_manifest(real_stage)


def test_rejects_unsafe_staging_permissions_and_invalid_inputs(tmp_path: Path) -> None:
    source = tmp_path / "ok.log"
    source.write_bytes(b"data")
    unsafe_staging = tmp_path / "world-readable"
    unsafe_staging.mkdir()
    os.chmod(unsafe_staging, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP)  # noqa: S103

    with pytest.raises(EvidenceError, match="0700"):
        preserve_file(source, unsafe_staging, source_alias="valid-alias")
    with pytest.raises(EvidenceError, match="0700"):
        verify_manifest(unsafe_staging)

    staging = _private_staging(tmp_path)
    with pytest.raises(EvidenceError, match="source_alias"):
        preserve_file(source, staging, source_alias="../bad/path")
    with pytest.raises(EvidenceError, match="artifact_id"):
        preserve_file(source, staging, source_alias="good-alias", artifact_id="not-hex!")
    with pytest.raises(EvidenceError, match="positive integer"):
        EvidenceQuota(max_file_bytes=0)
    with pytest.raises(EvidenceError, match="positive integer"):
        EvidenceQuota(max_files=True)
    with pytest.raises(EvidenceError, match="cannot exceed"):
        EvidenceQuota(max_file_bytes=200, max_staging_bytes=100)


def test_source_root_confinement_and_mount_crossing_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "allowed-root"
    sub = root / "nested"
    sub.mkdir(parents=True)
    inside = sub / "app.log"
    inside.write_bytes(b"confined-log")
    outside = tmp_path / "outside.log"
    outside.write_bytes(b"outside-log")
    staging = _private_staging(tmp_path)

    # Relative and absolute paths inside source_root succeed.
    a1 = preserve_file(Path("nested/app.log"), staging, source_alias="rel-ok", source_root=root)
    a2 = preserve_file(inside, staging, source_alias="abs-ok", source_root=root)
    assert len(verify_manifest(staging).artifacts) == 2
    assert a1.sha256 == a2.sha256

    # Escaping source_root (outside path or parent traversal) is refused.
    with pytest.raises(EvidenceError, match="escapes authorized source_root"):
        preserve_file(outside, staging, source_alias="esc-abs", source_root=root)
    with pytest.raises(EvidenceError, match="parent traversal"):
        preserve_file(Path("../outside.log"), staging, source_alias="esc-rel", source_root=root)

    # Virtual filesystem paths refused both with and without source_root (including POSIX // anchor).
    with pytest.raises(EvidenceError, match="virtual filesystem"):
        preserve_file(Path("/proc/version"), staging, source_alias="proc-refused")
    with pytest.raises(EvidenceError, match="virtual filesystem"):
        preserve_file(Path("//dev/shm/file"), staging, source_alias="dblslash-refused")
    with pytest.raises(EvidenceError, match="virtual filesystem"):
        preserve_file(Path("x"), staging, source_alias="devshm-refused", source_root=Path("/dev/shm"))
    with pytest.raises(EvidenceError, match="virtual filesystem"):
        preserve_file(Path("x"), staging, source_alias="dblslash-root-refused", source_root=Path("//dev/shm"))
    with pytest.raises(EvidenceError, match="virtual filesystem"):
        preserve_file(Path("version"), staging, source_alias="proc-root-refused", source_root=Path("/proc"))

    # Mount crossing (st_dev changes on walked child dir) is refused.
    real_fstat = os.fstat
    calls = 0

    def fake_fstat(fd: int) -> os.stat_result:
        nonlocal calls
        res = real_fstat(fd)
        calls += 1
        if calls == 2:
            fields = list(res)
            fields[stat.ST_DEV] = res.st_dev + 999
            return os.stat_result(fields)
        return res

    monkeypatch.setattr(os, "fstat", fake_fstat)
    with pytest.raises(EvidenceError, match="mount boundary"):
        preserve_file(Path("nested/app.log"), staging, source_alias="mount-cross", source_root=root)


def test_rollback_failure_raises_custody_recovery_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    first_src = tmp_path / "first.log"
    first_src.write_bytes(b"first-ok")
    second_src = tmp_path / "second.log"
    second_src.write_bytes(b"second-fail")
    staging = _private_staging(tmp_path)
    preserve_file(first_src, staging, source_alias="first-ok")

    real_write_manifest = he._write_manifest_atomic
    writes = 0

    def fail_commit_and_rollback(
        staging_fd: int, artifacts: tuple[he.PreservedArtifact, ...], committed: list[bool] | None = None
    ) -> None:
        nonlocal writes
        writes += 1
        if writes == 1:
            real_write_manifest(staging_fd, artifacts, committed)
            raise OSError("post-commit fsync failure")
        raise OSError("rollback manifest write failed")

    monkeypatch.setattr(he, "_write_manifest_atomic", fail_commit_and_rollback)
    with pytest.raises(CustodyRecoveryError, match="rollback failed"):
        preserve_file(second_src, staging, source_alias="second-rb-fail")


def test_verify_manifest_requires_exact_canonical_json_bytes(tmp_path: Path) -> None:
    source = tmp_path / "canon.log"
    source.write_bytes(b"canonical-check")
    staging = _private_staging(tmp_path)
    preserve_file(source, staging, source_alias="canon-01")
    manifest_path = staging / MANIFEST_FILENAME
    original = manifest_path.read_bytes()

    # Trailing newline breaks exact canonical JSON match.
    manifest_path.write_bytes(original + b"\n")
    with pytest.raises(EvidenceIntegrityError, match="exact canonical JSON"):
        verify_manifest(staging)

    # Extra whitespace / reordered keys break exact canonical JSON match.
    parsed = json.loads(original.decode("ascii"))
    pretty = json.dumps(parsed, indent=2, sort_keys=False).encode("ascii")
    manifest_path.write_bytes(pretty)
    with pytest.raises(EvidenceIntegrityError, match="exact canonical JSON"):
        verify_manifest(staging)


def test_rejects_special_bits_on_staging_dir_and_staged_file(tmp_path: Path) -> None:
    source = tmp_path / "bits.log"
    source.write_bytes(b"special-bits-check")
    staging = _private_staging(tmp_path)
    artifact = preserve_file(source, staging, source_alias="bits-01")

    # Sticky bit on staged file (01600) must be rejected by verify_manifest.
    staged_file = staging / artifact.filename
    os.chmod(staged_file, FILE_MODE | stat.S_ISVTX)
    with pytest.raises(EvidenceIntegrityError, match="exact 0600"):
        verify_manifest(staging)
    os.chmod(staged_file, FILE_MODE)

    # Sticky bit on staging directory (01700) must be rejected by preserve_file and verify_manifest.
    os.chmod(staging, DIR_MODE | stat.S_ISVTX)
    with pytest.raises(EvidenceError, match="special bits"):
        verify_manifest(staging)
    with pytest.raises(EvidenceError, match="special bits"):
        preserve_file(source, staging, source_alias="bits-02")
    os.chmod(staging, DIR_MODE)
