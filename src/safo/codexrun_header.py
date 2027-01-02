# SPDX-License-Identifier: Apache-2.0
"""Atomic `Reviewed-Commit:` header prepending for `safo-codex-run --class security` reports (#1273)."""

from __future__ import annotations

import contextlib
import os
import re
import secrets
import stat

from safo import review_gate, trust

COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
MAX_REPORT_BYTES = 4 * 1024 * 1024
_PRIVATE_FILE_MODE = stat.S_IRUSR | stat.S_IWUSR
_GROUP_OR_OTHER_WRITE = stat.S_IWGRP | stat.S_IWOTH


class ReviewedCommitConflictError(ValueError):
    """The result file cannot safely accept a `Reviewed-Commit:` header."""


def _validate_commit_sha(reviewed_commit: str) -> str:
    if not isinstance(reviewed_commit, str) or COMMIT_SHA_RE.fullmatch(reviewed_commit) is None:
        raise ValueError("reviewed_commit must be 40 lowercase hexadecimal digits")
    return reviewed_commit


def verify_review_input_targets_commit(raw_input: bytes, reviewed_commit: str) -> None:
    """Verify caller-supplied review input references `reviewed_commit` before contract framing (#1273).

    Fails closed when the raw prompt and attachments (prior to `append_review_gate_contract`) do not contain the
    exact 40-character lowercase `reviewed_commit` SHA as a standalone hex token, or when they already declare a
    conflicting `Reviewed-Commit:` / `Commit:` header for a different 40-hex commit.
    """
    sha = _validate_commit_sha(reviewed_commit)
    try:
        text = raw_input.decode("utf-8")
    except UnicodeDecodeError as err:
        raise ReviewedCommitConflictError("the review input is not valid UTF-8") from err

    if re.search(rf"(?<![0-9a-fA-F]){re.escape(sha)}(?![0-9a-fA-F])", text) is None:
        raise ReviewedCommitConflictError("the review input does not reference the --reviewed-commit SHA")

    for line in text.splitlines():
        if not review_gate.BINDING_PREFIX_RE.match(line):
            continue
        match = review_gate.BINDING_FULL_RE.fullmatch(line.strip())
        if match is None:
            continue
        kind = match[1] or match[2] or match[3]
        digest = match[4] or match[5] or match[6]
        if kind == "Commit" and digest != sha:
            raise ReviewedCommitConflictError("the review input declares a conflicting Reviewed-Commit SHA")


def _inspect_existing_bindings(raw: bytes, reviewed_commit: str) -> bool:
    """Return True if `Reviewed-Commit: <sha>` must be prepended, False if already bound to `reviewed_commit`.

    Raises `ReviewedCommitConflictError` when the report is not valid UTF-8 or already declares a conflicting,
    malformed, tree-only, or repeated review binding line. Uses `review_gate`'s exact binding regexes so header
    detection cannot drift from `parse_daybreak_report`.
    """
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as err:
        raise ReviewedCommitConflictError("the result file is not valid UTF-8") from err

    binding_lines = [line for line in text.splitlines() if review_gate.BINDING_PREFIX_RE.match(line)]
    if not binding_lines:
        return True
    if len(binding_lines) > 1:
        raise ReviewedCommitConflictError("the result declares multiple review binding headers")

    match = review_gate.BINDING_FULL_RE.fullmatch(binding_lines[0].strip())
    if match is None:
        raise ReviewedCommitConflictError("the result declares a malformed review binding header")

    kind = match[1] or match[2] or match[3]
    digest = match[4] or match[5] or match[6]
    if kind != "Commit":
        raise ReviewedCommitConflictError("the result declares a Reviewed-Tree binding instead of Reviewed-Commit")
    if digest != reviewed_commit:
        raise ReviewedCommitConflictError("the result declares a conflicting Reviewed-Commit SHA")
    return False


def _read_regular_private_file(path: str) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
            or bool(info.st_mode & _GROUP_OR_OTHER_WRITE)
        ):
            raise OSError("unsafe result file")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, MAX_REPORT_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_REPORT_BYTES:
                raise OSError("result file exceeds maximum size")
        after = os.fstat(fd)
        if trust._snapshot(info) != trust._snapshot(after) or total != info.st_size or after.st_nlink != 1:
            raise OSError("result file changed during read")
        return b"".join(chunks)
    finally:
        os.close(fd)


def _atomic_write_private(path: str, data: bytes) -> None:
    directory = os.path.dirname(path) or "."
    temp = os.path.join(directory, f".{os.path.basename(path)}.{os.getpid()}.{secrets.token_hex(8)}.tmp")
    tfd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, _PRIVATE_FILE_MODE)
    published = False
    try:
        try:
            os.fchmod(tfd, _PRIVATE_FILE_MODE)
            written = os.fstat(tfd)
            offset = 0
            while offset < len(data):
                count = os.write(tfd, data[offset:])
                if count <= 0:
                    raise OSError("short write to result")
                offset += count
            os.fsync(tfd)
        finally:
            os.close(tfd)
        os.replace(temp, path)
        published = True
        now = os.stat(path, follow_symlinks=False)
        if (now.st_dev, now.st_ino) != (written.st_dev, written.st_ino) or not stat.S_ISREG(now.st_mode):
            raise OSError("the result path was replaced after the Reviewed-Commit header was written")
        with contextlib.suppress(OSError):
            dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
    except BaseException:
        if not published:
            with contextlib.suppress(OSError):
                os.unlink(temp)
        raise


def prepend_reviewed_commit(path: str, reviewed_commit: str) -> bool:
    """Atomically prepend `Reviewed-Commit: <sha>\\n` to a security `.out` report when not already bound.

    Returns True when the header was prepended, False when the report already bound that exact commit SHA.
    Refuses symlinks, FIFOs, hard links, group/world-writable files, and conflicting or malformed bindings.
    """
    sha = _validate_commit_sha(reviewed_commit)
    raw = _read_regular_private_file(path)
    if not _inspect_existing_bindings(raw, sha):
        return False
    header = f"Reviewed-Commit: {sha}\n".encode()
    _atomic_write_private(path, header + raw)
    return True
