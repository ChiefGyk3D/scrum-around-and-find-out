# SPDX-License-Identifier: Apache-2.0
"""Resolve a policy through checked descriptors, with root policy taking precedence."""

from __future__ import annotations

import json
import math
import os
import re
import stat
import sys
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from safo import bounded, output, trust
from safo.errors import ConfigError

SYSTEM_DIR = Path("/etc/safo")
MAX_POLICY_BYTES = 65_536
Scope = Literal["system", "user"]


class SystemPolicyError(ValueError):
    """A refusal safe to report without exposing paths or file contents."""

    def __init__(self, reason: str) -> None:
        self.reason = output.line(reason)
        super().__init__(self.reason)


@dataclass(frozen=True)
class PolicySource:
    """Diagnostic metadata only. Use read_policy_json for JSON policies."""

    path: Path
    scope: Scope
    read_only: bool
    uid: int
    mode: int


def _validate(filename: str) -> None:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", filename) or ".." in filename:
        raise SystemPolicyError("invalid policy basename")


def _owner_uid(info: os.stat_result) -> int:
    return info.st_uid


def _check_system(info: os.stat_result, *, directory: bool, allow_sticky: bool = False) -> None:
    kind = "directory" if directory else "file"
    if _owner_uid(info) != 0:
        raise SystemPolicyError(f"system policy {kind} is not root-owned")
    if info.st_mode & trust.GROUP_OR_OTHER_WRITE and not (allow_sticky and directory and info.st_mode & stat.S_ISVTX):
        raise SystemPolicyError(f"system policy {kind} is writable by group or others")
    if not directory:
        if not stat.S_ISREG(info.st_mode):
            raise SystemPolicyError("system policy must be a regular file")
        if info.st_nlink != 1:
            raise SystemPolicyError("system policy must have exactly one link")


@contextmanager
def _directory(path: Path, scope: Scope) -> Iterator[int | None]:
    """Only ENOENT from opening a component permits a missing result."""
    fd: int | None = None
    try:
        parts = path.absolute().parts
        last_index = len(parts) - 1
        for idx, part in enumerate(parts):
            try:
                child = os.open(part, trust._DIR_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                yield None
                return
            if fd is not None:
                os.close(fd)
            fd = child
            if scope == "system":
                _check_system(os.fstat(fd), directory=True, allow_sticky=idx < last_index)
            else:
                trust._check_directory(fd, allow_private_group=True)
        yield fd
    except ConfigError as exc:
        raise SystemPolicyError(str(exc)) from None
    except OSError:
        raise SystemPolicyError(f"cannot safely access {scope} policy") from None
    finally:
        if fd is not None:
            os.close(fd)


@contextmanager
def _file(parent: int, name: str, scope: Scope) -> Iterator[tuple[int, os.stat_result] | None]:
    try:
        fd = os.open(name, trust._FILE_FLAGS, dir_fd=parent)
    except FileNotFoundError:
        yield None
        return
    except OSError:
        raise SystemPolicyError(f"cannot safely open {scope} policy file") from None
    try:
        if scope == "system":
            info = os.fstat(fd)
            _check_system(info, directory=False)
        else:
            try:
                info = trust._check_file(fd)
            except ConfigError as exc:
                raise SystemPolicyError(str(exc)) from None
            if info.st_nlink != 1:
                raise SystemPolicyError("user policy must have exactly one link")
        yield fd, info
    finally:
        os.close(fd)


def _audit_entries(parent: int) -> tuple[list[str], str | None]:
    """Collect trusted names and the first refusal on the already checked directory."""
    files: list[str] = []
    reason = None
    for name in sorted(os.listdir(parent)):
        try:
            _validate(name)
            with _file(parent, name, "system") as opened:
                if opened is None:
                    raise SystemPolicyError("policy disappeared during audit")
                files.append(name)
        except SystemPolicyError as exc:
            reason = reason or exc.reason
    return files, reason


def _check_fallback(parent: int, filename: str) -> None:
    files, reason = _audit_entries(parent)
    if reason:
        raise SystemPolicyError(reason)
    # A file can appear after listdir took its snapshot.
    with _file(parent, filename, "system") as opened:
        if filename in files or opened is not None:
            raise SystemPolicyError("system policy appeared during audit")


@contextmanager
def _resolve(
    filename: str, user_dir: Path, system_dir: Path
) -> Iterator[tuple[PolicySource, int, os.stat_result] | None]:
    _validate(filename)
    locations: tuple[tuple[Scope, Path], ...] = (("system", system_dir), ("user", user_dir))
    for scope, directory in locations:
        with _directory(directory, scope) as parent:
            if parent is None:
                continue
            with _file(parent, filename, scope) as opened:
                if opened is None:
                    if scope == "system":
                        _check_fallback(parent, filename)
                    continue
                fd, info = opened
                source = PolicySource(
                    directory / filename,
                    scope,
                    scope == "system",
                    0 if scope == "system" else info.st_uid,
                    stat.S_IMODE(info.st_mode),
                )
                yield source, fd, info
                return
    yield None


def resolve_policy_file(filename: str, *, user_dir: Path, system_dir: Path = SYSTEM_DIR) -> PolicySource | None:
    """Return the first trusted source, or None if both locations lack the policy."""
    with _resolve(filename, user_dir, system_dir) as opened:
        return opened[0] if opened else None


def read_policy_bytes(
    filename: str, *, user_dir: Path, limit: int = MAX_POLICY_BYTES, system_dir: Path = SYSTEM_DIR
) -> tuple[PolicySource, bytes]:
    """Read raw bytes from the checked descriptor without validating the content."""
    with _resolve(filename, user_dir, system_dir) as opened:
        if opened is None:
            raise SystemPolicyError("policy is missing")
        source, fd, before = opened
        if before.st_size > limit:
            raise SystemPolicyError("policy exceeds the size limit")
        data = bytearray()
        try:
            while chunk := os.read(fd, min(65536, limit + 1 - len(data))):
                data.extend(chunk)
                if len(data) > limit:
                    raise SystemPolicyError("policy exceeds the size limit")
            after = os.fstat(fd)
        except OSError:
            raise SystemPolicyError("policy could not be read") from None
        if trust._snapshot(before) != trust._snapshot(after) or len(data) != before.st_size:
            raise SystemPolicyError("policy changed while being read")
        return source, bytes(data)


def _check_finite(value: object) -> None:
    # JSON exponents can overflow to infinity without triggering parse_constant.
    if isinstance(value, dict):
        for child in value.values():
            _check_finite(child)
    elif isinstance(value, list):
        for child in value:
            _check_finite(child)
    elif isinstance(value, float) and not math.isfinite(value):
        raise SystemPolicyError("invalid policy JSON")


def read_policy_json(
    filename: str, *, user_dir: Path, system_dir: Path = SYSTEM_DIR
) -> tuple[PolicySource, dict[str, object]]:
    """Read a strict JSON object. Consumers must validate their closed schema before use."""
    source, raw = read_policy_bytes(filename, user_dir=user_dir, system_dir=system_dir, limit=MAX_POLICY_BYTES)
    try:
        data = bounded.loads(raw, MAX_POLICY_BYTES)
    except ValueError:
        raise SystemPolicyError("invalid policy JSON") from None
    if not isinstance(data, dict):
        raise SystemPolicyError("invalid policy JSON")
    _check_finite(data)
    return source, data


def audit_system_dir(system_dir: Path = SYSTEM_DIR) -> dict[str, object]:
    """Inspect every entry relative to the verified directory without reading its contents."""
    files: list[str] = []
    reason = None
    try:
        with _directory(system_dir, "system") as parent:
            if parent is None:
                return {"status": "absent", "files": []}
            files, reason = _audit_entries(parent)
    except SystemPolicyError as exc:
        reason = exc.reason
    if reason:
        return {"status": "unsafe", "reason": reason, "files": files}
    return {"status": "trusted", "files": files}


def run_cli(argv: Sequence[str] | None = None) -> int:
    """Report policy provenance without displaying contents."""
    args = list(sys.argv[1:] if argv is None else argv)
    as_json = "--json" in args
    if as_json:
        args.remove("--json")
    if args == ["status"]:
        report = audit_system_dir(SYSTEM_DIR)
        message = str(report["status"])
        if message == "trusted":
            message = f"trusted root-owned directory ({report['files']})"
    elif len(args) == 2 and args[0] == "resolve":
        try:
            source = resolve_policy_file(args[1], user_dir=Path.home() / ".config" / "safo", system_dir=SYSTEM_DIR)
            message = source.scope if source else "missing"
            report = {"scope": message}
        except SystemPolicyError as exc:
            report = {"status": "unsafe", "reason": exc.reason}
    else:
        help_requested = args in (["--help"], ["-h"])
        output.write(
            sys.stdout if help_requested else sys.stderr, "usage: safo-system-policy {status|resolve NAME} [--json]"
        )
        return 0 if help_requested else 2
    unsafe = report.get("status") == "unsafe"
    if unsafe:
        message = f"unsafe: {report['reason']}"
    output.write(sys.stdout, json.dumps(report, sort_keys=True) if as_json else message)
    return 2 if unsafe else 0


if __name__ == "__main__":
    raise SystemExit(run_cli())
