# SPDX-License-Identifier: Apache-2.0
"""Per-swarm read-only shared context index builder and verifier (Gap 29, #1305).

Builds a content-addressed, SHA-256 verified, read-only (`0400` private, or `0444` when explicitly requested for
`public` bundles) context bundle once per swarm so parallel workers share verified repository files, deterministic
symbol outlines (Python AST + Markdown/shell structural outlines, zero third-party deps), and optional DLP-checked
GitHub issue/PR metadata without duplicate fetching or grepping.

Security & confinement guarantees:
- Pure Tier-0 deterministic code (100% offline, Python stdlib only, zero GPU assumption).
- Repo-confined file traversal: validates every path with `safo.dlp_policy.confine_repo_path`, refuses `..`,
  absolute/home paths, backslashes, non-NFKC lookalikes, sensitive directories (`.git`, `.env`, `.ssh`, `.aws`,
  `secrets`, `credentials`, etc.), symlinks (`O_NOFOLLOW`), FIFOs/devices (`O_NONBLOCK` + `fstat` `S_ISREG`), and
  multi-link hardlinks (`st_nlink != 1`).
- Honors `data_class` (`public`, `internal`, `private`, `sensitive`, defaulting fail-closed to `private`) and optional
  `PathPolicy` overrides.
- Scans every file and optional issue/PR JSON entry through `safo.stdout_dlp`: any file or issue entry containing a
  secret or private term is skipped cleanly and recorded by class only (zero raw secret text in the manifest).
- Content-addressed blobs (`blobs/<sha256>`) and `manifest.json` (with embedded `manifest_sha256`) are written
  atomically and locked read-only (`0400` default; `0444` only for `public` with `world_readable=True`).
- Verification and reads fail closed on any tampering: flipped byte, mismatched SHA-256, writable file mode, symlink,
  hardlink, missing blob, or injected untracked blob.
"""

from __future__ import annotations

import ast
import contextlib
import datetime as dt
import errno
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from safo.bounded import loads
from safo.dlp_policy import (
    CLASS_RANK,
    DATA_CLASSES,
    SENSITIVE_PATH_NAMES,
    PathPolicy,
    classify_path,
    confine_repo_path,
)
from safo.errors import ConfigError, SafoError
from safo.stdout_dlp import BUILTIN_ALLOW_TERMS, StreamRedactor, scan_for_secrets

SCHEMA_VERSION = 1
EXIT_OK = 0
EXIT_VERIFY_FAILED = 1
EXIT_ERROR = 2

DEFAULT_MAX_FILES = 250
HARD_MAX_FILES = 2000
DEFAULT_MAX_FILE_BYTES = 256 * 1024
HARD_MAX_FILE_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_TOTAL_BYTES = 16 * 1024 * 1024
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
MAX_ISSUES_JSON_BYTES = 2 * 1024 * 1024
MAX_SYMBOLS_PER_FILE = 200
MAX_SKIPPED_DLP = HARD_MAX_FILES * 2
MAX_SKIPPED_OTHER = HARD_MAX_FILES * 4

SWARM_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
SHA256_RE = re.compile(r"[0-9a-f]{64}")
_MD_HEADING_RE = re.compile(r"^(#{1,6})[ \t]+(.+?)[ \t]*#*[ \t]*$")
_SH_FUNC_RE = re.compile(r"^[ \t]*(?:function[ \t]+)?([A-Za-z_][A-Za-z0-9_]{0,63})[ \t]*\(\)[ \t]*\{?")

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_GROUP_OR_OTHER_WRITE = stat.S_IWGRP | stat.S_IWOTH

_SKIP_DIR_NAMES: frozenset[str] = frozenset(
    SENSITIVE_PATH_NAMES
    | {
        "__pycache__",
        ".venv",
        "venv",
        "node_modules",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        "build",
        "dist",
        "wiki-out",
    }
)
_MANIFEST_KEYS: frozenset[str] = frozenset(
    {
        "v",
        "swarm_id",
        "data_class",
        "world_readable",
        "created_at",
        "repo_name",
        "file_count",
        "total_bytes",
        "files",
        "skipped_dlp",
        "skipped_other",
        "issues_cache",
        "manifest_sha256",
    }
)
_FILE_ENTRY_KEYS: frozenset[str] = frozenset({"path", "sha256", "bytes", "lines", "symbols"})
_SYMBOL_KEYS: frozenset[str] = frozenset({"kind", "name", "line"})


class ContextIndexError(SafoError):
    """Fail-closed operational or validation error while building or reading a context bundle."""

    exit_code = EXIT_ERROR


class BundleIntegrityError(ContextIndexError):
    """Bundle failed read-only permission, confinement, schema, or SHA-256 verification."""

    exit_code = EXIT_VERIFY_FAILED


@dataclass(frozen=True)
class BuildReport:
    """Result of building a read-only swarm context bundle."""

    swarm_id: str
    data_class: str
    bundle_dir: str
    file_mode: str
    file_count: int
    total_bytes: int
    skipped_dlp_count: int
    skipped_other_count: int
    issues_count: int
    manifest_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": "built",
            "swarm_id": self.swarm_id,
            "data_class": self.data_class,
            "bundle_dir": self.bundle_dir,
            "file_mode": self.file_mode,
            "file_count": self.file_count,
            "total_bytes": self.total_bytes,
            "skipped_dlp_count": self.skipped_dlp_count,
            "skipped_other_count": self.skipped_other_count,
            "issues_count": self.issues_count,
            "manifest_sha256": self.manifest_sha256,
        }

    def lines(self) -> list[str]:
        return [
            f"CONTEXT-INDEX BUILT [{self.swarm_id}] data_class={self.data_class} "
            f"files={self.file_count} bytes={self.total_bytes} mode={self.file_mode}",
            f"  manifest_sha256={self.manifest_sha256}",
            f"  skipped_dlp={self.skipped_dlp_count} skipped_other={self.skipped_other_count} "
            f"issues={self.issues_count}",
        ]


@dataclass(frozen=True)
class VerifyReport:
    """Result of verifying a read-only swarm context bundle."""

    verified: bool
    swarm_id: str
    data_class: str
    file_count: int
    total_bytes: int
    issues_count: int
    manifest_sha256: str
    error: str = ""

    @property
    def exit_code(self) -> int:
        return EXIT_OK if self.verified else EXIT_VERIFY_FAILED

    def to_dict(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "exit": self.exit_code,
            "swarm_id": self.swarm_id,
            "data_class": self.data_class,
            "file_count": self.file_count,
            "total_bytes": self.total_bytes,
            "issues_count": self.issues_count,
            "manifest_sha256": self.manifest_sha256,
            "error": self.error,
        }

    def lines(self) -> list[str]:
        if self.verified:
            return [
                f"CONTEXT-INDEX VERIFIED [{self.swarm_id}] data_class={self.data_class} "
                f"files={self.file_count} bytes={self.total_bytes}",
                f"  manifest_sha256={self.manifest_sha256}",
            ]
        return [f"CONTEXT-INDEX FAILED: {self.error}"]


def _canonical_json(obj: Mapping[str, Any]) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _manifest_digest(manifest: Mapping[str, Any]) -> str:
    body = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    return hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()


def _validate_swarm_id(swarm_id: str) -> str:
    if type(swarm_id) is not str or not SWARM_ID_RE.fullmatch(swarm_id):
        raise ConfigError("swarm id must match [A-Za-z0-9][A-Za-z0-9._-]{0,63}")
    return swarm_id


def _validate_data_class(data_class: str) -> str:
    if type(data_class) is not str or data_class not in DATA_CLASSES:
        raise ConfigError(f"data_class must be one of {', '.join(DATA_CLASSES)}")
    return data_class


def _is_sensitive_path(rel_path: str) -> bool:
    for seg in rel_path.split("/"):
        low = seg.casefold()
        if low in _SKIP_DIR_NAMES or low.startswith((".env.", "credentials.", "secrets.")):
            return True
    return False


def _extract_symbols(rel_path: str, text: str) -> list[dict[str, Any]]:
    """Deterministic stdlib-only symbol extraction (Python AST, Markdown headings, shell functions)."""
    symbols: list[dict[str, Any]] = []
    suffix = Path(rel_path).suffix.lower()
    if suffix == ".py":
        try:
            tree = ast.parse(text, filename=rel_path)
        except SyntaxError:
            return []
        for node in tree.body:
            if len(symbols) >= MAX_SYMBOLS_PER_FILE:
                break
            if isinstance(node, ast.ClassDef):
                symbols.append({"kind": "class", "name": node.name, "line": int(node.lineno)})
                for child in node.body:
                    if len(symbols) >= MAX_SYMBOLS_PER_FILE:
                        break
                    if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        kind = "async_method" if isinstance(child, ast.AsyncFunctionDef) else "method"
                        symbols.append({"kind": kind, "name": f"{node.name}.{child.name}", "line": int(child.lineno)})
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                kind = "async_function" if isinstance(node, ast.AsyncFunctionDef) else "function"
                symbols.append({"kind": kind, "name": node.name, "line": int(node.lineno)})
        return symbols
    if suffix == ".md":
        for idx, line in enumerate(text.splitlines(), 1):
            if len(symbols) >= MAX_SYMBOLS_PER_FILE:
                break
            m = _MD_HEADING_RE.match(line)
            if m:
                symbols.append({"kind": f"h{len(m.group(1))}", "name": m.group(2)[:120], "line": idx})
        return symbols
    if suffix == ".sh":
        for idx, line in enumerate(text.splitlines(), 1):
            if len(symbols) >= MAX_SYMBOLS_PER_FILE:
                break
            m = _SH_FUNC_RE.match(line)
            if m:
                symbols.append({"kind": "function", "name": m.group(1), "line": idx})
        return symbols
    return symbols


def _open_trusted_dir(
    directory: Path,
    *,
    create: bool,
    mode: int = 0o700,
    private_only: bool = False,
) -> tuple[int, bool]:
    """Walk `directory` with O_NOFOLLOW; leaf must be caller-owned and non-group/other writable.

    Returns (dir_fd, created_leaf). Rejects `..` before path resolution, and when `private_only=True`,
    requires the leaf directory to have exact 0700 permissions (never exposing group/other bits).
    """
    raw_str = str(directory)
    if not raw_str or "\x00" in raw_str or ".." in Path(raw_str).parts:
        raise ContextIndexError("bundle directory must not contain '..' or NUL bytes")
    abs_dir = Path(os.path.abspath(directory))
    parts = abs_dir.parts
    if not abs_dir.is_absolute() or len(parts) < 2 or ".." in parts:
        raise ContextIndexError("bundle directory must be an absolute path without '..'")
    uid = os.geteuid()
    created_leaf = False
    fd = os.open(parts[0], _DIR_FLAGS)
    try:
        for idx, part in enumerate(parts[1:], start=1):
            is_last = idx == len(parts) - 1
            try:
                nxt = os.open(part, _DIR_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                dir_mode = mode if is_last else 0o700
                os.mkdir(part, dir_mode, dir_fd=fd)
                nxt = os.open(part, _DIR_FLAGS, dir_fd=fd)
                os.fchmod(nxt, dir_mode)
                if is_last:
                    created_leaf = True
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    with contextlib.suppress(OSError):
                        if stat.S_ISLNK(os.lstat(part, dir_fd=fd).st_mode):
                            raise BundleIntegrityError("bundle directory path contains a symbolic link") from None
                    raise BundleIntegrityError(
                        "bundle directory path contains a symbolic link or non-directory"
                    ) from None
                raise ContextIndexError(f"cannot open bundle directory ({type(exc).__name__})") from None
            os.close(fd)
            fd = nxt
            info = os.fstat(fd)
            if not stat.S_ISDIR(info.st_mode):
                raise BundleIntegrityError("bundle path component is not a directory")
            sticky_root = bool(info.st_mode & stat.S_ISVTX) and info.st_uid == 0
            if info.st_uid not in (0, uid):
                raise BundleIntegrityError("bundle directory ancestor is owned by another user")
            if is_last:
                if info.st_uid != uid:
                    raise BundleIntegrityError("bundle directory must be owned by this user")
                if info.st_mode & _GROUP_OR_OTHER_WRITE:
                    raise BundleIntegrityError("bundle directory must not be writable by group or others")
                if private_only and (stat.S_IMODE(info.st_mode) != 0o700):
                    raise BundleIntegrityError("private bundle directory must have exact 0700 permissions")
            elif (info.st_mode & _GROUP_OR_OTHER_WRITE) and not sticky_root:
                raise BundleIntegrityError("bundle directory ancestor is writable by group or others")
        return fd, created_leaf
    except BaseException:
        os.close(fd)
        raise


def _read_confined_repo_file(repo_root: Path, rel_path: str, max_bytes: int) -> tuple[bytes | None, str]:
    """Open `rel_path` strictly inside `repo_root` via O_NOFOLLOW dir_fd walk and return (bytes, skip_reason)."""
    confined = confine_repo_path(
        rel_path,
        repo_root=repo_root,
        reject_multi_hardlink=True,
        require_regular_file=True,
    )
    if confined is None:
        return None, "unconfined-or-special"

    segments = confined.split("/")
    try:
        dir_fd = os.open(repo_root.resolve(strict=True), _DIR_FLAGS)
    except OSError:
        return None, "repo-root-unreadable"

    file_fd: int | None = None
    try:
        for seg in segments[:-1]:
            nxt = os.open(seg, _DIR_FLAGS, dir_fd=dir_fd)
            os.close(dir_fd)
            dir_fd = nxt
        file_fd = os.open(segments[-1], _FILE_READ_FLAGS, dir_fd=dir_fd)
        before = os.fstat(file_fd)
        if not stat.S_ISREG(before.st_mode):
            return None, "not-regular-file"
        if before.st_nlink != 1:
            return None, "multi-hardlink"
        if before.st_size > max_bytes:
            return None, "too-large"
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            piece = os.read(file_fd, min(65_536, max_bytes + 1 - total))
            if not piece:
                break
            chunks.append(piece)
            total += len(piece)
        after = os.fstat(file_fd)
        if total > max_bytes:
            return None, "too-large"
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
        ):
            return None, "changed-during-read"
        return b"".join(chunks), ""
    except OSError:
        return None, "unreadable"
    finally:
        if file_fd is not None:
            os.close(file_fd)
        os.close(dir_fd)


def _walk_repo_files(repo_root: Path, max_files: int) -> list[str]:
    """Deterministically collect candidate relative paths inside `repo_root` without following symlinks."""
    resolved_root = repo_root.resolve(strict=True)
    collected: list[str] = []

    def _visit(dir_fd: int, prefix: str) -> None:
        if len(collected) >= max_files * 4:
            return
        try:
            names = sorted(os.listdir(dir_fd))
        except OSError:
            return
        for name in names:
            if name in _SKIP_DIR_NAMES or name.startswith((".env.", "credentials.", "secrets.")):
                continue
            rel = f"{prefix}/{name}" if prefix else name
            try:
                info = os.lstat(name, dir_fd=dir_fd)
            except OSError:
                continue
            if stat.S_ISLNK(info.st_mode):
                continue
            if stat.S_ISDIR(info.st_mode):
                try:
                    sub_fd = os.open(name, _DIR_FLAGS, dir_fd=dir_fd)
                except OSError:
                    continue
                try:
                    _visit(sub_fd, rel)
                finally:
                    os.close(sub_fd)
            elif stat.S_ISREG(info.st_mode):
                collected.append(rel)

    root_fd = os.open(resolved_root, _DIR_FLAGS)
    try:
        _visit(root_fd, "")
    finally:
        os.close(root_fd)
    return sorted(collected)


def _write_readonly_file(dir_fd: int, filename: str, data: bytes, file_mode: int) -> None:
    """Atomically write `data` into `dir_fd/filename` with exact read-only `file_mode` (0400 or 0444)."""
    tmp_name = f".{filename}.{secrets.token_hex(8)}.tmp"
    out_fd: int | None = None
    try:
        out_fd = os.open(
            tmp_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=dir_fd,
        )
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(out_fd, view[written:])
        os.fchmod(out_fd, file_mode)
        os.fsync(out_fd)
        os.close(out_fd)
        out_fd = None
        os.replace(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        os.fsync(dir_fd)
    except BaseException:
        if out_fd is not None:
            os.close(out_fd)
        with contextlib.suppress(OSError):
            os.unlink(tmp_name, dir_fd=dir_fd)
        raise


_INVISIBLE_CATS: frozenset[str] = frozenset({"Cf", "Mn", "Me"})
_SECRET_KEY_RE = re.compile(
    r"(?i)(?:password|passwd|passphrase|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|credential)"
)
_KV_VALUE_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_.=~!@#$%^&*-]{12,}")
_ISSUES_SCAN_BATCH_CHARS = 65_536


def _clean_kv_text(text: str) -> str:
    """NFKC-normalize `text`, strip non-whitespace invisible chars (`Cf`/`Mn`/`Me`), and trim whitespace."""
    norm = unicodedata.normalize("NFKC", text)
    return "".join(
        ch for ch in norm if ch in ("\n", "\r", "\t") or unicodedata.category(ch) not in _INVISIBLE_CATS
    ).strip()


def _walk_json_strings(node: Any, secret_key_context: bool = False) -> Iterable[str]:
    if isinstance(node, str):
        yield node
        if secret_key_context:
            cleaned = _clean_kv_text(node)
            for tok in dict.fromkeys(_KV_VALUE_TOKEN_RE.findall(cleaned)):
                yield f"secret={tok}"
    elif isinstance(node, dict):
        for k, v in node.items():
            next_secret_ctx = secret_key_context
            if isinstance(k, str):
                yield k
                if not next_secret_ctx and _SECRET_KEY_RE.search(_clean_kv_text(k)):
                    next_secret_ctx = True
            yield from _walk_json_strings(v, next_secret_ctx)
    elif isinstance(node, list):
        for item in node:
            yield from _walk_json_strings(item, secret_key_context)


def _load_issues_cache(
    issues_json: Path,
    *,
    deny_terms: Sequence[str],
    allow_terms: Iterable[str],
    redact_private: bool,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Load bounded regular JSON list of issues/PRs and skip any item that triggers DLP."""
    if "\x00" in str(issues_json) or ".." in Path(str(issues_json)).parts:
        raise ContextIndexError("issues-json path must not contain '..' or NUL bytes")
    dir_fd, _ = _open_trusted_dir(issues_json.parent, create=False)
    try:
        try:
            fd = os.open(issues_json.name, _FILE_READ_FLAGS, dir_fd=dir_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ContextIndexError("issues-json path must not be a symbolic link") from None
            raise ContextIndexError(f"cannot open issues-json ({type(exc).__name__})") from None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise ContextIndexError("issues-json must be a regular file")
            if info.st_size > MAX_ISSUES_JSON_BYTES:
                raise ContextIndexError(f"issues-json exceeds {MAX_ISSUES_JSON_BYTES} bytes")
            raw = os.read(fd, MAX_ISSUES_JSON_BYTES + 1)
        finally:
            os.close(fd)
    finally:
        os.close(dir_fd)

    if len(raw) > MAX_ISSUES_JSON_BYTES:
        raise ContextIndexError(f"issues-json exceeds {MAX_ISSUES_JSON_BYTES} bytes")
    try:
        doc = loads(raw, MAX_ISSUES_JSON_BYTES)
    except (ValueError, UnicodeDecodeError):
        raise ContextIndexError("issues-json is not valid bounded JSON") from None
    if not isinstance(doc, list):
        raise ContextIndexError("issues-json must be a JSON array of objects")

    kept: list[dict[str, Any]] = []
    skipped_dlp: list[dict[str, Any]] = []
    for idx, item in enumerate(doc):
        if not isinstance(item, dict):
            raise ContextIndexError(f"issues-json[{idx}] must be a JSON object")
        classes: set[str] = set()
        redactor = StreamRedactor(
            deny_terms=deny_terms,
            allow_terms=allow_terms,
            redact_private=redact_private,
        )
        batch: list[str] = []
        batch_chars = 0
        for piece in _walk_json_strings(item):
            if not piece:
                continue
            batch.append(piece)
            batch_chars += len(piece) + 1
            if batch_chars >= _ISSUES_SCAN_BATCH_CHARS:
                redactor.feed("\n".join(batch) + "\n")
                batch.clear()
                batch_chars = 0
        if batch:
            redactor.feed("\n".join(batch))
            batch.clear()
        redactor.flush()
        walked_summary = redactor.summary()
        if walked_summary.redacted:
            classes.update(walked_summary.classes)
        serialized_summary = scan_for_secrets(
            json.dumps(item, ensure_ascii=False),
            deny_terms=deny_terms,
            allow_terms=allow_terms,
            redact_private=redact_private,
        )
        if serialized_summary.redacted:
            classes.update(serialized_summary.classes)
        if classes:
            skipped_dlp.append({"path": f"issues_cache[{idx}]", "classes": sorted(classes)})
        else:
            kept.append(item)
    return kept, skipped_dlp


def build_bundle(
    repo_root: Path,
    bundle_dir: Path,
    *,
    swarm_id: str,
    data_class: str = "private",
    include_paths: Sequence[str] = (),
    path_policy: PathPolicy | None = None,
    issues_json: Path | None = None,
    deny_terms: Sequence[str] = (),
    allow_terms: Iterable[str] = BUILTIN_ALLOW_TERMS,
    redact_private: bool = True,
    max_files: int = DEFAULT_MAX_FILES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    world_readable: bool = False,
    now: dt.datetime | None = None,
) -> BuildReport:
    """Build a read-only, SHA-256 content-addressed context bundle for a swarm."""
    clean_swarm = _validate_swarm_id(swarm_id)
    clean_class = _validate_data_class(data_class)
    if world_readable and clean_class != "public":
        raise ConfigError("--world-readable (0444) is only permitted for data_class=public bundles")
    if world_readable and issues_json is not None:
        raise ConfigError(
            "--issues-json is not permitted with --world-readable (0444); omit --world-readable to keep mode 0400"
        )
    if world_readable and (path_policy is None or not path_policy.configured) and not include_paths:
        raise ConfigError("--world-readable (0444) requires either a configured PathPolicy or explicit --include paths")
    if type(max_files) is not int or not (1 <= max_files <= HARD_MAX_FILES):
        raise ConfigError(f"max_files must be between 1 and {HARD_MAX_FILES}")
    if type(max_file_bytes) is not int or not (1 <= max_file_bytes <= HARD_MAX_FILE_BYTES):
        raise ConfigError(f"max_file_bytes must be between 1 and {HARD_MAX_FILE_BYTES}")
    if type(max_total_bytes) is not int or not (1 <= max_total_bytes <= 64 * 1024 * 1024):
        raise ConfigError("max_total_bytes must be between 1 and 64 MiB")
    if not repo_root.exists() or not repo_root.is_dir():
        raise ConfigError("repo path must be an existing directory")

    repo_real = repo_root.resolve(strict=True)
    if "\x00" in str(bundle_dir) or ".." in Path(str(bundle_dir)).parts:
        raise ContextIndexError("bundle output directory must not contain '..' or NUL bytes")
    abs_bundle = Path(os.path.abspath(bundle_dir))
    if abs_bundle == repo_real or abs_bundle.is_relative_to(repo_real) or repo_real.is_relative_to(abs_bundle):
        raise ConfigError("bundle output directory must be outside the repository root")

    if include_paths:
        candidates = sorted(dict.fromkeys(include_paths))
    else:
        candidates = _walk_repo_files(repo_real, max_files=max_files)

    file_mode = 0o444 if world_readable else 0o400
    dir_mode = 0o755 if world_readable else stat.S_IRWXU

    # Prepare bundle directory cleanly (refuse overwriting an already populated bundle dir to preserve immutability).
    bundle_fd, created_leaf = _open_trusted_dir(
        abs_bundle,
        create=True,
        mode=dir_mode,
        private_only=not world_readable,
    )
    blobs_fd: int | None = None
    verified_empty = False
    created_blobs_dir = False
    written_blobs: set[str] = set()
    try:
        existing_entries = os.listdir(bundle_fd)
        if existing_entries:
            raise ContextIndexError("bundle output directory must be empty (create a fresh directory per swarm)")
        verified_empty = True
        if stat.S_IMODE(os.fstat(bundle_fd).st_mode) != dir_mode:
            os.fchmod(bundle_fd, dir_mode)
        os.mkdir("blobs", dir_mode, dir_fd=bundle_fd)
        created_blobs_dir = True
        blobs_fd = os.open("blobs", _DIR_FLAGS, dir_fd=bundle_fd)
        os.fchmod(blobs_fd, dir_mode)

        indexed_files: list[dict[str, Any]] = []
        skipped_dlp: list[dict[str, Any]] = []
        skipped_other: list[dict[str, Any]] = []
        total_bytes = 0

        def _record_dlp(label: str, classes: list[str]) -> None:
            if len(skipped_dlp) < MAX_SKIPPED_DLP:
                skipped_dlp.append({"path": label, "classes": classes})

        def _record_other(label: str, reason: str) -> None:
            if len(skipped_other) < MAX_SKIPPED_OTHER:
                skipped_other.append({"path": label, "reason": reason})

        def _redacted_path_label(raw_label: str) -> str:
            digest12 = hashlib.sha256(raw_label.encode("utf-8", "replace")).hexdigest()[:12]
            return f"<redacted-path:{digest12}>"

        for rel in candidates:
            rel_str = str(rel)
            path_dlp = scan_for_secrets(
                rel_str,
                deny_terms=deny_terms,
                allow_terms=allow_terms,
                redact_private=redact_private,
            )
            if path_dlp.redacted:
                _record_dlp(_redacted_path_label(rel_str), list(path_dlp.classes))
                continue
            if len(indexed_files) >= max_files:
                _record_other(rel_str, "max-files-reached")
                continue
            confined = confine_repo_path(rel)
            if confined is None:
                if include_paths:
                    raise ContextIndexError(f"explicit include path failed confinement: {rel!r}")
                _record_other(rel_str, "unconfined")
                continue
            if _is_sensitive_path(confined):
                if include_paths:
                    raise ContextIndexError(f"explicit include path targets sensitive path: {confined}")
                _record_other(confined, "sensitive-path")
                continue
            if path_policy is not None and path_policy.configured:
                cls_result = classify_path(clean_class, path_policy, confined, repo_root=repo_real)
                if not cls_result.confined or CLASS_RANK[cls_result.data_class] > CLASS_RANK[clean_class]:
                    _record_other(confined, f"data-class-{cls_result.data_class}")
                    continue

            raw, skip_reason = _read_confined_repo_file(repo_real, confined, max_file_bytes)
            if raw is None:
                if include_paths and skip_reason in ("unconfined-or-special", "not-regular-file", "multi-hardlink"):
                    raise ContextIndexError(f"explicit include path refused ({skip_reason}): {confined}")
                _record_other(confined, skip_reason)
                continue
            if b"\x00" in raw:
                _record_other(confined, "binary")
                continue
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                _record_other(confined, "non-utf8")
                continue

            dlp_summary = scan_for_secrets(
                text,
                deny_terms=deny_terms,
                allow_terms=allow_terms,
                redact_private=redact_private,
            )
            if dlp_summary.redacted:
                _record_dlp(confined, list(dlp_summary.classes))
                continue

            if total_bytes + len(raw) > max_total_bytes:
                _record_other(confined, "max-total-bytes-reached")
                continue

            digest = hashlib.sha256(raw).hexdigest()
            if digest not in written_blobs:
                _write_readonly_file(blobs_fd, digest, raw, file_mode)
                written_blobs.add(digest)
            total_bytes += len(raw)
            indexed_files.append(
                {
                    "path": confined,
                    "sha256": digest,
                    "bytes": len(raw),
                    "lines": len(text.splitlines()),
                    "symbols": _extract_symbols(confined, text),
                }
            )

        issues_cache: list[dict[str, Any]] = []
        if issues_json is not None:
            issues_cache, issues_dlp = _load_issues_cache(
                issues_json,
                deny_terms=deny_terms,
                allow_terms=allow_terms,
                redact_private=redact_private,
            )
            for item in issues_dlp:
                _record_dlp(str(item["path"]), list(item["classes"]))

        repo_name_raw = repo_real.name
        repo_name_dlp = scan_for_secrets(
            repo_name_raw,
            deny_terms=deny_terms,
            allow_terms=allow_terms,
            redact_private=redact_private,
        )
        safe_repo_name = (
            f"repo-{hashlib.sha256(repo_name_raw.encode('utf-8', 'replace')).hexdigest()[:12]}"
            if repo_name_dlp.redacted
            else repo_name_raw
        )

        stamp = (now or dt.datetime.now(dt.UTC)).isoformat()
        manifest: dict[str, Any] = {
            "v": SCHEMA_VERSION,
            "swarm_id": clean_swarm,
            "data_class": clean_class,
            "world_readable": bool(world_readable),
            "created_at": stamp,
            "repo_name": safe_repo_name,
            "file_count": len(indexed_files),
            "total_bytes": total_bytes,
            "files": indexed_files,
            "skipped_dlp": skipped_dlp,
            "skipped_other": skipped_other,
            "issues_cache": issues_cache,
            "manifest_sha256": "",
        }
        manifest["manifest_sha256"] = _manifest_digest(manifest)
        manifest_bytes = (_canonical_json(manifest) + "\n").encode("utf-8")
        if len(manifest_bytes) > MAX_MANIFEST_BYTES:
            raise ContextIndexError("manifest exceeds maximum allowed size")
        _write_readonly_file(bundle_fd, "manifest.json", manifest_bytes, file_mode)
        os.fsync(bundle_fd)
        return BuildReport(
            swarm_id=clean_swarm,
            data_class=clean_class,
            bundle_dir=str(abs_bundle),
            file_mode=f"0{file_mode:03o}",
            file_count=len(indexed_files),
            total_bytes=total_bytes,
            skipped_dlp_count=len(skipped_dlp),
            skipped_other_count=len(skipped_other),
            issues_count=len(issues_cache),
            manifest_sha256=str(manifest["manifest_sha256"]),
        )
    except BaseException:
        # Clean up any partial build artifacts (including manifest.json if fsync failed after replace).
        if verified_empty:
            with contextlib.suppress(OSError):
                os.unlink("manifest.json", dir_fd=bundle_fd)
            if blobs_fd is not None:
                with contextlib.suppress(OSError):
                    for name in os.listdir(blobs_fd):
                        with contextlib.suppress(OSError):
                            os.unlink(name, dir_fd=blobs_fd)
                os.close(blobs_fd)
                blobs_fd = None
            if created_blobs_dir:
                with contextlib.suppress(OSError):
                    os.rmdir("blobs", dir_fd=bundle_fd)
            with contextlib.suppress(OSError):
                for name in os.listdir(bundle_fd):
                    with contextlib.suppress(OSError):
                        os.unlink(name, dir_fd=bundle_fd)
        os.close(bundle_fd)
        bundle_fd = -1
        if created_leaf:
            with contextlib.suppress(OSError):
                os.rmdir(abs_bundle)
        raise
    finally:
        if blobs_fd is not None:
            os.close(blobs_fd)
        if bundle_fd >= 0:
            os.close(bundle_fd)


def _check_readonly_stat(info: os.stat_result, *, world_readable: bool, label: str) -> None:
    if not stat.S_ISREG(info.st_mode):
        raise BundleIntegrityError(f"{label} is not a regular file")
    if info.st_uid != os.geteuid():
        raise BundleIntegrityError(f"{label} is not owned by this user")
    if info.st_nlink != 1:
        raise BundleIntegrityError(f"{label} must not have multiple hardlinks")
    mode = stat.S_IMODE(info.st_mode)
    if mode & 0o222:
        raise BundleIntegrityError(f"{label} has write permission bits set (expected read-only)")
    expected_mode = 0o444 if world_readable else 0o400
    if mode != expected_mode:
        raise BundleIntegrityError(f"{label} has mode 0{mode:03o} (expected 0{expected_mode:03o})")


def _read_verified_manifest(bundle_fd: int) -> dict[str, Any]:
    try:
        m_fd = os.open("manifest.json", _FILE_READ_FLAGS, dir_fd=bundle_fd)
    except FileNotFoundError:
        raise BundleIntegrityError("manifest.json is missing") from None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise BundleIntegrityError("manifest.json must not be a symbolic link") from None
        raise BundleIntegrityError(f"cannot open manifest.json ({type(exc).__name__})") from None

    try:
        info = os.fstat(m_fd)
        if not stat.S_ISREG(info.st_mode):
            raise BundleIntegrityError("manifest.json is not a regular file")
        if info.st_uid != os.geteuid() or info.st_nlink != 1:
            raise BundleIntegrityError("manifest.json failed ownership or hardlink checks")
        mode = stat.S_IMODE(info.st_mode)
        if mode & 0o222 or mode not in (0o400, 0o444):
            raise BundleIntegrityError(f"manifest.json must be read-only 0400 or 0444 (got 0{mode:03o})")
        if info.st_size <= 0 or info.st_size > MAX_MANIFEST_BYTES:
            raise BundleIntegrityError("manifest.json size is out of bounds")
        raw = os.read(m_fd, MAX_MANIFEST_BYTES + 1)
    finally:
        os.close(m_fd)

    if len(raw) > MAX_MANIFEST_BYTES:
        raise BundleIntegrityError("manifest.json exceeds size cap")
    try:
        data = loads(raw, MAX_MANIFEST_BYTES)
    except (ValueError, UnicodeDecodeError):
        raise BundleIntegrityError("manifest.json is not valid bounded JSON") from None

    if not isinstance(data, dict) or set(data) != _MANIFEST_KEYS:
        raise BundleIntegrityError("manifest.json has invalid schema keys")
    if type(data["v"]) is not int or data["v"] != SCHEMA_VERSION:
        raise BundleIntegrityError("manifest.json has unsupported schema version")
    if type(data["swarm_id"]) is not str or not SWARM_ID_RE.fullmatch(data["swarm_id"]):
        raise BundleIntegrityError("manifest.json has invalid swarm_id")
    if type(data["data_class"]) is not str or data["data_class"] not in DATA_CLASSES:
        raise BundleIntegrityError("manifest.json has invalid data_class")
    if type(data["world_readable"]) is not bool:
        raise BundleIntegrityError("manifest.json world_readable must be boolean")
    if data["world_readable"] and data["data_class"] != "public":
        raise BundleIntegrityError("non-public bundle cannot be world-readable")
    _check_readonly_stat(info, world_readable=data["world_readable"], label="manifest.json")

    sig = data["manifest_sha256"]
    if type(sig) is not str or not SHA256_RE.fullmatch(sig):
        raise BundleIntegrityError("manifest.json digest format is invalid")
    if not hmac.compare_digest(sig, _manifest_digest(data)):
        raise BundleIntegrityError("manifest.json SHA-256 verification failed (tampered manifest)")

    files = data["files"]
    if not isinstance(files, list) or len(files) != data["file_count"] or len(files) > HARD_MAX_FILES:
        raise BundleIntegrityError("manifest.json files list does not match file_count")
    seen_paths: set[str] = set()
    computed_bytes = 0
    for entry in files:
        if not isinstance(entry, dict) or set(entry) != _FILE_ENTRY_KEYS:
            raise BundleIntegrityError("manifest file entry has invalid keys")
        rel = entry["path"]
        if type(rel) is not str or confine_repo_path(rel) != rel or rel in seen_paths:
            raise BundleIntegrityError("manifest file entry path is invalid or duplicated")
        seen_paths.add(rel)
        if type(entry["sha256"]) is not str or not SHA256_RE.fullmatch(entry["sha256"]):
            raise BundleIntegrityError(f"manifest sha256 invalid for {rel}")
        if type(entry["bytes"]) is not int or not (0 <= entry["bytes"] <= HARD_MAX_FILE_BYTES):
            raise BundleIntegrityError(f"manifest byte count invalid for {rel}")
        if type(entry["lines"]) is not int or entry["lines"] < 0:
            raise BundleIntegrityError(f"manifest line count invalid for {rel}")
        syms = entry["symbols"]
        if not isinstance(syms, list) or len(syms) > MAX_SYMBOLS_PER_FILE:
            raise BundleIntegrityError(f"manifest symbols list invalid for {rel}")
        for sym in syms:
            if (
                not isinstance(sym, dict)
                or set(sym) != _SYMBOL_KEYS
                or type(sym["kind"]) is not str
                or type(sym["name"]) is not str
                or type(sym["line"]) is not int
                or sym["line"] < 1
            ):
                raise BundleIntegrityError(f"manifest symbol entry invalid for {rel}")
        computed_bytes += entry["bytes"]

    if type(data["total_bytes"]) is not int or computed_bytes != data["total_bytes"]:
        raise BundleIntegrityError("manifest total_bytes mismatch")
    if not isinstance(data["skipped_dlp"], list) or len(data["skipped_dlp"]) > HARD_MAX_FILES * 2:
        raise BundleIntegrityError("manifest skipped_dlp must be a bounded list")
    for item in data["skipped_dlp"]:
        if (
            not isinstance(item, dict)
            or set(item) != {"path", "classes"}
            or type(item["path"]) is not str
            or not isinstance(item["classes"], list)
            or any(type(c) is not str for c in item["classes"])
        ):
            raise BundleIntegrityError("manifest skipped_dlp entry is invalid")
    if not isinstance(data["skipped_other"], list) or len(data["skipped_other"]) > HARD_MAX_FILES * 4:
        raise BundleIntegrityError("manifest skipped_other must be a bounded list")
    for item in data["skipped_other"]:
        if (
            not isinstance(item, dict)
            or set(item) != {"path", "reason"}
            or type(item["path"]) is not str
            or type(item["reason"]) is not str
        ):
            raise BundleIntegrityError("manifest skipped_other entry is invalid")
    if not isinstance(data["issues_cache"], list):
        raise BundleIntegrityError("manifest issues_cache must be a list")
    if data["world_readable"] and data["issues_cache"]:
        raise BundleIntegrityError("world-readable bundle must not contain issues_cache")
    return data


def _verify_all_blobs(bundle_fd: int, manifest: Mapping[str, Any]) -> None:
    world_readable = bool(manifest["world_readable"])
    expected_dir_mode = 0o755 if world_readable else 0o700
    root_info = os.fstat(bundle_fd)
    if root_info.st_uid != os.geteuid():
        raise BundleIntegrityError("bundle root directory is not owned by this user")
    root_mode = stat.S_IMODE(root_info.st_mode)
    if root_mode != expected_dir_mode:
        raise BundleIntegrityError(
            f"bundle root directory has mode 0{root_mode:03o} (expected 0{expected_dir_mode:03o})"
        )
    top_entries = set(os.listdir(bundle_fd))
    if top_entries != {"manifest.json", "blobs"}:
        raise BundleIntegrityError("unexpected extra or missing entries in bundle root")
    try:
        blobs_fd = os.open("blobs", _DIR_FLAGS, dir_fd=bundle_fd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise BundleIntegrityError("blobs directory must not be a symbolic link or non-directory") from None
        raise BundleIntegrityError("blobs directory is missing or unreadable") from None

    try:
        b_info = os.fstat(blobs_fd)
        if b_info.st_uid != os.geteuid():
            raise BundleIntegrityError("blobs directory is not owned by this user")
        blobs_mode = stat.S_IMODE(b_info.st_mode)
        if blobs_mode != expected_dir_mode:
            raise BundleIntegrityError(
                f"blobs directory has mode 0{blobs_mode:03o} (expected 0{expected_dir_mode:03o})"
            )

        expected_digests: dict[str, int] = {}
        for entry in manifest["files"]:
            digest = str(entry["sha256"])
            size = int(entry["bytes"])
            if digest in expected_digests and expected_digests[digest] != size:
                raise BundleIntegrityError("conflicting blob sizes for identical SHA-256")
            expected_digests[digest] = size

        actual_entries = set(os.listdir(blobs_fd))
        if actual_entries != set(expected_digests):
            raise BundleIntegrityError("blobs directory entries do not match manifest digests")

        world_readable = bool(manifest["world_readable"])
        for digest, expected_size in sorted(expected_digests.items()):
            try:
                fd = os.open(digest, _FILE_READ_FLAGS, dir_fd=blobs_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise BundleIntegrityError(f"blob {digest[:12]} must not be a symbolic link") from None
                raise BundleIntegrityError(f"blob {digest[:12]} cannot be opened") from None
            try:
                info = os.fstat(fd)
                _check_readonly_stat(info, world_readable=world_readable, label=f"blob {digest[:12]}")
                if info.st_size != expected_size:
                    raise BundleIntegrityError(f"blob {digest[:12]} size mismatch")
                hasher = hashlib.sha256()
                total = 0
                while True:
                    chunk = os.read(fd, 65_536)
                    if not chunk:
                        break
                    hasher.update(chunk)
                    total += len(chunk)
                    if total > expected_size:
                        raise BundleIntegrityError(f"blob {digest[:12]} grew during verification")
            finally:
                os.close(fd)
            if total != expected_size or not hmac.compare_digest(hasher.hexdigest(), digest):
                raise BundleIntegrityError(f"blob {digest[:12]} SHA-256 content verification failed")
    finally:
        os.close(blobs_fd)


def verify_bundle(bundle_dir: Path) -> VerifyReport:
    """Verify read-only permissions, confinement, schema, manifest SHA-256, and every blob SHA-256."""
    try:
        bundle_fd, _ = _open_trusted_dir(bundle_dir, create=False)
    except (ContextIndexError, FileNotFoundError) as exc:
        msg = "bundle directory does not exist" if isinstance(exc, FileNotFoundError) else str(exc)
        return VerifyReport(False, "", "", 0, 0, 0, "", error=msg)

    try:
        manifest = _read_verified_manifest(bundle_fd)
        _verify_all_blobs(bundle_fd, manifest)
        return VerifyReport(
            verified=True,
            swarm_id=str(manifest["swarm_id"]),
            data_class=str(manifest["data_class"]),
            file_count=int(manifest["file_count"]),
            total_bytes=int(manifest["total_bytes"]),
            issues_count=len(manifest["issues_cache"]),
            manifest_sha256=str(manifest["manifest_sha256"]),
        )
    except BundleIntegrityError as exc:
        return VerifyReport(False, "", "", 0, 0, 0, "", error=str(exc))
    finally:
        os.close(bundle_fd)


def load_verified_manifest(bundle_dir: Path) -> dict[str, Any]:
    """Load and fully verify the bundle manifest and every blob; raises BundleIntegrityError on tamper."""
    try:
        bundle_fd, _ = _open_trusted_dir(bundle_dir, create=False)
    except FileNotFoundError:
        raise BundleIntegrityError("bundle directory does not exist") from None
    try:
        manifest = _read_verified_manifest(bundle_fd)
        _verify_all_blobs(bundle_fd, manifest)
        return manifest
    finally:
        os.close(bundle_fd)


def read_bundle_file(bundle_dir: Path, rel_path: str) -> str:
    """Read one verified file from the read-only context bundle by repo-relative path.

    Verifies the full bundle (manifest SHA-256, read-only modes, and all sibling blobs) before returning.
    """
    confined = confine_repo_path(rel_path)
    if confined is None:
        raise ConfigError("requested path failed repo-relative confinement")
    try:
        bundle_fd, _ = _open_trusted_dir(bundle_dir, create=False)
    except FileNotFoundError:
        raise BundleIntegrityError("bundle directory does not exist") from None
    try:
        manifest = _read_verified_manifest(bundle_fd)
        _verify_all_blobs(bundle_fd, manifest)
        target = next((entry for entry in manifest["files"] if entry["path"] == confined), None)
        if target is None:
            raise ContextIndexError(f"path not present in context bundle: {confined}")
        digest = str(target["sha256"])
        expected_size = int(target["bytes"])
        world_readable = bool(manifest["world_readable"])
        try:
            blobs_fd = os.open("blobs", _DIR_FLAGS, dir_fd=bundle_fd)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise BundleIntegrityError("blobs directory must not be a symbolic link or non-directory") from None
            raise BundleIntegrityError("blobs directory is missing or unreadable") from None
        try:
            try:
                fd = os.open(digest, _FILE_READ_FLAGS, dir_fd=blobs_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise BundleIntegrityError(f"blob {digest[:12]} must not be a symbolic link") from None
                raise BundleIntegrityError(f"blob {digest[:12]} cannot be opened") from None
            try:
                info = os.fstat(fd)
                _check_readonly_stat(info, world_readable=world_readable, label=f"blob {digest[:12]}")
                if info.st_size != expected_size:
                    raise BundleIntegrityError("blob size mismatch")
                chunks: list[bytes] = []
                total = 0
                while True:
                    piece = os.read(fd, 65_536)
                    if not piece:
                        break
                    chunks.append(piece)
                    total += len(piece)
                    if total > expected_size:
                        raise BundleIntegrityError("blob grew during read")
            finally:
                os.close(fd)
        finally:
            os.close(blobs_fd)
        raw = b"".join(chunks)
        if total != expected_size or not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), digest):
            raise BundleIntegrityError("blob SHA-256 verification failed during read")
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            raise BundleIntegrityError("blob is not valid UTF-8") from None
    finally:
        os.close(bundle_fd)


def search_bundle_symbols(bundle_dir: Path, query: str) -> list[dict[str, Any]]:
    """Search verified symbol outlines in the context bundle by case-insensitive substring."""
    if type(query) is not str or not query.strip() or len(query) > 120:
        raise ConfigError("symbol query must be 1..120 non-blank characters")
    manifest = load_verified_manifest(bundle_dir)
    needle = query.strip().casefold()
    matches: list[dict[str, Any]] = []
    for entry in manifest["files"]:
        for sym in entry["symbols"]:
            if needle in sym["name"].casefold():
                matches.append(
                    {
                        "path": entry["path"],
                        "kind": sym["kind"],
                        "name": sym["name"],
                        "line": sym["line"],
                    }
                )
    return matches


__all__ = [
    "DEFAULT_MAX_FILES",
    "DEFAULT_MAX_FILE_BYTES",
    "EXIT_ERROR",
    "EXIT_OK",
    "EXIT_VERIFY_FAILED",
    "BuildReport",
    "BundleIntegrityError",
    "ContextIndexError",
    "VerifyReport",
    "build_bundle",
    "load_verified_manifest",
    "read_bundle_file",
    "search_bundle_symbols",
    "verify_bundle",
]
