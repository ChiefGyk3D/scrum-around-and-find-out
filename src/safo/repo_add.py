# SPDX-License-Identifier: Apache-2.0
"""Atomic, owner-authorized repository onboarding for agents.yaml and board.yaml (#1343).

Provides `safo repo add` and `safo repo approve`:
- Confinement via directory descriptors (`dir_fd`), `O_NOFOLLOW`, `O_NONBLOCK`, `st_nlink == 1`,
  and owner/permission checks (refusing symlinks, hardlinks, FIFOs, and group/world-writable files
  or config directories).
- Refuses silent `data_class` downgrades (for example `private -> public` or `sensitive -> internal`)
  unless `--allow-reclassify` is explicitly supplied AND owner-approved.
- Validates both updated YAML files against SAFO's real loaders (`agentsfile.parse_agents` and
  `schema.parse_board`) before committing; creates 0600 backups in a 0700 directory; commits both
  files atomically at mode 0600; and automatically rolls back both files on any write or read-back
  validation error.
- Supports single-use, exact-parameter authorization via `approvalbroker` UDS or hardware-key-signed
  receipts (`geminisign`), as well as direct interactive owner terminal confirmation.
"""

from __future__ import annotations

import contextlib
import copy
import datetime as dt
import difflib
import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import shlex
import stat
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

import yaml

from safo import agentsfile, bounded, gemini, geminisign, guardlog, localfiles, schema, trust
from safo.approvalbroker import client as broker_client
from safo.broker.records import parse_stamp
from safo.errors import ConfigError

DATA_CLASS_RANK: dict[str, int] = {
    "public": 0,
    "internal": 1,
    "private": 2,
    "sensitive": 3,
}
REPO_ADD_PURPOSE = "safo-repo-add-v1"
DEFAULT_APPROVAL_TTL_SECONDS = 300
MAX_APPROVAL_TTL_SECONDS = 900
MAX_YAML_BYTES = 1_048_576
MAX_RECEIPT_BYTES = 4096
USED_LOG = "used-nonces"
USED_LOG_CAP = 1_048_576
LOCK_NAME = ".repo-add.lock"
TXN_JOURNAL_NAME = ".repo-add.txn"
DEFAULT_LOCK_TIMEOUT = 5.0
DEFAULT_SIGNERS = Path("/etc/safo/model-approval-signers")
DEFAULT_REVOKED = Path("/etc/safo/model-approval-revoked")

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_HEX64 = re.compile(r"[0-9a-f]{64}")
_NONCE_RE = re.compile(r"[0-9a-f]{32,64}")
_RECEIPT_FIELDS = frozenset({"version", "purpose", "action_digest", "created", "expires_at", "nonce"})
_TXN_FIELDS = frozenset(
    {"version", "agents_path", "board_path", "agents_backup", "board_backup", "agents_sha256", "board_sha256"}
)
_MAX_GATE_APP_ID = 2**63 - 1

AGENT_ENV_PREFIXES = ("CLAUDE", "CODEX", "ANTIGRAVITY", "SAFO_WORKER")
_AGENT_PROC_NAMES = frozenset({"claude", "claude.exe", "claude-code", "codex", "antigravity"})


class ApprovalError(ConfigError):
    """Owner authorization is missing, invalid, tampered, expired, or replayed."""


class _NoAliasSafeDumper(yaml.SafeDumper):
    """SafeDumper that never emits YAML anchors or aliases (which SAFO's loader refuses)."""

    def ignore_aliases(self, data: Any) -> bool:
        return True


def dump_yaml(data: Any) -> str:
    """Serialize YAML deterministically without anchors, aliases, or line wrapping."""
    return yaml.dump(
        data,
        Dumper=_NoAliasSafeDumper,
        sort_keys=False,
        default_flow_style=False,
        allow_unicode=False,
        width=10_000,
    )


def _utc_stamp(when: dt.datetime) -> str:
    return when.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_repo_slug(slug: str) -> tuple[str, str]:
    """Strictly validate OWNER/REPO in ASCII matching both agentsfile and board.yaml schemas."""
    if not isinstance(slug, str) or not slug or not slug.isascii():
        raise ConfigError("repository must be a non-empty ASCII OWNER/REPO slug")
    if "\x00" in slug or "\\" in slug or slug.count("/") != 1 or slug != slug.strip():
        raise ConfigError(f"invalid repository slug {slug!r}: expected OWNER/REPO")
    owner, name = slug.split("/", 1)
    if name in (".", "..") or ".." in name:
        raise ConfigError(f"invalid repository name in {slug!r}")
    if (
        schema.LOGIN.fullmatch(owner) is None
        or schema.REPO_NAME.fullmatch(name) is None
        or agentsfile.REPO_SLUG.fullmatch(slug) is None
    ):
        raise ConfigError(f"invalid repository slug {slug!r}: expected OWNER/REPO")
    return owner, name


def validate_data_class(value: str) -> str:
    if not isinstance(value, str) or value not in agentsfile.DATA_CLASSES:
        allowed = ", ".join(agentsfile.DATA_CLASSES)
        raise ConfigError(f"--data-class must be one of: {allowed}")
    return value


def validate_stage(value: str) -> str:
    if not isinstance(value, str) or value not in agentsfile.STAGES:
        allowed = ", ".join(agentsfile.STAGES)
        raise ConfigError(f"--stage must be one of: {allowed}")
    return value


def validate_gate(value: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or len(value) > 100
        or not value.isprintable()
        or "\n" in value
        or "\r" in value
        or "\x00" in value
    ):
        raise ConfigError("--gate must be one printable line of 1 to 100 characters with no edge spaces")
    return value


def validate_gate_app_id(value: int | None) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or type(value) is not int or not 1 <= value <= _MAX_GATE_APP_ID:
        raise ConfigError("--gate-app-id must be a positive integer")
    return value


def validate_area(value: str | None) -> str | None:
    if value is None:
        return None
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or len(value) > 100
        or not value.isprintable()
        or "\n" in value
        or "\r" in value
        or "\x00" in value
    ):
        raise ConfigError("--area must be one printable line of 1 to 100 characters with no edge spaces")
    return value


def validate_ttl(ttl_seconds: int) -> int:
    if isinstance(ttl_seconds, bool) or type(ttl_seconds) is not int:
        raise ConfigError(f"--approval-ttl must be an integer between 1 and {MAX_APPROVAL_TTL_SECONDS}")
    if not 1 <= ttl_seconds <= MAX_APPROVAL_TTL_SECONDS:
        raise ConfigError(f"--approval-ttl must be between 1 and {MAX_APPROVAL_TTL_SECONDS} seconds")
    return ttl_seconds


def is_data_class_downgrade(previous: str | None, new: str) -> bool:
    """True when `new` is strictly less restrictive than `previous`."""
    if previous is None:
        return False
    return DATA_CLASS_RANK[new] < DATA_CLASS_RANK[previous]


def resolve_config_paths(
    env: Mapping[str, str],
    *,
    config_dir: str | Path | None = None,
    agents_file: str | Path | None = None,
    board_file: str | Path | None = None,
) -> tuple[Path, Path]:
    """Resolve configurable agents.yaml and board.yaml paths with zero hardcoded personal paths."""
    base_dir: Path | None
    if config_dir is not None and str(config_dir):
        raw_dir = str(config_dir)
        if "\x00" in raw_dir:
            raise ConfigError("--config-dir contains a NUL byte")
        base_dir = Path(raw_dir).expanduser()
        if not base_dir.is_absolute() or ".." in base_dir.parts:
            raise ConfigError("--config-dir must be an absolute path without '..'")
    else:
        base_dir = guardlog.config_dir(env)

    def _pick(explicit: str | Path | None, env_name: str, default_name: str, label: str) -> Path:
        raw = str(explicit) if explicit is not None and str(explicit) else ""
        if raw:
            if "\x00" in raw:
                raise ConfigError(f"{label} contains a NUL byte")
            chosen = Path(raw).expanduser()
            if not chosen.is_absolute() or ".." in chosen.parts:
                raise ConfigError(f"{label} must be an absolute path without '..'")
            return localfiles.refuse_workspace(chosen, env, label, explicit=True)
        if config_dir is not None and str(config_dir) and base_dir is not None:
            return localfiles.refuse_workspace(base_dir / default_name, env, label, explicit=True)
        from_env = env.get(env_name, "").strip()
        if from_env:
            if "\x00" in from_env:
                raise ConfigError(f"{env_name} contains a NUL byte")
            chosen = Path(from_env).expanduser()
            if not chosen.is_absolute() or ".." in chosen.parts:
                raise ConfigError(f"{env_name} must be an absolute path without '..'")
            return localfiles.refuse_workspace(chosen, env, label, explicit=True)
        if base_dir is None:
            raise ConfigError(f"cannot determine {label}: set HOME, XDG_CONFIG_HOME, or --config-dir")
        return localfiles.refuse_workspace(base_dir / default_name, env, label, explicit=False)

    agents_path = _pick(agents_file, "SAFO_AGENTS", "agents.yaml", "the agents file")
    board_path = _pick(board_file, "SAFO_BOARD", "board.yaml", "the board file")
    return agents_path, board_path


def resolve_agents_local_path(
    env: Mapping[str, str],
    agents_path: Path,
    *,
    agents_local_file: str | Path | None = None,
) -> Path:
    """Resolve optional agents.local.yaml override honoring --agents-local and $SAFO_AGENTS_LOCAL."""
    raw = str(agents_local_file) if agents_local_file is not None and str(agents_local_file) else ""
    if raw:
        if "\x00" in raw:
            raise ConfigError("the local agents file contains a NUL byte")
        chosen = Path(raw).expanduser()
        if not chosen.is_absolute() or ".." in chosen.parts:
            raise ConfigError("the local agents file must be an absolute path without '..'")
        return localfiles.refuse_workspace(chosen, env, "the local agents file", explicit=True)
    from_env = env.get("SAFO_AGENTS_LOCAL", "").strip()
    if from_env:
        if "\x00" in from_env:
            raise ConfigError("SAFO_AGENTS_LOCAL contains a NUL byte")
        chosen = Path(from_env).expanduser()
        if not chosen.is_absolute() or ".." in chosen.parts:
            raise ConfigError("SAFO_AGENTS_LOCAL must be an absolute path without '..'")
        return localfiles.refuse_workspace(chosen, env, "the local agents file", explicit=True)
    return localfiles.refuse_workspace(
        agents_path.parent / "agents.local.yaml", env, "the local agents file", explicit=False
    )


def default_approval_state_dir(env: Mapping[str, str]) -> Path:
    base = guardlog.state_dir(env)
    if base is None:
        raise ConfigError("cannot determine approval state directory: set HOME or XDG_STATE_HOME")
    return base.parent / "repo-add-approvals"


# -- Descriptor-confined filesystem primitives --------------------------------


@dataclass(frozen=True)
class FileSnapshot:
    raw: bytes
    sha256: str
    identity: tuple[int, ...]


def _stat_identity(info: os.stat_result) -> tuple[int, ...]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_size,
        info.st_mode,
        info.st_uid,
        info.st_nlink,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _check_safe_path_object(path: Path, label: str) -> tuple[str, ...]:
    raw = os.fspath(path)
    if not raw or "\x00" in raw or not path.is_absolute() or ".." in path.parts:
        raise ConfigError(f"{label} must be an absolute path without '..' or NUL bytes")
    return path.parts


def _open_confined_dir(path: Path, *, require_private: bool = False, create_missing: bool = False) -> int:
    """Open `path` component-by-component with O_NOFOLLOW and verify ownership and permissions via fstat."""
    parts = _check_safe_path_object(path, "directory path")
    dir_fd: int | None = None
    try:
        dir_fd = os.open(parts[0], _DIR_FLAGS)
        trust._check_directory(dir_fd, allow_private_group=True)
        for index, part in enumerate(parts[1:], start=1):
            is_leaf = index == len(parts) - 1
            try:
                nxt = os.open(part, _DIR_FLAGS, dir_fd=dir_fd)
            except FileNotFoundError:
                if not create_missing:
                    raise
                with contextlib.suppress(FileExistsError):
                    os.mkdir(part, 0o700, dir_fd=dir_fd)
                nxt = os.open(part, _DIR_FLAGS, dir_fd=dir_fd)
            os.close(dir_fd)
            dir_fd = nxt
            if not is_leaf:
                trust._check_directory(dir_fd, allow_private_group=True)
        info = os.fstat(dir_fd)
        if not stat.S_ISDIR(info.st_mode):
            raise ConfigError("target directory is not a directory")
        if info.st_uid != os.geteuid():
            raise ConfigError("target directory is not owned by this user")
        forbidden_bits = 0o077 if require_private else 0o022
        if info.st_mode & forbidden_bits:
            kind = "private (0700)" if require_private else "not group- or world-writable"
            raise ConfigError(f"target directory permissions are unsafe (must be {kind})")
        return dir_fd
    except ConfigError:
        if dir_fd is not None:
            os.close(dir_fd)
        raise
    except OSError as exc:
        if dir_fd is not None:
            os.close(dir_fd)
        raise ConfigError(f"cannot safely open directory without following symlinks: {exc.strerror or exc}") from None


def _ensure_private_subdir(parent_fd: int, name: str) -> int:
    if not name or "/" in name or "\\" in name or "\x00" in name or name in (".", ".."):
        raise ConfigError("invalid subdirectory name")
    try:
        with contextlib.suppress(FileExistsError):
            os.mkdir(name, 0o700, dir_fd=parent_fd)
        fd = os.open(name, _DIR_FLAGS, dir_fd=parent_fd)
    except OSError as exc:
        raise ConfigError(f"cannot safely open private subdirectory: {exc.strerror or exc}") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or (info.st_mode & 0o077):
            raise ConfigError("private subdirectory is not an owner-only 0700 directory")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _check_regular_file_fd(fd: int, label: str, *, require_0600: bool = False) -> os.stat_result:
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
        raise ConfigError(f"{label} is not a regular file")
    if info.st_uid != os.geteuid():
        raise ConfigError(f"{label} is not owned by this user")
    if info.st_nlink != 1:
        raise ConfigError(f"{label} must not be hardlinked (st_nlink={info.st_nlink})")
    forbidden = 0o077 if require_0600 else 0o022
    if info.st_mode & forbidden:
        detail = "owner-only (0600)" if require_0600 else "not group- or world-writable"
        raise ConfigError(f"{label} permissions are unsafe (must be {detail})")
    return info


def _read_confined_file(
    dir_fd: int,
    filename: str,
    label: str,
    *,
    limit: int = MAX_YAML_BYTES,
    require_0600: bool = False,
) -> FileSnapshot:
    if not filename or "/" in filename or "\\" in filename or "\x00" in filename or filename in (".", ".."):
        raise ConfigError(f"invalid filename for {label}")
    try:
        fd = os.open(filename, _FILE_READ_FLAGS, dir_fd=dir_fd)
    except FileNotFoundError:
        raise ConfigError(f"{label} does not exist") from None
    except OSError as exc:
        raise ConfigError(f"{label} cannot be opened without following symlinks: {exc.strerror or exc}") from None
    try:
        before = _check_regular_file_fd(fd, label, require_0600=require_0600)
        if before.st_size > limit:
            raise ConfigError(f"{label} exceeds maximum size ({limit} bytes)")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65_536, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                raise ConfigError(f"{label} exceeds maximum size ({limit} bytes)")
        after = os.fstat(fd)
    except ConfigError:
        raise
    except OSError as exc:
        raise ConfigError(f"{label} cannot be read: {exc.strerror or exc}") from None
    finally:
        os.close(fd)
    if _stat_identity(before) != _stat_identity(after) or total != before.st_size:
        raise ConfigError(f"{label} changed while it was being read")
    raw = b"".join(chunks)
    return FileSnapshot(raw=raw, sha256=hashlib.sha256(raw).hexdigest(), identity=_stat_identity(before))


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError("short write")
        view = view[written:]


def _write_exclusive_0600(dir_fd: int, filename: str, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(filename, flags, 0o600, dir_fd=dir_fd)
    try:
        os.fchmod(fd, 0o600)
        _write_all(fd, data)
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        with contextlib.suppress(OSError):
            os.unlink(filename, dir_fd=dir_fd)
        raise
    os.close(fd)
    os.fsync(dir_fd)


def _stage_temp_0600(dir_fd: int, prefix: str, data: bytes) -> str:
    for _ in range(32):
        candidate = f".{prefix}.{secrets.token_hex(8)}.tmp"
        try:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
            fd = os.open(candidate, flags, 0o600, dir_fd=dir_fd)
        except FileExistsError:
            continue
        try:
            os.fchmod(fd, 0o600)
            _write_all(fd, data)
            os.fsync(fd)
        except BaseException:
            os.close(fd)
            with contextlib.suppress(OSError):
                os.unlink(candidate, dir_fd=dir_fd)
            raise
        os.close(fd)
        return candidate
    raise ConfigError("could not allocate temporary staging file")


@contextlib.contextmanager
def _lock_dir_fd(dir_fd: int, lock_name: str = LOCK_NAME, timeout: float = DEFAULT_LOCK_TIMEOUT) -> Iterator[None]:
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        fd = os.open(lock_name, flags, 0o600, dir_fd=dir_fd)
    except OSError as exc:
        raise ConfigError(f"cannot open lock file safely: {exc.strerror or exc}") from None
    try:
        _check_regular_file_fd(fd, "lock file", require_0600=True)
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ConfigError("lock busy: another repo update is in progress") from None
                time.sleep(min(0.01, remaining))
        yield
    finally:
        os.close(fd)


# -- Canonical action envelope & single-use approval receipt store ------------


class ActionEnvelope(Protocol):
    def digest(self) -> str: ...
    def broker_prompt(self, nonce: str) -> str: ...


@dataclass(frozen=True)
class RepoAddAction:
    """Exact parameters bound by approval receipts and approvalbroker requests."""

    repo: str
    data_class: str
    stage: str
    gate: str
    gate_app_id: int | None
    area: str | None
    agents_path: str
    board_path: str
    backup_dir: str = ""
    agents_local_path: str = ""
    allow_reclassify: bool = False
    previous_data_class: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": "repo_add",
            "agents_local_path": self.agents_local_path,
            "agents_path": self.agents_path,
            "allow_reclassify": self.allow_reclassify,
            "area": self.area,
            "backup_dir": self.backup_dir,
            "board_path": self.board_path,
            "data_class": self.data_class,
            "gate": self.gate,
            "gate_app_id": self.gate_app_id,
            "previous_data_class": self.previous_data_class,
            "repo": self.repo,
            "stage": self.stage,
            "version": 1,
        }

    def canonical_json(self) -> str:
        return geminisign.canonical(self.to_dict())

    def digest(self) -> str:
        return hashlib.sha256(self.canonical_json().encode("ascii")).hexdigest()

    def broker_prompt(self, nonce: str) -> str:
        if _NONCE_RE.fullmatch(nonce) is None:
            raise ApprovalError("invalid approval nonce")
        return geminisign.canonical(
            {
                "action_digest": self.digest(),
                "nonce": nonce,
                "params": self.to_dict(),
                "purpose": REPO_ADD_PURPOSE,
                "version": 1,
            }
        )


@dataclass(frozen=True)
class RepoRecoverAction:
    """Exact transaction recovery parameters bound to journal and verified backup digests."""

    agents_path: str
    board_path: str
    agents_backup: str
    board_backup: str
    agents_sha256: str
    board_sha256: str
    journal_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": "repo_recover",
            "agents_backup": self.agents_backup,
            "agents_path": self.agents_path,
            "agents_sha256": self.agents_sha256,
            "board_backup": self.board_backup,
            "board_path": self.board_path,
            "board_sha256": self.board_sha256,
            "journal_sha256": self.journal_sha256,
            "version": 1,
        }

    def canonical_json(self) -> str:
        return geminisign.canonical(self.to_dict())

    def digest(self) -> str:
        return hashlib.sha256(self.canonical_json().encode("ascii")).hexdigest()

    def broker_prompt(self, nonce: str) -> str:
        if _NONCE_RE.fullmatch(nonce) is None:
            raise ApprovalError("invalid approval nonce")
        return geminisign.canonical(
            {
                "action_digest": self.digest(),
                "nonce": nonce,
                "params": self.to_dict(),
                "purpose": REPO_ADD_PURPOSE,
                "version": 1,
            }
        )


@dataclass(frozen=True)
class ReceiptRecord:
    action_digest: str
    created: dt.datetime
    expires_at: dt.datetime
    nonce: str


@dataclass(frozen=True)
class VerifiedApproval:
    method: str  # "hardware-key" | "broker"
    nonce: str
    signer: str
    action_digest: str


def build_receipt_payload(
    action: ActionEnvelope,
    *,
    now: dt.datetime,
    ttl_seconds: int = DEFAULT_APPROVAL_TTL_SECONDS,
    nonce: str | None = None,
) -> tuple[str, str]:
    """Build canonical ASCII receipt payload bound to `action.digest()` with bounded TTL."""
    ttl = validate_ttl(ttl_seconds)
    token = nonce if nonce is not None else secrets.token_hex(24)
    if _NONCE_RE.fullmatch(token) is None:
        raise ApprovalError("invalid approval nonce format")
    created_dt = now.astimezone(dt.UTC).replace(microsecond=0)
    expires_dt = created_dt + dt.timedelta(seconds=ttl)
    payload = geminisign.canonical(
        {
            "action_digest": action.digest(),
            "created": _utc_stamp(created_dt),
            "expires_at": _utc_stamp(expires_dt),
            "nonce": token,
            "purpose": REPO_ADD_PURPOSE,
            "version": 1,
        }
    )
    parse_receipt_payload(payload)
    return token, payload


def parse_receipt_payload(text: object) -> ReceiptRecord:
    """Strictly parse a canonical ASCII repo-add approval receipt payload."""
    if type(text) is not str or not 0 < len(text) <= MAX_RECEIPT_BYTES or not text.isascii():
        raise ApprovalError("invalid approval receipt payload")
    try:
        data = bounded.loads(text, MAX_RECEIPT_BYTES)
        if type(data) is not dict or set(data) != _RECEIPT_FIELDS or geminisign.canonical(data) != text:
            raise ApprovalError("non-canonical approval receipt payload")
        if type(data["version"]) is not int or data["version"] != 1:
            raise ApprovalError("unsupported approval receipt version")
        if data["purpose"] != REPO_ADD_PURPOSE:
            raise ApprovalError("wrong approval receipt purpose")
        action_digest = data["action_digest"]
        nonce = data["nonce"]
        if type(action_digest) is not str or _HEX64.fullmatch(action_digest) is None:
            raise ApprovalError("invalid action_digest in approval receipt")
        if type(nonce) is not str or _NONCE_RE.fullmatch(nonce) is None:
            raise ApprovalError("invalid nonce in approval receipt")
        created = parse_stamp(data["created"])
        expires_at = parse_stamp(data["expires_at"])
        if created is None or expires_at is None:
            raise ApprovalError("invalid timestamp in approval receipt")
        delta = (expires_at - created).total_seconds()
        if not 0 < delta <= MAX_APPROVAL_TTL_SECONDS:
            raise ApprovalError("approval receipt TTL exceeds allowed maximum")
        return ReceiptRecord(action_digest=action_digest, created=created, expires_at=expires_at, nonce=nonce)
    except ApprovalError:
        raise
    except (ValueError, TypeError, RecursionError):
        raise ApprovalError("invalid approval receipt payload") from None


class ApprovalReceiptStore:
    """Owner-only 0700 store for single-use exact-parameter repo-add approvals."""

    def __init__(self, directory: Path) -> None:
        self.directory = Path(directory)
        _check_safe_path_object(self.directory, "approval state directory")

    @contextlib.contextmanager
    def _locked_store(self, *, create: bool) -> Iterator[tuple[int, int]]:
        dir_fd = _open_confined_dir(self.directory, require_private=True, create_missing=create)
        try:
            with _lock_dir_fd(dir_fd, ".store.lock"):
                consumed_fd = _ensure_private_subdir(dir_fd, "consumed")
                try:
                    yield dir_fd, consumed_fd
                finally:
                    os.close(consumed_fd)
        finally:
            os.close(dir_fd)

    @staticmethod
    def _read_used_nonces(dir_fd: int) -> frozenset[str]:
        try:
            fd = os.open(USED_LOG, _FILE_READ_FLAGS, dir_fd=dir_fd)
        except FileNotFoundError:
            return frozenset()
        except OSError as exc:
            raise ApprovalError(f"approval replay log is unreadable: {exc.strerror or exc}") from None
        try:
            info = _check_regular_file_fd(fd, "approval replay log", require_0600=True)
            if info.st_size > USED_LOG_CAP:
                raise ApprovalError("approval replay log exceeds maximum size")
            raw = os.read(fd, USED_LOG_CAP + 1)
            if len(raw) > USED_LOG_CAP:
                raise ApprovalError("approval replay log exceeds maximum size")
            text = raw.decode("ascii")
            if text and not text.endswith("\n"):
                raise ApprovalError("approval replay log is corrupt")
            lines = [line for line in text.split("\n") if line]
            if any(_NONCE_RE.fullmatch(line) is None for line in lines):
                raise ApprovalError("approval replay log contains invalid entries")
            return frozenset(lines)
        except (ConfigError, UnicodeError) as exc:
            raise ApprovalError(f"approval replay log cannot be trusted: {exc}") from None
        finally:
            os.close(fd)

    @staticmethod
    def _append_used_nonce(dir_fd: int, nonce: str) -> None:
        if _NONCE_RE.fullmatch(nonce) is None:
            raise ApprovalError("invalid approval nonce")
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
        active_fd = os.open(USED_LOG, flags, 0o600, dir_fd=dir_fd)
        fd: int | None = active_fd
        try:
            info = _check_regular_file_fd(active_fd, "approval replay log", require_0600=True)
            if info.st_size + len(nonce) + 1 > USED_LOG_CAP:
                os.replace(USED_LOG, USED_LOG + ".1", src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                os.close(active_fd)
                fd = None
                active_fd = os.open(USED_LOG, flags | os.O_EXCL, 0o600, dir_fd=dir_fd)
                fd = active_fd
                _check_regular_file_fd(active_fd, "approval replay log", require_0600=True)
            _write_all(active_fd, (nonce + "\n").encode("ascii"))
            os.fsync(active_fd)
            os.fsync(dir_fd)
        finally:
            if fd is not None:
                os.close(fd)

    @staticmethod
    def _is_consumed(dir_fd: int, consumed_fd: int, nonce: str) -> bool:
        try:
            os.stat(nonce, dir_fd=consumed_fd, follow_symlinks=False)
            return True
        except FileNotFoundError:
            pass
        return nonce in ApprovalReceiptStore._read_used_nonces(dir_fd)

    @staticmethod
    def _read_receipt_envelope(dir_fd: int, nonce: str) -> tuple[str, str]:
        try:
            snap = _read_confined_file(
                dir_fd,
                nonce,
                "approval receipt",
                limit=MAX_RECEIPT_BYTES + geminisign.SIGNATURE_BYTES + 1024,
                require_0600=True,
            )
        except ConfigError as exc:
            raise ApprovalError(f"approval receipt unusable: {exc}") from None
        try:
            obj = bounded.loads(snap.raw.decode("ascii"), MAX_RECEIPT_BYTES + geminisign.SIGNATURE_BYTES + 1024)
        except (ValueError, UnicodeError):
            raise ApprovalError("approval receipt is not valid ASCII JSON") from None
        if type(obj) is not dict or set(obj) != {"payload", "signature"}:
            raise ApprovalError("approval receipt has unexpected fields")
        payload, signature = obj["payload"], obj["signature"]
        if type(payload) is not str or type(signature) is not str:
            raise ApprovalError("approval receipt fields must be strings")
        if not signature.isascii() or len(signature) > geminisign.SIGNATURE_BYTES:
            raise ApprovalError("approval receipt signature is invalid")
        return payload, signature

    def put_signed_receipt(
        self,
        payload: str,
        signature: str,
        *,
        trust_cfg: geminisign.Trust,
        now: dt.datetime,
    ) -> ReceiptRecord:
        """Verify and durably store one hardware-key-signed single-use approval receipt."""
        record = parse_receipt_payload(payload)
        if type(signature) is not str or not signature.isascii() or len(signature) > geminisign.SIGNATURE_BYTES:
            raise ApprovalError("invalid signature")
        try:
            verified = geminisign.verify(
                trust_cfg,
                payload.encode("ascii"),
                signature,
                namespace=geminisign.MODEL_APPROVAL_NAMESPACE,
                now=now,
            )
        except gemini.RefusedError as exc:
            raise ApprovalError(f"approval signature verification failed: {exc}") from None
        if not verified.hardware or verified.user_present is not True:
            raise ApprovalError("approval receipt requires a hardware security key touch")
        data = geminisign.canonical({"payload": payload, "signature": signature}).encode("ascii")
        with self._locked_store(create=True) as (dir_fd, consumed_fd):
            if self._is_consumed(dir_fd, consumed_fd, record.nonce):
                raise ApprovalError("replayed: approval nonce was already consumed")
            try:
                _write_exclusive_0600(dir_fd, record.nonce, data)
            except FileExistsError:
                raise ApprovalError("replayed: approval nonce already exists") from None
        return record

    def verify_and_consume_token(
        self,
        token: str,
        action: ActionEnvelope,
        *,
        trust_cfg: geminisign.Trust,
        now: dt.datetime,
    ) -> VerifiedApproval:
        """Verify exact-parameter binding, TTL, hardware-key signature, and single-use consumption."""
        if not isinstance(token, str) or _NONCE_RE.fullmatch(token) is None:
            raise ApprovalError("invalid --approval-token format (expected 32 to 64 lowercase hex characters)")
        with self._locked_store(create=False) as (dir_fd, consumed_fd):
            if self._is_consumed(dir_fd, consumed_fd, token):
                raise ApprovalError("replayed: approval token has already been used")
            payload, signature = self._read_receipt_envelope(dir_fd, token)
            record = parse_receipt_payload(payload)
            if not hmac.compare_digest(record.nonce, token):
                raise ApprovalError("tampered: receipt nonce does not match token identifier")
            if now < record.created or now >= record.expires_at:
                raise ApprovalError("expired: approval token is expired or not yet valid")
            expected_digest = action.digest()
            if not hmac.compare_digest(record.action_digest, expected_digest):
                raise ApprovalError(
                    "parameter-mismatch: approval token does not match the requested repo, data_class, stage, "
                    "gate, area, reclassification flag, or config paths"
                )
            try:
                verified = geminisign.verify(
                    trust_cfg,
                    payload.encode("ascii"),
                    signature,
                    namespace=geminisign.MODEL_APPROVAL_NAMESPACE,
                    now=now,
                )
            except gemini.RefusedError as exc:
                raise ApprovalError(f"signature-invalid: {exc}") from None
            if not verified.hardware or verified.user_present is not True:
                raise ApprovalError("signature-invalid: hardware key touch (user presence) is required")
            # Atomically consume before releasing lock so concurrent replays cannot succeed.
            try:
                marker_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
                marker_fd = os.open(token, marker_flags, 0o600, dir_fd=consumed_fd)
            except FileExistsError:
                raise ApprovalError("replayed: approval token was concurrently consumed") from None
            os.close(marker_fd)
            os.fsync(consumed_fd)
            os.replace(token, token, src_dir_fd=dir_fd, dst_dir_fd=consumed_fd)
            self._append_used_nonce(dir_fd, token)
            os.fsync(consumed_fd)
            os.fsync(dir_fd)
            return VerifiedApproval(
                method="hardware-key",
                nonce=token,
                signer=verified.label,
                action_digest=expected_digest,
            )

    def record_broker_nonce(self, nonce: str) -> None:
        """Atomically record a broker-approved nonce as consumed so it can never be replayed."""
        if not isinstance(nonce, str) or _NONCE_RE.fullmatch(nonce) is None:
            raise ApprovalError("invalid broker approval nonce")
        with self._locked_store(create=True) as (dir_fd, consumed_fd):
            if self._is_consumed(dir_fd, consumed_fd, nonce):
                raise ApprovalError("replayed: broker approval nonce has already been used")
            try:
                marker_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
                marker_fd = os.open(nonce, marker_flags, 0o600, dir_fd=consumed_fd)
            except FileExistsError:
                raise ApprovalError("replayed: broker approval nonce was concurrently consumed") from None
            os.close(marker_fd)
            self._append_used_nonce(dir_fd, nonce)
            os.fsync(consumed_fd)
            os.fsync(dir_fd)


def authorize_via_broker(
    action: ActionEnvelope,
    *,
    state_dir: Path,
    now: dt.datetime,
    ttl_seconds: int = DEFAULT_APPROVAL_TTL_SECONDS,
    nonce: str | None = None,
    socket_path: str | Path = broker_client.DEFAULT_SOCKET,
    expected_uid: int | None = 0,
    expected_peer_uid: int | None = None,
    expected_peer_user: str | None = broker_client.DEFAULT_PEER_USER,
    timeout: float = broker_client.DEFAULT_TIMEOUT_SECONDS,
    issue: str = "",
) -> VerifiedApproval:
    """Request exact-parameter approval from the root-owned approval broker and record single-use nonce."""
    ttl = validate_ttl(ttl_seconds)
    token = nonce if nonce is not None else secrets.token_hex(24)
    if _NONCE_RE.fullmatch(token) is None:
        raise ApprovalError("invalid broker approval nonce")
    store = ApprovalReceiptStore(state_dir)
    # Fail closed before contacting broker if the caller tried to reuse an already-spent nonce.
    with store._locked_store(create=True) as (dir_fd, consumed_fd):
        if store._is_consumed(dir_fd, consumed_fd, token):
            raise ApprovalError("replayed: broker approval nonce has already been used")

    if isinstance(action, RepoRecoverAction):
        task = "repo-recover"
    elif isinstance(action, RepoAddAction) and action.allow_reclassify:
        task = "repo-reclassify"
    else:
        task = broker_client.REPO_ADD_ROUTE
    decision = broker_client.request_action_approval(
        action_payload=action.broker_prompt(token),
        route=broker_client.REPO_ADD_ROUTE,
        model=broker_client.REPO_ADD_MODEL,
        client=broker_client.REPO_ADD_CLIENT,
        task=task,
        issue=issue,
        socket_path=socket_path,
        timeout=timeout,
        expected_uid=expected_uid,
        expected_peer_uid=expected_peer_uid,
        expected_peer_user=expected_peer_user,
        now=now,
        ttl_seconds=ttl,
    )
    if not decision.approved:
        detail = f" ({decision.diagnostic})" if decision.diagnostic else ""
        raise ApprovalError(f"approval broker refused: status={decision.status} code={decision.code}{detail}")
    store.record_broker_nonce(token)
    return VerifiedApproval(
        method="broker",
        nonce=token,
        signer="approvalbroker",
        action_digest=action.digest(),
    )


# -- Owner terminal check (speed bump, matching safo exempt) ------------------


def _proc_info(pid: int, root: str = "/proc") -> tuple[int, list[str]]:
    if not os.path.isdir(root):
        raise OSError("procfs unavailable")
    base = f"{root}/{pid}"
    with open(f"{base}/stat", "rb") as handle:
        stat_text = handle.read().decode("utf-8", "replace")
    parent = int(stat_text.rpartition(")")[2].split()[1])
    with open(f"{base}/comm", "rb") as handle:
        comm = handle.read().decode("utf-8", "replace").strip()
    with open(f"{base}/cmdline", "rb") as handle:
        argv = handle.read().decode("utf-8", "replace").split("\0")
    try:
        exe = os.readlink(f"{base}/exe")
    except OSError:
        exe = ""
    return parent, [comm, *argv[:2], exe]


def _is_agent_process(names: list[str]) -> bool:
    for name in names:
        base = os.path.basename(name).lower()
        parts = {part.lower() for part in name.split("/")}
        if base in _AGENT_PROC_NAMES or bool(parts & _AGENT_PROC_NAMES) or "@anthropic-ai/claude-code" in name:
            return True
    return False


def _has_agent_ancestor(root: str = "/proc", start: int | None = None) -> bool:
    pid = os.getpid() if start is None else start
    first = pid
    seen: set[int] = set()
    try:
        for _ in range(128):
            if pid <= 1:
                return False
            if pid in seen:
                return True
            seen.add(pid)
            parent, names = _proc_info(pid, root)
            if pid != first and _is_agent_process(names):
                return True
            pid = parent
    except (OSError, ValueError, IndexError):
        return True
    return True


def is_agent_session(env: Mapping[str, str], *, proc_root: str = "/proc") -> bool:
    """Speed-bump detection of an agent environment or ancestor process (fail-closed)."""
    if any(name.startswith(AGENT_ENV_PREFIXES) for name in env):
        return True
    named_pid = env.get("CLAUDE_PID", "")
    if named_pid.isdigit() and _has_agent_ancestor(root=proc_root, start=int(named_pid)):
        return True
    return _has_agent_ancestor(root=proc_root)


def format_owner_command(
    *,
    repo: str,
    data_class: str,
    stage: str,
    gate: str = agentsfile.DEFAULT_GATE,
    gate_app_id: int | None = None,
    area: str | None = None,
    config_dir: Path | None = None,
    agents_path: Path | None = None,
    agents_local_path: Path | None = None,
    board_path: Path | None = None,
    backup_dir: Path | None = None,
    approval_state_dir: Path | None = None,
    allow_reclassify: bool = False,
    subcommand: str = "add",
) -> str:
    """Build a single-line copy-paste command for the owner's terminal (shell-escaped)."""
    parts = [
        "safo",
        "repo",
        subcommand,
        repo,
        "--data-class",
        data_class,
        "--stage",
        stage,
    ]
    if gate != agentsfile.DEFAULT_GATE:
        parts.extend(["--gate", gate])
    if gate_app_id is not None:
        parts.extend(["--gate-app-id", str(gate_app_id)])
    if area is not None:
        parts.extend(["--area", area])
    if config_dir is not None:
        parts.extend(["--config-dir", str(config_dir)])
    if agents_path is not None:
        parts.extend(["--agents", str(agents_path)])
    if agents_local_path is not None:
        parts.extend(["--agents-local", str(agents_local_path)])
    if board_path is not None:
        parts.extend(["--board", str(board_path)])
    if backup_dir is not None:
        parts.extend(["--backup-dir", str(backup_dir)])
    if approval_state_dir is not None:
        parts.extend(["--approval-state-dir", str(approval_state_dir)])
    if allow_reclassify:
        parts.append("--allow-reclassify")
    return " ".join(shlex.quote(part) for part in parts)


# -- Planning, validation, atomic commit, and rollback ------------------------


@dataclass(frozen=True)
class RepoAddPlan:
    action: RepoAddAction
    agents_path: Path
    board_path: Path
    agents_snapshot: FileSnapshot
    board_snapshot: FileSnapshot
    agents_new_text: str
    board_new_text: str
    agents_changed: bool
    board_changed: bool
    agents_diff: str
    board_diff: str
    previous_data_class: str | None
    is_downgrade: bool

    @property
    def changed(self) -> bool:
        return self.agents_changed or self.board_changed

    @property
    def combined_diff(self) -> str:
        blocks = [block for block in (self.agents_diff, self.board_diff) if block]
        return "\n".join(blocks)


@dataclass(frozen=True)
class RepoAddResult:
    changed: bool
    action: RepoAddAction
    agents_backup: Path | None
    board_backup: Path | None
    diff: str
    approval: VerifiedApproval | None


def _unified_diff(old_text: str, new_text: str, label: str) -> str:
    if old_text == new_text:
        return ""
    lines = list(
        difflib.unified_diff(
            old_text.splitlines(),
            new_text.splitlines(),
            fromfile=f"a/{label}",
            tofile=f"b/{label}",
            lineterm="",
        )
    )
    return "\n".join(lines) + ("\n" if lines else "")


def _parse_yaml_mapping(raw: bytes, source: str) -> dict[str, Any]:
    try:
        text = raw.decode("utf-8")
    except UnicodeError:
        raise ConfigError(f"{source}: not valid UTF-8 text") from None
    loaded = schema._safe_load(text, source)
    if not isinstance(loaded, dict):
        raise ConfigError(f"{source}: top-level YAML document must be a mapping")
    return loaded


def _compute_agents_update(
    raw_doc: dict[str, Any],
    parsed_before: agentsfile.AgentsFile,
    *,
    repo: str,
    data_class: str,
    stage: str,
    gate: str,
    gate_app_id: int | None,
    allow_reclassify: bool,
) -> tuple[dict[str, Any], bool, str | None, bool]:
    """Return (updated_doc, changed, previous_data_class, is_downgrade)."""
    updated = copy.deepcopy(raw_doc)
    changed = False

    # 1. hooks.tracking_repos (case-insensitive idempotency)
    hooks_raw = updated.get("hooks")
    if hooks_raw is None:
        hooks_map: dict[str, Any] = {}
        updated["hooks"] = hooks_map
    elif isinstance(hooks_raw, dict):
        hooks_map = hooks_raw
    else:
        raise ConfigError("agents.yaml: hooks must be a mapping")

    tracking_raw = hooks_map.get("tracking_repos")
    if tracking_raw is None:
        tracking_list: list[str] = []
        hooks_map["tracking_repos"] = tracking_list
    elif isinstance(tracking_raw, list):
        tracking_list = list(tracking_raw)
        hooks_map["tracking_repos"] = tracking_list
    else:
        raise ConfigError("agents.yaml: hooks.tracking_repos must be a list")

    if not any(isinstance(item, str) and item.lower() == repo.lower() for item in tracking_list):
        tracking_list.append(repo)
        changed = True

    # 2. repos: mapping (case-insensitive lookup + downgrade protection)
    repos_raw = updated.get("repos")
    if repos_raw is None:
        repos_map: dict[str, Any] = {}
        updated["repos"] = repos_map
    elif isinstance(repos_raw, dict):
        repos_map = repos_raw
    else:
        raise ConfigError("agents.yaml: repos must be a mapping")

    existing_key = next((key for key in repos_map if isinstance(key, str) and key.lower() == repo.lower()), None)
    existing_setting = parsed_before.repo_setting(repo)
    previous_data_class: str | None = existing_setting.data_class if existing_setting.listed else None
    downgrade = is_data_class_downgrade(previous_data_class, data_class)
    if downgrade and not allow_reclassify:
        raise ConfigError(
            f"refusing silent data_class downgrade for {repo} ({previous_data_class} -> {data_class}); "
            "pass --allow-reclassify with explicit owner approval"
        )

    if existing_key is not None:
        old_entry = repos_map[existing_key]
        if not isinstance(old_entry, dict):
            raise ConfigError(f"agents.yaml: repos.{existing_key} must be a mapping")
        new_entry = copy.deepcopy(old_entry)
    else:
        new_entry = {}

    desired_entry = copy.deepcopy(new_entry)
    desired_entry["stage"] = stage
    desired_entry["data_class"] = data_class
    if gate != agentsfile.DEFAULT_GATE or "gate" in desired_entry:
        desired_entry["gate"] = gate
    if gate_app_id is not None:
        desired_entry["gate_app_id"] = gate_app_id

    if existing_key is None:
        repos_map[repo] = desired_entry
        changed = True
    elif desired_entry != new_entry:
        repos_map[existing_key] = desired_entry
        changed = True

    return updated, changed, previous_data_class, downgrade


def _compute_board_update(
    raw_doc: dict[str, Any],
    *,
    owner: str,
    name: str,
    area: str | None,
) -> tuple[dict[str, Any], bool]:
    updated = copy.deepcopy(raw_doc)
    repos_raw = updated.get("repositories")
    if not isinstance(repos_raw, list):
        raise ConfigError("board.yaml: repositories must be a list")

    target_lower = f"{owner}/{name}".lower()
    for index, item in enumerate(repos_raw):
        if not isinstance(item, dict):
            continue
        item_owner = item.get("owner")
        item_name = item.get("name")
        if (
            isinstance(item_owner, str)
            and isinstance(item_name, str)
            and f"{item_owner}/{item_name}".lower() == target_lower
        ):
            if area is not None and item.get("default_area") != area:
                repos_raw[index]["default_area"] = area
                return updated, True
            return updated, False

    entry: dict[str, Any] = {"owner": owner, "name": name}
    if area is not None:
        entry["default_area"] = area
    repos_raw.append(entry)
    return updated, True


def _assert_agents_invariants(
    before: agentsfile.AgentsFile,
    after: agentsfile.AgentsFile,
    *,
    repo: str,
    data_class: str,
    stage: str,
    gate: str,
    gate_app_id: int | None,
    allow_reclassify: bool,
) -> None:
    before_map = {item.repo.lower(): item for item in before.repos}
    after_map = {item.repo.lower(): item for item in after.repos}
    for key, prev in before_map.items():
        if key not in after_map:
            raise ConfigError(f"internal invariant failed: existing repo {prev.repo} disappeared from agents.yaml")
        curr = after_map[key]
        if key != repo.lower() and curr != prev:
            raise ConfigError(f"internal invariant failed: unrelated repo {prev.repo} changed in agents.yaml")
    target = after.repo_setting(repo)
    if not target.listed:
        raise ConfigError(f"internal invariant failed: {repo} missing from agents.yaml repos")
    if target.data_class != data_class or target.stage != stage or target.gate != gate:
        raise ConfigError(f"internal invariant failed: {repo} fields in agents.yaml do not match request")
    if gate_app_id is not None and target.gate_app_id != gate_app_id:
        raise ConfigError(f"internal invariant failed: {repo} gate_app_id in agents.yaml does not match request")
    if not any(item.lower() == repo.lower() for item in after.hooks.tracking_repos):
        raise ConfigError(f"internal invariant failed: {repo} missing from hooks.tracking_repos")
    prev_target = before_map.get(repo.lower())
    if (
        prev_target is not None
        and is_data_class_downgrade(prev_target.data_class, target.data_class)
        and not allow_reclassify
    ):
        raise ConfigError("internal invariant failed: unapproved data_class downgrade")


def _assert_board_invariants(
    before: schema.Board,
    after: schema.Board,
    *,
    repo: str,
    area: str | None,
) -> None:
    before_repos = {item.full_name.lower(): item for item in before.repositories}
    after_repos = {item.full_name.lower(): item for item in after.repositories}
    for key, prev in before_repos.items():
        if key not in after_repos:
            raise ConfigError(f"internal invariant failed: existing repo {prev.full_name} disappeared from board.yaml")
        if key != repo.lower() and after_repos[key] != prev:
            raise ConfigError(f"internal invariant failed: unrelated repo {prev.full_name} changed in board.yaml")
    if repo.lower() not in after_repos:
        raise ConfigError(f"internal invariant failed: {repo} missing from board.yaml repositories")
    if area is not None and after_repos[repo.lower()].default_area != area:
        raise ConfigError(f"internal invariant failed: {repo} default_area in board.yaml does not match request")


def _validate_candidate_documents(
    *,
    agents_path: Path,
    board_path: Path,
    agents_before: agentsfile.AgentsFile,
    agents_before_merged: agentsfile.AgentsFile | None,
    board_before: schema.Board,
    agents_new_text: str,
    board_new_text: str,
    agents_local_path: Path | None,
    repo: str,
    data_class: str,
    stage: str,
    gate: str,
    gate_app_id: int | None,
    area: str | None,
    allow_reclassify: bool,
) -> tuple[agentsfile.AgentsFile, schema.Board]:
    agents_new_data = schema._safe_load(agents_new_text, str(agents_path))
    agents_after = agentsfile.parse_agents(agents_new_data, str(agents_path), base_dir=agents_path.parent)
    board_new_data = schema._safe_load(board_new_text, str(board_path))
    board_after = schema.parse_board(board_new_data, str(board_path), check_fields=True)
    _assert_agents_invariants(
        agents_before,
        agents_after,
        repo=repo,
        data_class=data_class,
        stage=stage,
        gate=gate,
        gate_app_id=gate_app_id,
        allow_reclassify=allow_reclassify,
    )
    if agents_local_path is not None and os.path.lexists(agents_local_path):
        merged_after, _ = agentsfile.load_with_base(
            agents_path,
            agents_local_path,
            trusted=True,
            candidate=(agents_path, agents_new_text.encode("utf-8")),
        )
        _assert_agents_invariants(
            agents_before_merged if agents_before_merged is not None else agents_before,
            merged_after,
            repo=repo,
            data_class=data_class,
            stage=stage,
            gate=gate,
            gate_app_id=gate_app_id,
            allow_reclassify=allow_reclassify,
        )
    _assert_board_invariants(board_before, board_after, repo=repo, area=area)
    return agents_after, board_after


def _resolved_backup_dir(agents_path: Path, backup_dir: Path | None) -> Path:
    if backup_dir is not None:
        _check_safe_path_object(backup_dir, "backup directory")
        return backup_dir
    return agents_path.parent / "backups"


def _plan_under_fds(
    agents_dir_fd: int,
    board_dir_fd: int,
    agents_path: Path,
    board_path: Path,
    *,
    repo: str,
    data_class: str,
    stage: str,
    gate: str,
    gate_app_id: int | None,
    area: str | None,
    allow_reclassify: bool,
    backup_dir: Path | None = None,
    agents_local_path: Path | None = None,
) -> RepoAddPlan:
    owner, name = validate_repo_slug(repo)
    valid_class = validate_data_class(data_class)
    valid_stage = validate_stage(stage)
    valid_gate = validate_gate(gate)
    valid_app_id = validate_gate_app_id(gate_app_id)
    valid_area = validate_area(area)
    resolved_backup = _resolved_backup_dir(agents_path, backup_dir)
    if agents_local_path is not None:
        _check_safe_path_object(agents_local_path, "agents.local.yaml path")
        effective_local = agents_local_path
    else:
        effective_local = agents_path.parent / "agents.local.yaml"

    agents_snap = _read_confined_file(agents_dir_fd, agents_path.name, "agents.yaml")
    board_snap = _read_confined_file(board_dir_fd, board_path.name, "board.yaml")

    agents_raw_doc = _parse_yaml_mapping(agents_snap.raw, str(agents_path))
    board_raw_doc = _parse_yaml_mapping(board_snap.raw, str(board_path))

    agents_before = agentsfile.parse_agents(agents_raw_doc, str(agents_path), base_dir=agents_path.parent)
    agents_before_merged: agentsfile.AgentsFile | None = None
    if os.path.lexists(effective_local):
        agents_before_merged, _ = agentsfile.load_with_base(
            agents_path,
            effective_local,
            trusted=True,
            candidate=(agents_path, agents_snap.raw),
        )
    board_before = schema.parse_board(board_raw_doc, str(board_path), check_fields=True)

    agents_updated_doc, agents_changed, previous_data_class, downgrade = _compute_agents_update(
        agents_raw_doc,
        agents_before,
        repo=repo,
        data_class=valid_class,
        stage=valid_stage,
        gate=valid_gate,
        gate_app_id=valid_app_id,
        allow_reclassify=allow_reclassify,
    )
    if agents_before_merged is not None:
        merged_existing = agents_before_merged.repo_setting(repo)
        if merged_existing.listed:
            merged_prev = merged_existing.data_class
            if previous_data_class is None or DATA_CLASS_RANK[merged_prev] > DATA_CLASS_RANK[previous_data_class]:
                previous_data_class = merged_prev
            if is_data_class_downgrade(previous_data_class, valid_class):
                downgrade = True
                if not allow_reclassify:
                    raise ConfigError(
                        f"refusing silent data_class downgrade for {repo} ({previous_data_class} -> {valid_class}); "
                        "pass --allow-reclassify with explicit owner approval"
                    )
    board_updated_doc, board_changed = _compute_board_update(
        board_raw_doc,
        owner=owner,
        name=name,
        area=valid_area,
    )

    agents_old_text = agents_snap.raw.decode("utf-8")
    board_old_text = board_snap.raw.decode("utf-8")
    agents_new_text = dump_yaml(agents_updated_doc) if agents_changed else agents_old_text
    board_new_text = dump_yaml(board_updated_doc) if board_changed else board_old_text
    # Render displayed diffs from comment-stripped canonical YAML so unrelated comments in the
    # original files can never leak to stdout or logs when PyYAML re-serializes.
    agents_diff_before = dump_yaml(agents_raw_doc)
    board_diff_before = dump_yaml(board_raw_doc)
    agents_diff_after = agents_new_text if agents_changed else agents_diff_before
    board_diff_after = board_new_text if board_changed else board_diff_before

    _validate_candidate_documents(
        agents_path=agents_path,
        board_path=board_path,
        agents_before=agents_before,
        agents_before_merged=agents_before_merged,
        board_before=board_before,
        agents_new_text=agents_new_text,
        board_new_text=board_new_text,
        agents_local_path=effective_local,
        repo=repo,
        data_class=valid_class,
        stage=valid_stage,
        gate=valid_gate,
        gate_app_id=valid_app_id,
        area=valid_area,
        allow_reclassify=allow_reclassify,
    )

    action = RepoAddAction(
        repo=repo,
        data_class=valid_class,
        stage=valid_stage,
        gate=valid_gate,
        gate_app_id=valid_app_id,
        area=valid_area,
        agents_path=str(agents_path),
        board_path=str(board_path),
        backup_dir=str(resolved_backup),
        agents_local_path=str(effective_local),
        allow_reclassify=allow_reclassify,
        previous_data_class=previous_data_class,
    )
    return RepoAddPlan(
        action=action,
        agents_path=agents_path,
        board_path=board_path,
        agents_snapshot=agents_snap,
        board_snapshot=board_snap,
        agents_new_text=agents_new_text,
        board_new_text=board_new_text,
        agents_changed=agents_changed,
        board_changed=board_changed,
        agents_diff=_unified_diff(agents_diff_before, agents_diff_after, str(agents_path)),
        board_diff=_unified_diff(board_diff_before, board_diff_after, str(board_path)),
        previous_data_class=previous_data_class,
        is_downgrade=downgrade,
    )


def _has_txn_journal(dir_fd: int) -> bool:
    try:
        os.stat(TXN_JOURNAL_NAME, dir_fd=dir_fd, follow_symlinks=False)
        return True
    except FileNotFoundError:
        return False


def _write_txn_journal(
    dir_fd: int,
    *,
    agents_path: Path,
    board_path: Path,
    agents_backup: Path,
    board_backup: Path,
    agents_sha256: str,
    board_sha256: str,
) -> None:
    payload = geminisign.canonical(
        {
            "agents_backup": str(agents_backup),
            "agents_path": str(agents_path),
            "agents_sha256": agents_sha256,
            "board_backup": str(board_backup),
            "board_path": str(board_path),
            "board_sha256": board_sha256,
            "version": 1,
        }
    ).encode("ascii")
    temp = _stage_temp_0600(dir_fd, "repo-add-txn", payload)
    try:
        os.replace(temp, TXN_JOURNAL_NAME, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temp, dir_fd=dir_fd)
        raise
    os.fsync(dir_fd)


def _clear_txn_journal(dir_fd: int) -> None:
    with contextlib.suppress(FileNotFoundError):
        os.unlink(TXN_JOURNAL_NAME, dir_fd=dir_fd)
    os.fsync(dir_fd)


def _read_verified_backup(backup_path: Path, expected_sha256: str, label: str) -> FileSnapshot:
    bdir_fd = _open_confined_dir(backup_path.parent, require_private=True)
    try:
        snap = _read_confined_file(bdir_fd, backup_path.name, f"{label} backup", require_0600=True)
    finally:
        os.close(bdir_fd)
    if not hmac.compare_digest(snap.sha256, expected_sha256):
        raise ConfigError(f"crash-recovery failed: {label} backup digest does not match journal")
    return snap


def _inspect_txn_under_fds(
    agents_dir_fd: int,
    agents_path: Path,
    board_path: Path,
) -> tuple[RepoRecoverAction, FileSnapshot, FileSnapshot] | None:
    """Read and verify pending .repo-add.txn and its 0600 backups under lock; None if no journal."""
    if not _has_txn_journal(agents_dir_fd):
        return None
    snap = _read_confined_file(
        agents_dir_fd,
        TXN_JOURNAL_NAME,
        "crash-recovery journal",
        limit=MAX_RECEIPT_BYTES,
        require_0600=True,
    )
    try:
        data = bounded.loads(snap.raw.decode("ascii"), MAX_RECEIPT_BYTES)
    except (ValueError, UnicodeError):
        raise ConfigError("crash-recovery journal is corrupt; inspect backups before continuing") from None
    if type(data) is not dict or set(data) != _TXN_FIELDS or data.get("version") != 1:
        raise ConfigError("crash-recovery journal has invalid schema; inspect backups before continuing")
    if data.get("agents_path") != str(agents_path) or data.get("board_path") != str(board_path):
        raise ConfigError("crash-recovery journal targets different config paths; inspect before continuing")
    agents_sha = data.get("agents_sha256")
    board_sha = data.get("board_sha256")
    agents_bak_raw = data.get("agents_backup")
    board_bak_raw = data.get("board_backup")
    if (
        not isinstance(agents_sha, str)
        or _HEX64.fullmatch(agents_sha) is None
        or not isinstance(board_sha, str)
        or _HEX64.fullmatch(board_sha) is None
        or not isinstance(agents_bak_raw, str)
        or not isinstance(board_bak_raw, str)
    ):
        raise ConfigError("crash-recovery journal contains invalid fields; inspect backups before continuing")

    agents_bak = Path(agents_bak_raw)
    board_bak = Path(board_bak_raw)
    _check_safe_path_object(agents_bak, "agents backup path")
    _check_safe_path_object(board_bak, "board backup path")

    agents_orig = _read_verified_backup(agents_bak, agents_sha, "agents.yaml")
    board_orig = _read_verified_backup(board_bak, board_sha, "board.yaml")
    action = RepoRecoverAction(
        agents_path=str(agents_path),
        board_path=str(board_path),
        agents_backup=str(agents_bak),
        board_backup=str(board_bak),
        agents_sha256=agents_sha,
        board_sha256=board_sha,
        journal_sha256=snap.sha256,
    )
    return action, agents_orig, board_orig


def recover_pending_transaction(
    agents_path: Path,
    board_path: Path,
    *,
    authorize: Callable[[RepoRecoverAction], VerifiedApproval],
) -> bool:
    """Lock config directories, authorize against exact journal/backup digests, and roll back."""
    if not callable(authorize):
        raise ApprovalError("owner authorization callback is required for transaction recovery")
    same_dir = agents_path.parent == board_path.parent
    agents_dir_fd = _open_confined_dir(agents_path.parent, require_private=False)
    board_dir_fd: int | None = None
    try:
        board_dir_fd = agents_dir_fd if same_dir else _open_confined_dir(board_path.parent, require_private=False)
        with contextlib.ExitStack() as stack:
            if same_dir:
                stack.enter_context(_lock_dir_fd(agents_dir_fd))
            else:
                ordered = sorted([(str(agents_path.parent), agents_dir_fd), (str(board_path.parent), board_dir_fd)])
                for _, fd in ordered:
                    stack.enter_context(_lock_dir_fd(fd))

            inspected = _inspect_txn_under_fds(agents_dir_fd, agents_path, board_path)
            if inspected is None:
                return False
            action, _, _ = inspected

            verified = authorize(action)
            if not isinstance(verified, VerifiedApproval):
                raise ApprovalError("owner authorization callback did not return a VerifiedApproval")
            if not hmac.compare_digest(verified.action_digest, action.digest()):
                raise ApprovalError("parameter-mismatch: recovery approval does not match pending transaction digests")

            # Re-verify journal and backups under lock immediately before restoring.
            rechecked = _inspect_txn_under_fds(agents_dir_fd, agents_path, board_path)
            if rechecked is None:
                raise ConfigError("crash-recovery journal disappeared before restore")
            rechecked_action, agents_orig, board_orig = rechecked
            if not hmac.compare_digest(rechecked_action.digest(), action.digest()):
                raise ApprovalError("crash-recovery journal or backups changed after approval; nothing restored")

            for target_fd, target_name, orig in (
                (agents_dir_fd, agents_path.name, agents_orig),
                (board_dir_fd, board_path.name, board_orig),
            ):
                needs_restore = True
                try:
                    current = _read_confined_file(target_fd, target_name, target_name)
                    needs_restore = not hmac.compare_digest(current.sha256, orig.sha256)
                except ConfigError:
                    needs_restore = True
                if needs_restore:
                    _rollback_file(target_fd, target_name, orig)

            _clear_txn_journal(agents_dir_fd)
            return True
    finally:
        if board_dir_fd is not None and not same_dir:
            os.close(board_dir_fd)
        os.close(agents_dir_fd)


def plan_repo_add(
    agents_path: Path,
    board_path: Path,
    *,
    repo: str,
    data_class: str,
    stage: str,
    gate: str = agentsfile.DEFAULT_GATE,
    gate_app_id: int | None = None,
    area: str | None = None,
    allow_reclassify: bool = False,
    backup_dir: Path | None = None,
    agents_local_path: Path | None = None,
) -> RepoAddPlan:
    """Read, validate, and plan an atomic repo registration without writing anything."""
    same_dir = agents_path.parent == board_path.parent
    agents_dir_fd = _open_confined_dir(agents_path.parent, require_private=False)
    board_dir_fd: int | None = None
    try:
        board_dir_fd = agents_dir_fd if same_dir else _open_confined_dir(board_path.parent, require_private=False)
        if _has_txn_journal(agents_dir_fd):
            raise ConfigError(
                f"incomplete previous repo-add transaction detected ({TXN_JOURNAL_NAME}); "
                "run owner-authorized `safo repo recover` before making further changes"
            )
        return _plan_under_fds(
            agents_dir_fd,
            board_dir_fd,
            agents_path,
            board_path,
            repo=repo,
            data_class=data_class,
            stage=stage,
            gate=gate,
            gate_app_id=gate_app_id,
            area=area,
            allow_reclassify=allow_reclassify,
            backup_dir=backup_dir,
            agents_local_path=agents_local_path,
        )
    finally:
        if board_dir_fd is not None and not same_dir:
            os.close(board_dir_fd)
        os.close(agents_dir_fd)


def _rollback_file(dir_fd: int, filename: str, original: FileSnapshot) -> None:
    temp = _stage_temp_0600(dir_fd, f"{filename}.rollback", original.raw)
    try:
        os.replace(temp, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temp, dir_fd=dir_fd)
        raise
    os.fsync(dir_fd)
    restored = _read_confined_file(dir_fd, filename, filename, require_0600=True)
    if restored.sha256 != original.sha256:
        raise ConfigError(f"rollback verification failed for {filename}")


def apply_repo_add(
    agents_path: Path,
    board_path: Path,
    *,
    repo: str,
    data_class: str,
    stage: str,
    gate: str = agentsfile.DEFAULT_GATE,
    gate_app_id: int | None = None,
    area: str | None = None,
    allow_reclassify: bool = False,
    backup_dir: Path | None = None,
    agents_local_path: Path | None = None,
    now: dt.datetime | None = None,
    authorize: Callable[[RepoAddPlan], VerifiedApproval] | None = None,
    _after_first_write: Callable[[], None] | None = None,
) -> RepoAddResult:
    """Atomically back up, validate, commit, and verify both agents.yaml and board.yaml.

    Writes a 0600 crash-recovery journal (.repo-add.txn) before replacing either target. If a
    previous .repo-add.txn is present, fails closed without mutating disk so unauthorized callers
    cannot alter config files; use owner-authorized `recover_pending_transaction` (`safo repo
    recover`) to restore verified 0600 backups. If a write, directory fsync, or post-commit
    read-back fails during commit, both files are rolled back to their exact original bytes.
    """
    clock = (now or dt.datetime.now(dt.UTC)).astimezone(dt.UTC)
    same_dir = agents_path.parent == board_path.parent
    agents_dir_fd = _open_confined_dir(agents_path.parent, require_private=False)
    board_dir_fd: int | None = None
    backup_dir_fd: int | None = None
    effective_local = agents_local_path if agents_local_path is not None else (agents_path.parent / "agents.local.yaml")
    try:
        board_dir_fd = agents_dir_fd if same_dir else _open_confined_dir(board_path.parent, require_private=False)
        with contextlib.ExitStack() as stack:
            if same_dir:
                stack.enter_context(_lock_dir_fd(agents_dir_fd))
            else:
                ordered = sorted([(str(agents_path.parent), agents_dir_fd), (str(board_path.parent), board_dir_fd)])
                for _, fd in ordered:
                    stack.enter_context(_lock_dir_fd(fd))

            # Fail closed on any pending crash-recovery journal before planning or mutating anything.
            if _has_txn_journal(agents_dir_fd):
                raise ConfigError(
                    f"incomplete previous repo-add transaction detected ({TXN_JOURNAL_NAME}); "
                    "run owner-authorized `safo repo recover` before making further changes"
                )

            plan = _plan_under_fds(
                agents_dir_fd,
                board_dir_fd,
                agents_path,
                board_path,
                repo=repo,
                data_class=data_class,
                stage=stage,
                gate=gate,
                gate_app_id=gate_app_id,
                area=area,
                allow_reclassify=allow_reclassify,
                backup_dir=backup_dir,
                agents_local_path=effective_local,
            )
            if not plan.changed:
                return RepoAddResult(
                    changed=False,
                    action=plan.action,
                    agents_backup=None,
                    board_backup=None,
                    diff="",
                    approval=None,
                )

            if authorize is None or not callable(authorize):
                raise ApprovalError("owner authorization is required before modifying config files")
            verified = authorize(plan)
            if not isinstance(verified, VerifiedApproval) or not hmac.compare_digest(
                verified.action_digest, plan.action.digest()
            ):
                raise ApprovalError(
                    "parameter-mismatch: files or parameters changed before commit; re-approve and retry"
                )

            # Prepare 0700 backup directory and write 0600 backups of both files before modifying either.
            if backup_dir is not None:
                backup_dir_fd = _open_confined_dir(backup_dir, require_private=True, create_missing=True)
                resolved_backup_dir = backup_dir
            else:
                backup_dir_fd = _ensure_private_subdir(agents_dir_fd, "backups")
                resolved_backup_dir = agents_path.parent / "backups"

            stamp = clock.strftime("%Y%m%dT%H%M%SZ")
            nonce_suffix = secrets.token_hex(4)
            agents_backup_name = f"{agents_path.name}.{stamp}-{nonce_suffix}.bak"
            board_backup_name = f"{board_path.name}.{stamp}-{nonce_suffix}.bak"
            _write_exclusive_0600(backup_dir_fd, agents_backup_name, plan.agents_snapshot.raw)
            _write_exclusive_0600(backup_dir_fd, board_backup_name, plan.board_snapshot.raw)
            agents_backup_path = resolved_backup_dir / agents_backup_name
            board_backup_path = resolved_backup_dir / board_backup_name

            agents_tmp: str | None = None
            board_tmp: str | None = None
            agents_committed = False
            board_committed = False
            txn_written = False
            try:
                if plan.agents_changed:
                    agents_tmp = _stage_temp_0600(agents_dir_fd, agents_path.name, plan.agents_new_text.encode("utf-8"))
                if plan.board_changed:
                    board_tmp = _stage_temp_0600(board_dir_fd, board_path.name, plan.board_new_text.encode("utf-8"))

                # Re-verify unmodified file identities immediately before replace.
                cur_agents = _read_confined_file(agents_dir_fd, agents_path.name, "agents.yaml")
                cur_board = _read_confined_file(board_dir_fd, board_path.name, "board.yaml")
                if (
                    cur_agents.identity != plan.agents_snapshot.identity
                    or cur_board.identity != plan.board_snapshot.identity
                ):
                    raise ConfigError("config file changed concurrently before atomic replace; nothing was written")

                # Persist 0600 crash-recovery journal before the first os.replace.
                _write_txn_journal(
                    agents_dir_fd,
                    agents_path=agents_path,
                    board_path=board_path,
                    agents_backup=agents_backup_path,
                    board_backup=board_backup_path,
                    agents_sha256=plan.agents_snapshot.sha256,
                    board_sha256=plan.board_snapshot.sha256,
                )
                txn_written = True

                if agents_tmp is not None:
                    os.replace(agents_tmp, agents_path.name, src_dir_fd=agents_dir_fd, dst_dir_fd=agents_dir_fd)
                    # Record commit state BEFORE fsync(dir_fd) so a directory fsync failure still rolls back.
                    agents_tmp = None
                    agents_committed = True
                    os.fsync(agents_dir_fd)
                if _after_first_write is not None:
                    _after_first_write()
                if board_tmp is not None:
                    os.replace(board_tmp, board_path.name, src_dir_fd=board_dir_fd, dst_dir_fd=board_dir_fd)
                    board_tmp = None
                    board_committed = True
                    os.fsync(board_dir_fd)

                # Post-commit read-back verification against SAFO's real loaders (base + merged override).
                rb_agents_snap = _read_confined_file(agents_dir_fd, agents_path.name, "agents.yaml")
                rb_board_snap = _read_confined_file(board_dir_fd, board_path.name, "board.yaml")
                rb_agents = agentsfile.parse_agents(
                    _parse_yaml_mapping(rb_agents_snap.raw, str(agents_path)),
                    str(agents_path),
                    base_dir=agents_path.parent,
                )
                rb_effective_agents = (
                    agentsfile.load_with_base(agents_path, effective_local, trusted=True)[0]
                    if os.path.lexists(effective_local)
                    else rb_agents
                )
                rb_board = schema.parse_board(
                    _parse_yaml_mapping(rb_board_snap.raw, str(board_path)),
                    str(board_path),
                    check_fields=True,
                )
                for checked_agents in (rb_agents, rb_effective_agents):
                    rb_setting = checked_agents.repo_setting(repo)
                    if (
                        not rb_setting.listed
                        or rb_setting.data_class != plan.action.data_class
                        or rb_setting.stage != plan.action.stage
                        or rb_setting.gate != plan.action.gate
                        or (plan.action.gate_app_id is not None and rb_setting.gate_app_id != plan.action.gate_app_id)
                        or not any(item.lower() == repo.lower() for item in checked_agents.hooks.tracking_repos)
                    ):
                        raise ConfigError("post-commit read-back verification failed")
                if not any(item.full_name.lower() == repo.lower() for item in rb_board.repositories):
                    raise ConfigError("post-commit read-back verification failed")
            except BaseException as exc:
                rollback_errors: list[str] = []
                if agents_committed:
                    try:
                        _rollback_file(agents_dir_fd, agents_path.name, plan.agents_snapshot)
                    except BaseException as rb_exc:
                        rollback_errors.append(
                            f"agents.yaml rollback failed ({rb_exc}); backup at {agents_backup_path}"
                        )
                if board_committed:
                    try:
                        _rollback_file(board_dir_fd, board_path.name, plan.board_snapshot)
                    except BaseException as rb_exc:
                        rollback_errors.append(f"board.yaml rollback failed ({rb_exc}); backup at {board_backup_path}")
                if rollback_errors:
                    raise ConfigError(
                        f"commit failed ({exc}) and rollback had errors: {'; '.join(rollback_errors)}"
                    ) from None
                if txn_written:
                    with contextlib.suppress(OSError):
                        _clear_txn_journal(agents_dir_fd)
                if isinstance(exc, ConfigError):
                    raise ConfigError(f"{exc}; rolled back both files cleanly") from None
                raise ConfigError(f"commit failed ({exc}); rolled back both files cleanly") from None
            finally:
                if agents_tmp is not None:
                    with contextlib.suppress(OSError):
                        os.unlink(agents_tmp, dir_fd=agents_dir_fd)
                if board_tmp is not None:
                    with contextlib.suppress(OSError):
                        os.unlink(board_tmp, dir_fd=board_dir_fd)

            # Both targets are committed, fsynced, and read-back verified. Clear the journal
            # outside the rollback try block so a cleanup fsync error never rolls back a
            # consistent, verified commit.
            if txn_written:
                try:
                    _clear_txn_journal(agents_dir_fd)
                except OSError as cleanup_exc:
                    raise ConfigError(
                        f"both files committed and verified, but clearing {TXN_JOURNAL_NAME} failed "
                        f"({cleanup_exc}); both config files are intact on disk"
                    ) from None

            return RepoAddResult(
                changed=True,
                action=plan.action,
                agents_backup=agents_backup_path,
                board_backup=board_backup_path,
                diff=plan.combined_diff,
                approval=verified,
            )
    finally:
        if backup_dir_fd is not None:
            os.close(backup_dir_fd)
        if board_dir_fd is not None and not same_dir:
            os.close(board_dir_fd)
        os.close(agents_dir_fd)


def format_json_result(result: RepoAddResult | RepoAddPlan, *, dry_run: bool = False) -> str:
    """Format structured JSON output without leaking unrelated config content."""
    if isinstance(result, RepoAddPlan):
        payload: dict[str, Any] = {
            "status": "dry-run",
            "changed": result.changed,
            "action": result.action.to_dict(),
            "action_digest": result.action.digest(),
            "is_downgrade": result.is_downgrade,
            "agents_changed": result.agents_changed,
            "board_changed": result.board_changed,
        }
    else:
        payload = {
            "status": "applied" if result.changed else "no-op",
            "dry_run": dry_run,
            "changed": result.changed,
            "action": result.action.to_dict(),
            "action_digest": result.action.digest(),
            "agents_backup": str(result.agents_backup) if result.agents_backup else None,
            "board_backup": str(result.board_backup) if result.board_backup else None,
            "approval": {
                "method": result.approval.method,
                "signer": result.approval.signer,
                "nonce": result.approval.nonce,
            }
            if result.approval is not None
            else None,
        }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))
