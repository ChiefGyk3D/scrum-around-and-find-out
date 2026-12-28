# SPDX-License-Identifier: Apache-2.0
"""Sync Antigravity CLI `permissions.allow` work-directory entries for tracked repositories.

Derives `write_file(<home>/.local/share/<repo>-dev)` for each tracked repository, checks
`~/.gemini/antigravity-cli/settings.json` fail-closed (refusing symlinks, non-regular files,
malformed JSON, or non-list `permissions.allow`), and on `--apply` writes a 0600 timestamped
backup in a 0700 backup directory, asserts `permissions.deny` and `permissions.ask` are strictly
unchanged, and atomically replaces the settings file with mode 0600.

Default dry-run and apply output lists only the added allowlist entries (`+ write_file(...)`)
with zero surrounding JSON context so neighboring keys or secrets in settings.json cannot leak.

Concurrency note: `file_lock` + `before_replace` serializes concurrent `safo` writers and detects
mid-flight external edits (via stat identity and SHA-256 content hash) immediately before
`os.replace`, while non-cooperating external editors writing inside the atomic replace window
remain outside `safo`'s advisory lock.
"""

from __future__ import annotations

import copy
import datetime as dt
import hashlib
import json
import os
import re
import stat
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from safo import bounded
from safo.errors import ConfigError
from safo.guardlog import bounded_read, ensure_dir, file_lock, trusted_dir, write_text

VALID_REPO_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
VALID_OWNER_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}$")
SETTINGS_RELPATH = Path(".gemini") / "antigravity-cli" / "settings.json"
BACKUP_DIR_RELPATH = Path(".local") / "share" / "safo-dev" / "backups"
MAX_NOTICE_REPOS = 5
MAX_REPOS = 500
_WORK_ROOT_FORBIDDEN = frozenset("()?*[]")


@dataclass(frozen=True)
class SyncPlan:
    settings_path: Path
    repos: tuple[str, ...]
    expected_entries: tuple[str, ...]
    missing_entries: tuple[str, ...]
    missing_repos: tuple[str, ...]
    diff: str


@dataclass(frozen=True)
class ApplyResult:
    changed: bool
    backup_path: Path | None
    diff: str
    added: tuple[str, ...]


def default_settings_path(home: Path) -> Path:
    return home / SETTINGS_RELPATH


def default_backup_dir(home: Path) -> Path:
    return home / BACKUP_DIR_RELPATH


def validate_repo_name(name: str) -> str:
    """Strictly validate a single repository name (reject path separators, traversal, dots, invalid chars)."""
    if not isinstance(name, str) or not name:
        raise ConfigError("repository name must be a non-empty string")
    if "\x00" in name or "/" in name or "\\" in name or ".." in name or name in (".", ".."):
        raise ConfigError(f"invalid repository name {name!r}: path separators and traversal are not allowed")
    if not name.isascii() or not VALID_REPO_NAME.fullmatch(name):
        raise ConfigError(f"invalid repository name {name!r}")
    return name


def repo_name_from_slug(slug: str) -> str:
    """Extract and validate `<repo>` from an `owner/<repo>` slug."""
    if not isinstance(slug, str) or slug.count("/") != 1 or "\\" in slug or "\x00" in slug:
        raise ConfigError(f"invalid repository slug {slug!r}: expected owner/name")
    owner, repo = slug.split("/", 1)
    if not owner.isascii() or not VALID_OWNER_NAME.fullmatch(owner):
        raise ConfigError(f"invalid repository owner in {slug!r}")
    return validate_repo_name(repo)


def _validate_repos(repos: Sequence[str]) -> tuple[str, ...]:
    names: set[str] = set()
    for repo in repos:
        names.add(validate_repo_name(repo))
        if len(names) > MAX_REPOS:
            raise ConfigError(f"too many repositories (exceeds limit of {MAX_REPOS})")
    return tuple(sorted(names))


def collect_repos(
    *,
    tracking_repos: Sequence[str] = (),
    board_repos: Sequence[str] = (),
    extra_repos: Sequence[str] = (),
) -> tuple[str, ...]:
    names: set[str] = set()
    for slug in tracking_repos:
        names.add(repo_name_from_slug(slug))
        if len(names) > MAX_REPOS:
            raise ConfigError(f"too many repositories (exceeds limit of {MAX_REPOS})")
    for name in board_repos:
        names.add(validate_repo_name(name))
        if len(names) > MAX_REPOS:
            raise ConfigError(f"too many repositories (exceeds limit of {MAX_REPOS})")
    for name in extra_repos:
        names.add(validate_repo_name(name))
        if len(names) > MAX_REPOS:
            raise ConfigError(f"too many repositories (exceeds limit of {MAX_REPOS})")
    return tuple(sorted(names))


def _has_forbidden_work_root_char(text: str) -> bool:
    return "\x00" in text or any(
        ord(ch) < 32 or ord(ch) == 127 or ch.isspace() or ch in _WORK_ROOT_FORBIDDEN for ch in text
    )


def resolve_work_root(home: Path, work_root: Path | None = None) -> Path:
    base = work_root if work_root is not None else home / ".local" / "share"
    raw = str(base)
    if _has_forbidden_work_root_char(raw):
        raise ConfigError("work root contains invalid characters")
    resolved = base.expanduser().resolve()
    if _has_forbidden_work_root_char(str(resolved)):
        raise ConfigError("work root resolves to a path containing invalid characters")
    if not resolved.is_absolute():
        raise ConfigError("work root must resolve to an absolute path")
    return resolved


def allow_entry_for(repo: str, work_root: Path) -> str:
    valid = validate_repo_name(repo)
    return f"write_file({work_root / f'{valid}-dev'})"


def _validate_settings_parent(parent: Path) -> None:
    try:
        st = os.lstat(parent)
    except FileNotFoundError as exc:
        raise ConfigError(f"{parent}: settings directory does not exist") from exc
    except OSError as exc:
        raise ConfigError(f"{parent}: cannot inspect settings directory: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ConfigError(f"{parent}: symlinked settings directory is refused")
    if not stat.S_ISDIR(st.st_mode):
        raise ConfigError(f"{parent}: settings parent must be a directory")
    if st.st_uid != os.geteuid() or bool(st.st_mode & 0o022) or not trusted_dir(parent):
        raise ConfigError(
            f"{parent}: settings directory is not trusted (must be owned by user and not group/world writable)"
        )


def _file_identity(path: Path) -> tuple[int, int, int, int]:
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise ConfigError(f"{path}: symlinked settings file is refused")
    if not stat.S_ISREG(st.st_mode):
        raise ConfigError(f"{path}: settings path must be a regular file")
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)


def _validate_settings_target(path: Path) -> tuple[int, int, int, int]:
    _validate_settings_parent(path.parent)
    try:
        return _file_identity(path)
    except FileNotFoundError as exc:
        raise ConfigError(f"{path}: settings file does not exist") from exc
    except OSError as exc:
        raise ConfigError(f"{path}: cannot inspect settings file: {exc}") from exc


def read_settings_strict(path: Path) -> tuple[bytes, dict[str, Any], tuple[int, int, int, int]]:
    try:
        ident = _file_identity(path)
    except FileNotFoundError as exc:
        raise ConfigError(f"{path}: settings file does not exist") from exc
    except OSError as exc:
        raise ConfigError(f"{path}: cannot inspect settings file: {exc}") from exc
    try:
        raw = bounded_read(path, bounded.MAX_BYTES)
    except (OSError, ValueError) as exc:
        raise ConfigError(f"{path}: cannot read settings file: {exc}") from exc
    try:
        data = bounded.loads(raw, limit=bounded.MAX_BYTES)
    except (ValueError, UnicodeError) as exc:
        raise ConfigError(f"{path}: malformed JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: top-level settings must be a JSON object")
    perms = data.get("permissions")
    if not isinstance(perms, dict):
        raise ConfigError(f"{path}: 'permissions' must be a JSON object")
    allow = perms.get("allow")
    if not isinstance(allow, list) or not all(isinstance(item, str) for item in allow):
        raise ConfigError(f"{path}: 'permissions.allow' must be a list of strings")
    return raw, data, ident


def _assert_security_invariants(
    original: dict[str, Any],
    updated: dict[str, Any],
    expected_added: Sequence[str],
) -> None:
    if set(original.keys()) != set(updated.keys()):
        raise ConfigError("internal invariant failed: top-level keys changed")
    for key in original:
        if key != "permissions" and original[key] != updated[key]:
            raise ConfigError(f"internal invariant failed: top-level key {key!r} changed")
    orig_perms = original["permissions"]
    new_perms = updated["permissions"]
    if set(orig_perms.keys()) != set(new_perms.keys()):
        raise ConfigError("internal invariant failed: permissions keys changed")
    for protected in ("deny", "ask"):
        if (protected in orig_perms) != (protected in new_perms) or orig_perms.get(protected) != new_perms.get(
            protected
        ):
            raise ConfigError(f"internal invariant failed: permissions.{protected} was modified")
    for key in orig_perms:
        if key != "allow" and orig_perms[key] != new_perms[key]:
            raise ConfigError(f"internal invariant failed: permissions.{key} was modified")
    orig_allow = orig_perms["allow"]
    new_allow = new_perms["allow"]
    if new_allow[: len(orig_allow)] != orig_allow:
        raise ConfigError("internal invariant failed: existing permissions.allow entries were modified")
    if new_allow[len(orig_allow) :] != list(expected_added):
        raise ConfigError("internal invariant failed: added permissions.allow entries do not match expected set")


def format_added_entries(entries: Sequence[str]) -> str:
    """Format only the added allowlist entries with zero surrounding JSON context."""
    return "\n".join(f"+ {entry}" for entry in entries) + ("\n" if entries else "")


def _compute_update(
    settings_path: Path,
    raw: bytes,
    data: dict[str, Any],
    repos: Sequence[str],
    work_root: Path,
) -> tuple[SyncPlan, dict[str, Any], str]:
    allow_list: list[str] = list(data["permissions"]["allow"])
    existing = set(allow_list)
    expected_pairs = [(repo, allow_entry_for(repo, work_root)) for repo in repos]
    missing_pairs = [(repo, entry) for repo, entry in expected_pairs if entry not in existing]
    expected_entries = tuple(entry for _, entry in expected_pairs)
    missing_entries = tuple(entry for _, entry in missing_pairs)
    missing_repos = tuple(repo for repo, _ in missing_pairs)

    if not missing_entries:
        plan = SyncPlan(settings_path, tuple(repos), expected_entries, (), (), "")
        return plan, data, raw.decode("utf-8")

    updated = copy.deepcopy(data)
    updated["permissions"]["allow"] = [*allow_list, *missing_entries]
    _assert_security_invariants(data, updated, missing_entries)

    updated_text = json.dumps(updated, indent=2) + "\n"
    if len(updated_text.encode("utf-8")) > bounded.MAX_BYTES:
        raise ConfigError(f"{settings_path}: updated settings exceed size limit ({bounded.MAX_BYTES} bytes)")
    diff = format_added_entries(missing_entries)
    plan = SyncPlan(settings_path, tuple(repos), expected_entries, missing_entries, missing_repos, diff)
    return plan, updated, updated_text


def plan_sync(
    settings_path: Path,
    repos: Sequence[str],
    home: Path,
    *,
    work_root: Path | None = None,
) -> SyncPlan:
    validated = _validate_repos(repos)
    resolved_root = resolve_work_root(home, work_root)
    raw, data, _ = read_settings_strict(settings_path)
    plan, _, _ = _compute_update(settings_path, raw, data, validated, resolved_root)
    return plan


def _write_timestamped_backup(backup_dir: Path, raw: bytes, now: dt.datetime) -> Path:
    if backup_dir.is_symlink():
        raise ConfigError(f"{backup_dir}: symlinked backup directory is refused")
    ensure_dir(backup_dir, check_dir=True)
    if backup_dir.is_symlink():
        raise ConfigError(f"{backup_dir}: symlinked backup directory is refused")
    ts = now.astimezone(dt.UTC).strftime("%Y%m%dT%H%M%SZ")
    for seq in range(100):
        suffix = "" if seq == 0 else f"-{seq}"
        candidate = backup_dir / f"agy-settings-{ts}{suffix}.json"
        try:
            fd = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            continue
        try:
            os.fchmod(fd, 0o600)
            handle = os.fdopen(fd, "wb")
        except BaseException:
            os.close(fd)
            candidate.unlink(missing_ok=True)
            raise
        try:
            with handle:
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
            dir_fd = os.open(backup_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
            return candidate
        except BaseException:
            candidate.unlink(missing_ok=True)
            raise
    raise ConfigError("could not allocate unique backup filename")


def apply_sync(
    settings_path: Path,
    repos: Sequence[str],
    home: Path,
    *,
    work_root: Path | None = None,
    backup_dir: Path | None = None,
    now: dt.datetime | None = None,
) -> ApplyResult:
    """Apply missing allowlist entries with a 0600 backup and atomic replace.

    `file_lock` + `before_replace` protects against concurrent `safo` writers and detects
    mid-flight external edits (checking stat identity and SHA-256 content hash) immediately
    before `os.replace`. Non-cooperating external editors writing during the narrow atomic
    replace window remain outside `safo`'s advisory lock.
    """
    validated = _validate_repos(repos)
    resolved_root = resolve_work_root(home, work_root)
    target_backup_dir = backup_dir if backup_dir is not None else default_backup_dir(home)
    clock = now or dt.datetime.now(dt.UTC)

    _validate_settings_target(settings_path)
    lock_path = settings_path.with_name(settings_path.name + ".safo.lock")
    try:
        with file_lock(lock_path):
            _validate_settings_parent(settings_path.parent)
            raw, data, ident = read_settings_strict(settings_path)
            raw_digest = hashlib.sha256(raw).digest()
            plan, updated, updated_text = _compute_update(settings_path, raw, data, validated, resolved_root)
            if not plan.missing_entries:
                return ApplyResult(False, None, "", ())

            _assert_security_invariants(data, updated, plan.missing_entries)
            if len(updated_text.encode("utf-8")) > bounded.MAX_BYTES:
                raise ConfigError(f"{settings_path}: updated settings exceed size limit ({bounded.MAX_BYTES} bytes)")
            backup_path = _write_timestamped_backup(target_backup_dir, raw, clock)

            def verify_unchanged() -> None:
                _validate_settings_parent(settings_path.parent)
                if _file_identity(settings_path) != ident:
                    raise ConfigError("settings file changed concurrently; refusing to overwrite")
                current_raw = bounded_read(settings_path, bounded.MAX_BYTES)
                if hashlib.sha256(current_raw).digest() != raw_digest or current_raw != raw:
                    raise ConfigError("settings file changed concurrently; refusing to overwrite")

            verify_unchanged()
            write_text(
                settings_path,
                updated_text,
                mode=0o600,
                before_replace=verify_unchanged,
            )
            return ApplyResult(True, backup_path, plan.diff, plan.missing_entries)
    except TimeoutError as exc:
        raise ConfigError("settings lock busy; nothing changed") from exc
    except OSError as exc:
        raise ConfigError(f"failed to update settings file: {exc}") from exc


def missing_allowlist_notice(
    settings_path: Path,
    tracking_repos: Sequence[str],
    home: Path,
    *,
    work_root: Path | None = None,
) -> str:
    """Return a concise one-line reminder if settings_path is readable and >= 1 tracked repo is missing.

    Returns an empty string gracefully when settings_path is unreadable (e.g. sandboxed) or already synced.
    """
    if not tracking_repos:
        return ""
    try:
        repos = collect_repos(tracking_repos=tracking_repos)
        if not repos:
            return ""
        plan = plan_sync(settings_path, repos, home, work_root=work_root)
    except (ConfigError, OSError, ValueError):
        return ""
    if not plan.missing_repos:
        return ""
    shown = list(plan.missing_repos[:MAX_NOTICE_REPOS])
    extra = len(plan.missing_repos) - len(shown)
    listing = ", ".join(shown) + (f" (+{extra} more)" if extra > 0 else "")
    return f"Antigravity allowlist drift: missing work-dir entries for {listing} -- run 'safo agy-sync --apply'."
