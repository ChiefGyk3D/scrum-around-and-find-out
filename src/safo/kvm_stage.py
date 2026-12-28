# SPDX-License-Identifier: Apache-2.0
"""Toggleable KVM staging directory manager (`safo kvm-stage`) and SessionStart reminder.

Manages a dedicated staging directory under a libvirt images root (mode 2770, current-user:kvm
when enabled; 0700 root:root or absent when disabled) with fail-closed `os.lstat` and POSIX ACL
xattr verification plus atomic 0600 state persistence. Does not invoke sudo unless `--apply` is
explicitly passed; `--apply` invokes system sudo (governed by the workstation's sudo policy,
not an owner authorization gate).
"""

from __future__ import annotations

import datetime as dt
import errno
import grp
import json
import os
import pwd
import re
import shlex
import stat
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from safo import bounded, trust
from safo.errors import EXIT_DRIFT, EXIT_OK, ConfigError
from safo.guardlog import file_lock, write_text

DEFAULT_IMAGES_ROOT = Path("/var/lib/libvirt/images")
DEFAULT_STATE_RELPATH = Path(".local") / "state" / "safo" / "kvm-stage.json"
DEFAULT_STAGE_NAME = "safo-stage"
DEFAULT_GROUP = "kvm"
ENABLED_MODE = 0o2770
DISABLED_MODE = 0o0700
STATE_MAX_BYTES = 16_384
SCAN_ENTRY_LIMIT = 256
APPLY_TIMEOUT_SECONDS = 30

ENV_STAGE_DIR = "SAFO_KVM_STAGE_DIR"
ENV_IMAGES_ROOT = "SAFO_KVM_IMAGES_ROOT"
ENV_STATE_FILE = "SAFO_KVM_STAGE_STATE"
ENV_GROUP = "SAFO_KVM_STAGE_GROUP"

_POSIX_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9._-]{0,31}$")
_STAGE_BASENAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SAFE_DISPLAY_PATH = re.compile(r"^[A-Za-z0-9._/-]+$")
_CUSTOM_STAGE_PLACEHOLDER = "<custom-stage-dir>"
_POSIX_ACL_XATTRS = frozenset({"system.posix_acl_access", "system.posix_acl_default"})
_UNSUPPORTED_XATTR_ERRNOS = frozenset({errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS})
_STATE_KEYS = frozenset({"version", "enabled", "dir", "images_root", "group", "owner", "updated_at"})


@dataclass(frozen=True)
class StageState:
    version: int
    enabled: bool
    directory: str
    images_root: str
    group: str
    owner: str
    updated_at: str


@dataclass(frozen=True)
class LiveCheck:
    state: str  # enabled | disabled | absent | root_absent | symlink | not_dir | mismatch | unreadable
    detail: str
    mode: int | None = None
    uid: int | None = None
    gid: int | None = None
    acl_only_mismatch: bool = False


@dataclass(frozen=True)
class StageResult:
    exit_code: int
    lines: tuple[str, ...]
    enabled: bool


def canonical_state_path(uid: int | None = None) -> Path:
    """Return the owner's canonical state file path derived from pwd, independent of HOME.

    Falls back to Path.home() only if the passwd lookup fails or returns a non-absolute directory.
    """
    real_uid = os.getuid() if uid is None else uid
    try:
        pw_dir = pwd.getpwuid(real_uid).pw_dir
    except KeyError:
        pw_dir = ""
    base = Path(pw_dir) if pw_dir and Path(pw_dir).is_absolute() else Path.home()
    return base / DEFAULT_STATE_RELPATH


def default_state_file(env: Mapping[str, str]) -> Path:
    xdg = env.get("XDG_STATE_HOME", "")
    if xdg and Path(xdg).is_absolute():
        base = Path(xdg)
    else:
        home = env.get("HOME", "")
        base = (Path(home) if home else Path.home()) / ".local" / "state"
    return base / "safo" / "kvm-stage.json"


def _safe_display_path(target: str | Path) -> str:
    text = str(target)
    return text if _SAFE_DISPLAY_PATH.fullmatch(text) else _CUSTOM_STAGE_PLACEHOLDER


def _check_path_chars(raw: str, label: str) -> str:
    if not raw or "\x00" in raw or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ConfigError(f"{label}: invalid path characters")
    return raw


def validate_posix_name(value: str, label: str) -> str:
    if not isinstance(value, str) or not _POSIX_NAME.fullmatch(value):
        raise ConfigError(f"{label}: expected a valid POSIX name")
    return value


def validate_images_root(raw: str | Path) -> Path:
    text = _check_path_chars(str(raw), "images_root")
    path = Path(text)
    if not path.is_absolute():
        raise ConfigError("images_root: expected an absolute path")
    if ".." in path.parts:
        raise ConfigError("images_root: path traversal is not allowed")
    norm = Path(os.path.normpath(text))
    if len(norm.parts) < 2:
        raise ConfigError("images_root: root filesystem '/' is not allowed")
    return norm


def validate_stage_dir(raw: str | Path, images_root: Path) -> Path:
    text = _check_path_chars(str(raw), "dir")
    path = Path(text)
    if not path.is_absolute():
        raise ConfigError("dir: expected an absolute path")
    if ".." in path.parts:
        raise ConfigError("dir: path traversal is not allowed")
    norm = Path(os.path.normpath(text))
    if norm == images_root or norm.parent != images_root:
        raise ConfigError(f"dir: staging directory must be a direct subdirectory of {images_root}")
    name = norm.name
    if ".." in name or not _STAGE_BASENAME.fullmatch(name):
        raise ConfigError(f"dir: invalid staging directory name {name!r}")
    return norm


def current_user(uid: int | None = None) -> tuple[int, str]:
    effective_uid = os.geteuid() if uid is None else uid
    try:
        pw_name = pwd.getpwuid(effective_uid).pw_name
    except KeyError as exc:
        raise ConfigError(f"cannot resolve username for uid {effective_uid}") from exc
    return effective_uid, validate_posix_name(pw_name, "owner")


def resolve_group_gid(group: str) -> int | None:
    validate_posix_name(group, "group")
    try:
        return grp.getgrnam(group).gr_gid
    except KeyError:
        return None


def _check_state_ancestor_dir(fd: int, *, is_immediate_parent: bool) -> None:
    info = os.fstat(fd)
    euid = trust.effective_uid()
    if not stat.S_ISDIR(info.st_mode):
        raise ConfigError("state file ancestor is not a directory")
    if is_immediate_parent:
        if info.st_uid != euid or (info.st_mode & trust.GROUP_OR_OTHER_WRITE):
            raise ConfigError(
                "state file directory is not trusted (must be owned by user and not group/world writable)"
            )
        return
    if info.st_uid not in (euid, 0):
        raise ConfigError("a directory above the state file is not owned by this user or root")
    sticky_root = bool(info.st_mode & stat.S_ISVTX) and info.st_uid == 0
    if info.st_mode & trust.GROUP_OR_OTHER_WRITE and not sticky_root:
        raise ConfigError("a directory above the state file is writable by its group or by others")


def _open_trusted_state_file(path: Path) -> tuple[int, os.stat_result] | None:
    """Walk every ancestor component from `/` without following symlinks and open `path` safely.

    Returns `(fd, fstat_result)` when the state file exists and passes ancestor, ownership, regular-file,
    and 0600 checks on the opened descriptors. Returns None when the state file (or a missing private
    subdirectory below trusted ancestors) does not exist. Raises ConfigError on any untrusted ancestor,
    symlink, non-regular file, wrong owner, or wrong permissions.
    """
    if ".." in path.parts:
        raise ConfigError("state file path must not contain '..'")
    parts = Path(os.path.abspath(path)).parts
    if len(parts) < 2:
        raise ConfigError("state file must be a regular file, not a symlink")
    parents = parts[1:-1]
    leaf = parts[-1]
    dir_fd: int | None = None
    try:
        try:
            dir_fd = os.open(parts[0], trust._DIR_FLAGS)
        except OSError as exc:
            raise ConfigError(f"state file root cannot be opened safely: {exc}") from exc
        _check_state_ancestor_dir(dir_fd, is_immediate_parent=(len(parents) == 0))
        for idx, part in enumerate(parents):
            try:
                nxt = os.open(part, trust._DIR_FLAGS, dir_fd=dir_fd)
            except FileNotFoundError:
                return None
            except OSError as exc:
                raise ConfigError(f"state file ancestor cannot be opened safely: {exc}") from exc
            os.close(dir_fd)
            dir_fd = nxt
            _check_state_ancestor_dir(dir_fd, is_immediate_parent=(idx == len(parents) - 1))
        try:
            file_fd = os.open(leaf, trust._FILE_FLAGS, dir_fd=dir_fd)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise ConfigError(f"state file cannot be opened without following symlinks: {exc}") from exc
    finally:
        if dir_fd is not None:
            os.close(dir_fd)

    try:
        info = os.fstat(file_fd)
        if not stat.S_ISREG(info.st_mode):
            raise ConfigError("state file must be a regular file, not a symlink")
        if info.st_uid != trust.effective_uid():
            raise ConfigError("state file must be owned by current user")
        if stat.S_IMODE(info.st_mode) != 0o600:
            raise ConfigError(f"state file permissions must be 0600 (got {stat.S_IMODE(info.st_mode):04o})")
    except BaseException:
        os.close(file_fd)
        raise
    return file_fd, info


def _read_fd_bounded(fd: int, before: os.stat_result, limit: int) -> bytes:
    """Read up to `limit` bytes directly from the validated descriptor and verify its snapshot."""
    try:
        if before.st_size > limit:
            raise ConfigError(f"state file exceeds {limit} bytes")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65_536, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                raise ConfigError(f"state file exceeds {limit} bytes")
        after = os.fstat(fd)
    except ConfigError:
        raise
    except OSError as exc:
        raise ConfigError(f"state file is unreadable or malformed: {exc}") from exc
    finally:
        os.close(fd)
    if trust._snapshot(before) != trust._snapshot(after) or total != before.st_size:
        raise ConfigError("state file changed while it was being read")
    return b"".join(chunks)


def read_state(path: Path) -> StageState | None:
    opened = _open_trusted_state_file(path)
    if opened is None:
        return None
    fd, before = opened
    raw = _read_fd_bounded(fd, before, STATE_MAX_BYTES)
    try:
        data = bounded.loads(raw, limit=STATE_MAX_BYTES)
    except (OSError, ValueError, UnicodeError) as exc:
        raise ConfigError(f"state file is unreadable or malformed: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError("state file must contain a JSON object")
    extra = set(data) - _STATE_KEYS
    missing = _STATE_KEYS - set(data)
    if extra or missing:
        raise ConfigError("state file has unexpected or missing keys")
    if data["version"] != 1 or type(data["enabled"]) is not bool:
        raise ConfigError("state file has invalid version or enabled flag")
    for key in ("dir", "images_root", "group", "owner", "updated_at"):
        if not isinstance(data[key], str) or not data[key]:
            raise ConfigError(f"state file field {key!r} must be a non-empty string")
    root = validate_images_root(data["images_root"])
    stage_dir = validate_stage_dir(data["dir"], root)
    group = validate_posix_name(data["group"], "state.group")
    owner = validate_posix_name(data["owner"], "state.owner")
    updated = _check_path_chars(data["updated_at"], "state.updated_at")
    return StageState(
        version=1,
        enabled=data["enabled"],
        directory=str(stage_dir),
        images_root=str(root),
        group=group,
        owner=owner,
        updated_at=updated,
    )


def _check_state_target(path: Path) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise ConfigError(f"state file cannot be inspected: {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ConfigError("state file path is a symlink or non-regular file; refusing to overwrite")


def write_state(path: Path, state: StageState) -> None:
    payload = {
        "version": state.version,
        "enabled": state.enabled,
        "dir": state.directory,
        "images_root": state.images_root,
        "group": state.group,
        "owner": state.owner,
        "updated_at": state.updated_at,
    }
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    try:
        with file_lock(path.with_name(path.name + ".lock")):
            _check_state_target(path)
            write_text(path, text, mode=0o600, before_replace=lambda: _check_state_target(path))
    except ConfigError:
        raise
    except (OSError, TimeoutError, ValueError) as exc:
        raise ConfigError(f"could not save state file: {exc}") from exc


def _unexpected_posix_acls(stage_dir: Path) -> tuple[str, ...] | None:
    """Return any POSIX ACL extended attribute names present on stage_dir without following symlinks.

    Returns () when no POSIX ACL xattrs exist or the filesystem does not support xattrs
    (ENOTSUP, EOPNOTSUPP, ENOSYS). Returns None when inspection fails with PermissionError or
    any other OSError so callers fail closed.
    """
    listxattr = getattr(os, "listxattr", None)
    if listxattr is None:
        return ()
    try:
        attrs = listxattr(stage_dir, follow_symlinks=False)
    except AttributeError:
        return ()
    except OSError as exc:
        if exc.errno in _UNSUPPORTED_XATTR_ERRNOS:
            return ()
        return None
    matched: list[str] = []
    for attr in attrs:
        name = attr.decode("utf-8", "replace") if isinstance(attr, bytes) else str(attr)
        if name in _POSIX_ACL_XATTRS:
            matched.append(name)
    return tuple(sorted(matched))


def inspect_live_dir(
    stage_dir: Path,
    images_root: Path,
    expected_uid: int,
    expected_gid: int | None,
) -> LiveCheck:
    try:
        root_st = os.lstat(images_root)
    except FileNotFoundError:
        return LiveCheck("root_absent", f"images root {images_root} does not exist")
    except OSError:
        return LiveCheck("unreadable", f"cannot stat images root {images_root}")
    if stat.S_ISLNK(root_st.st_mode):
        return LiveCheck("symlink", f"images root {images_root} is a symlink")
    if not stat.S_ISDIR(root_st.st_mode):
        return LiveCheck("not_dir", f"images root {images_root} is not a directory")

    try:
        st = os.lstat(stage_dir)
    except FileNotFoundError:
        return LiveCheck("absent", f"{stage_dir} does not exist")
    except OSError:
        return LiveCheck("unreadable", f"cannot stat {stage_dir}")
    if stat.S_ISLNK(st.st_mode):
        return LiveCheck("symlink", f"{stage_dir} is a symlink")
    if not stat.S_ISDIR(st.st_mode):
        return LiveCheck("not_dir", f"{stage_dir} is not a directory")

    mode = stat.S_IMODE(st.st_mode)
    is_enabled_stat = (
        expected_gid is not None and st.st_uid == expected_uid and st.st_gid == expected_gid and mode == ENABLED_MODE
    )
    is_disabled_stat = st.st_uid == 0 and st.st_gid == 0 and mode == DISABLED_MODE
    acls = _unexpected_posix_acls(stage_dir)
    if acls is None:
        return LiveCheck(
            "mismatch",
            f"mode={mode:04o} uid={st.st_uid} gid={st.st_gid} (unable to inspect POSIX ACLs)",
            mode,
            st.st_uid,
            st.st_gid,
        )
    if acls:
        return LiveCheck(
            "mismatch",
            f"mode={mode:04o} uid={st.st_uid} gid={st.st_gid} (unexpected POSIX ACLs present: {', '.join(acls)})",
            mode,
            st.st_uid,
            st.st_gid,
            acl_only_mismatch=is_enabled_stat or is_disabled_stat,
        )
    if is_enabled_stat:
        return LiveCheck("enabled", f"mode={mode:04o} uid={st.st_uid} gid={st.st_gid}", mode, st.st_uid, st.st_gid)
    if is_disabled_stat:
        return LiveCheck("disabled", f"mode={mode:04o} uid=0 gid=0", mode, st.st_uid, st.st_gid)
    return LiveCheck(
        "mismatch",
        f"mode={mode:04o} uid={st.st_uid} gid={st.st_gid} "
        f"(expected {ENABLED_MODE:04o} uid={expected_uid} gid={expected_gid} when enabled "
        f"or {DISABLED_MODE:04o} uid=0 gid=0 when disabled)",
        mode,
        st.st_uid,
        st.st_gid,
    )


def scan_live_stage_dirs(
    images_root: Path, expected_uid: int, expected_gid: int | None
) -> tuple[list[Path], bool, str | None]:
    """Read-only scan of direct subdirectories under images_root for mode-2770 user:group directories.

    Returns (matches, truncated, scan_error). Never follows symlinks. `scan_error` is None on a
    clean scan, "unreadable_root" when images_root cannot be inspected or listed (e.g.,
    PermissionError on a 0711 traverse-only root), or "stat_failed" when an individual child
    entry fails `stat()`.
    """
    if expected_gid is None:
        return [], False, None
    try:
        root_st = os.lstat(images_root)
    except FileNotFoundError:
        return [], False, None
    except OSError:
        return [], False, "unreadable_root"
    if stat.S_ISLNK(root_st.st_mode) or not stat.S_ISDIR(root_st.st_mode):
        return [], False, None
    found: list[Path] = []
    truncated = False
    scan_error: str | None = None
    try:
        with os.scandir(images_root) as entries:
            for count, entry in enumerate(entries):
                if count >= SCAN_ENTRY_LIMIT:
                    truncated = True
                    break
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    scan_error = "stat_failed"
                    continue
                if (
                    not stat.S_ISLNK(st.st_mode)
                    and stat.S_ISDIR(st.st_mode)
                    and st.st_uid == expected_uid
                    and st.st_gid == expected_gid
                    and stat.S_IMODE(st.st_mode) == ENABLED_MODE
                ):
                    found.append(Path(entry.path))
    except FileNotFoundError:
        if found or scan_error is not None:
            return sorted(found), truncated, scan_error or "unreadable_root"
        return [], False, None
    except OSError:
        return sorted(found), truncated, "unreadable_root"
    return sorted(found), truncated, scan_error


def enable_command(stage_dir: Path, owner: str, group: str) -> list[str]:
    return ["sudo", "install", "-d", "-m", "2770", "-o", owner, "-g", group, "--", str(stage_dir)]


def enable_commands(
    stage_dir: Path,
    owner: str,
    group: str,
    *,
    include_setfacl: bool = False,
    clear_existing_acl_first: bool = False,
) -> list[list[str]]:
    cmds = [enable_command(stage_dir, owner, group)]
    if include_setfacl:
        setfacl_cmd = ["sudo", "setfacl", "-b", "--", str(stage_dir)]
        if clear_existing_acl_first:
            cmds.insert(0, setfacl_cmd)
        else:
            cmds.append(setfacl_cmd)
    return cmds


def disable_commands(stage_dir: Path, *, include_setfacl: bool = False) -> list[list[str]]:
    cmds = [
        ["sudo", "chown", "-h", "root:root", "--", str(stage_dir)],
    ]
    if include_setfacl:
        cmds.append(["sudo", "setfacl", "-b", "--", str(stage_dir)])
    cmds.append(["sudo", "chmod", "u=rwx,go=,ug-s,o-t", "--", str(stage_dir)])
    return cmds


def format_command(argv: Sequence[str]) -> str:
    return shlex.join(argv)


def enabled_reminder(target: str | Sequence[Path]) -> str:
    shown = target if isinstance(target, str) else ", ".join(str(p) for p in target)
    return f"KVM staging: ENABLED ({shown}) -- run 'safo kvm-stage disable' when KVM testing is done."


_TRUSTED_SYSTEM_BIN_DIRS: tuple[Path, ...] = (Path("/usr/bin"), Path("/bin"))
_TRUSTED_SUDO_PATHS: tuple[Path, ...] = (Path("/usr/bin/sudo"), Path("/bin/sudo"))
_TRUSTED_SETFACL_PATHS: tuple[Path, ...] = (Path("/usr/bin/setfacl"), Path("/bin/setfacl"))


def _verify_root_owned_ancestors(
    path: Path,
    *,
    allow_root_symlinks: bool = False,
    _depth: int = 0,
) -> str | None:
    """Verify every directory from '/' down to `path` (inclusive) is root-owned and not group/world writable.

    When `allow_root_symlinks=False` (used for --images-root), any symlink component fails closed.
    When `allow_root_symlinks=True` (used for fixed system binary paths such as usrmerge /bin -> usr/bin),
    root-owned symlinks are followed and their resolved target ancestors are verified recursively.
    """
    if not path.is_absolute():
        return f"path {path} is not absolute"
    if _depth > 8:
        return f"symlink resolution depth exceeded for {path}"
    norm = Path(os.path.normpath(str(path)))
    current = Path("/")
    ancestors: list[Path] = [current]
    for part in norm.parts[1:]:
        current = current / part
        ancestors.append(current)

    for ancestor in ancestors:
        try:
            lst = os.lstat(ancestor)
        except OSError as exc:
            return f"cannot stat ancestor {ancestor}: {exc}"
        if stat.S_ISLNK(lst.st_mode):
            if not allow_root_symlinks:
                return f"ancestor {ancestor} is a symlink"
            if lst.st_uid != 0:
                return f"symlink ancestor {ancestor} is not owned by root (uid={lst.st_uid})"
            try:
                raw_target = os.readlink(ancestor)
            except OSError as exc:
                return f"cannot readlink ancestor {ancestor}: {exc}"
            target_path = Path(raw_target)
            if not target_path.is_absolute():
                target_path = Path(os.path.normpath(str(ancestor.parent / target_path)))
            err = _verify_root_owned_ancestors(target_path, allow_root_symlinks=True, _depth=_depth + 1)
            if err is not None:
                return err
            continue
        if not stat.S_ISDIR(lst.st_mode):
            return f"ancestor {ancestor} is not a directory"
        if lst.st_uid != 0:
            return f"ancestor {ancestor} is not owned by root (uid={lst.st_uid})"
        if lst.st_mode & 0o022:
            return f"ancestor {ancestor} is group/world writable (mode={stat.S_IMODE(lst.st_mode):04o})"
    return None


def _verify_images_root_ancestors(images_root: Path) -> str | None:
    """Strictly verify every ancestor from '/' through images_root is a root-owned non-writable directory."""
    return _verify_root_owned_ancestors(images_root, allow_root_symlinks=False)


def _verify_stage_dir_not_symlink(stage_dir: Path, *, must_exist: bool) -> str | None:
    """Re-verify immediately before a privileged step that stage_dir is not a symlink."""
    try:
        st = os.lstat(stage_dir)
    except FileNotFoundError:
        return f"{stage_dir} does not exist" if must_exist else None
    except OSError as exc:
        return f"cannot stat {stage_dir}: {exc}"
    if stat.S_ISLNK(st.st_mode):
        return f"{stage_dir} is a symlink"
    if not stat.S_ISDIR(st.st_mode):
        return f"{stage_dir} is not a directory"
    return None


def _is_trusted_system_binary(candidate: Path, _depth: int = 0) -> bool:
    if not candidate.is_absolute() or _depth > 8:
        return False
    if _verify_root_owned_ancestors(candidate.parent, allow_root_symlinks=True, _depth=_depth) is not None:
        return False
    try:
        lst = os.lstat(candidate)
    except OSError:
        return False
    if stat.S_ISLNK(lst.st_mode):
        if lst.st_uid != 0:
            return False
        try:
            raw_target = os.readlink(candidate)
        except OSError:
            return False
        target = Path(raw_target)
        if not target.is_absolute():
            target = Path(os.path.normpath(str(candidate.parent / target)))
        return _is_trusted_system_binary(target, _depth=_depth + 1)
    return stat.S_ISREG(lst.st_mode) and lst.st_uid == 0 and not (lst.st_mode & 0o022) and os.access(candidate, os.X_OK)


def _resolve_system_binary(name: str) -> str | None:
    """Resolve a system utility strictly from fixed trusted system paths (never PATH)."""
    if name == "sudo":
        candidates: Sequence[Path] = _TRUSTED_SUDO_PATHS
    elif name == "setfacl":
        candidates = _TRUSTED_SETFACL_PATHS
    else:
        candidates = tuple(d / name for d in _TRUSTED_SYSTEM_BIN_DIRS)
    for candidate in candidates:
        if _is_trusted_system_binary(candidate):
            return str(candidate)
    return None


def _resolve_sudo(env: Mapping[str, str] | None = None) -> str | None:
    """Resolve sudo strictly from fixed trusted system paths (never PATH)."""
    del env
    return _resolve_system_binary("sudo")


def _resolve_setfacl() -> str | None:
    """Resolve setfacl strictly from fixed trusted system paths (never PATH)."""
    return _resolve_system_binary("setfacl")


def _resolve_apply_command(
    sudo_bin: str,
    cmd: Sequence[str],
    *,
    setfacl_bin: str | None = None,
) -> list[str] | None:
    """Build the privileged argv for --apply using verified absolute system binary paths."""
    if len(cmd) < 2:
        raise ConfigError("invalid privileged command")
    tool = cmd[1]
    if tool == "setfacl":
        if setfacl_bin is not None:
            if not _is_trusted_system_binary(Path(setfacl_bin)):
                return None
            return [sudo_bin, setfacl_bin, *cmd[2:]]
        resolved_setfacl = _resolve_setfacl()
        if resolved_setfacl is None:
            return None
        return [sudo_bin, resolved_setfacl, *cmd[2:]]
    if os.path.isabs(tool):
        return [sudo_bin, *cmd[1:]] if _is_trusted_system_binary(Path(tool)) else None
    resolved_tool = _resolve_system_binary(tool)
    if resolved_tool is None:
        return None
    return [sudo_bin, resolved_tool, *cmd[2:]]


def _resolve_apply_commands(
    sudo_bin: str,
    cmds: Sequence[Sequence[str]],
    *,
    setfacl_bin: str | None = None,
) -> tuple[list[list[str]], str | None]:
    """Resolve every privileged command upfront so apply never runs partial sudo steps on missing binaries."""
    resolved: list[list[str]] = []
    for cmd in cmds:
        exec_cmd = _resolve_apply_command(sudo_bin, cmd, setfacl_bin=setfacl_bin)
        if exec_cmd is None:
            return [], cmd[1]
        resolved.append(exec_cmd)
    return resolved, None


def _resolve_target(
    env: Mapping[str, str],
    *,
    stage_dir: str | None,
    images_root: str | None,
    group: str | None,
    state_file: str | None,
) -> tuple[Path, Path, str, Path, StageState | None]:
    sfile = (
        Path(_check_path_chars(state_file, "state_file"))
        if state_file
        else (
            Path(_check_path_chars(env[ENV_STATE_FILE], ENV_STATE_FILE))
            if env.get(ENV_STATE_FILE)
            else default_state_file(env)
        )
    )
    state = read_state(sfile)
    chosen_root_raw = (
        images_root
        or (state.images_root if state is not None and not stage_dir else "")
        or env.get(ENV_IMAGES_ROOT, "")
        or str(DEFAULT_IMAGES_ROOT)
    )
    root = validate_images_root(chosen_root_raw)
    chosen_dir_raw = (
        stage_dir
        or (state.directory if state is not None else "")
        or env.get(ENV_STAGE_DIR, "")
        or str(root / DEFAULT_STAGE_NAME)
    )
    target_dir = validate_stage_dir(chosen_dir_raw, root)
    chosen_group = validate_posix_name(
        group or (state.group if state is not None else "") or env.get(ENV_GROUP, "") or DEFAULT_GROUP,
        "group",
    )
    return target_dir, root, chosen_group, sfile, state


def _timestamp(now: dt.datetime | None) -> str:
    clock = now or dt.datetime.now(dt.UTC)
    return clock.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_enable(
    env: Mapping[str, str],
    *,
    stage_dir: str | None = None,
    images_root: str | None = None,
    group: str | None = None,
    state_file: str | None = None,
    apply: bool = False,
    dry_run: bool = False,
    now: dt.datetime | None = None,
    runner: Callable[..., Any] = subprocess.run,
    uid: int | None = None,
    gid: int | None = None,
) -> StageResult:
    target_dir, root, chosen_group, sfile, _ = _resolve_target(
        env, stage_dir=stage_dir, images_root=images_root, group=group, state_file=state_file
    )
    owner_uid, owner_name = current_user(uid)
    group_gid = gid if gid is not None else resolve_group_gid(chosen_group)
    if group_gid is None:
        raise ConfigError(f"group {chosen_group!r} does not exist on this system")

    live = inspect_live_dir(target_dir, root, owner_uid, group_gid)
    setfacl_bin = _resolve_setfacl()
    if live.state in ("root_absent", "symlink", "not_dir", "unreadable") or (
        live.state == "mismatch" and (not live.acl_only_mismatch or setfacl_bin is None)
    ):
        extra_note = "; trusted setfacl binary not found" if live.acl_only_mismatch and setfacl_bin is None else ""
        return StageResult(
            EXIT_DRIFT,
            (f"error: refusing to enable {target_dir}: live check failed ({live.state}: {live.detail}{extra_note})",),
            False,
        )

    if live.state == "enabled":
        if not dry_run:
            write_state(
                sfile,
                StageState(1, True, str(target_dir), str(root), chosen_group, owner_name, _timestamp(now)),
            )
        return StageResult(EXIT_OK, (enabled_reminder(str(target_dir)),), True)

    cmds = enable_commands(
        target_dir,
        owner_name,
        chosen_group,
        include_setfacl=setfacl_bin is not None,
        clear_existing_acl_first=live.acl_only_mismatch,
    )
    if not apply or dry_run:
        joined = " && ".join(format_command(c) for c in cmds)
        lead = (
            f"KVM staging has unexpected POSIX ACLs at {target_dir}."
            if live.acl_only_mismatch
            else f"KVM staging is not enabled yet for {target_dir}."
        )
        return StageResult(
            EXIT_OK,
            (
                lead,
                "Run as owner to enable, then re-run 'safo kvm-stage enable' to record state:",
                f"  {joined}",
            ),
            False,
        )

    root_err = _verify_images_root_ancestors(root)
    if root_err is not None:
        return StageResult(
            EXIT_DRIFT,
            (f"error: refusing privileged apply on untrusted images root {root}: {root_err}; state unchanged",),
            False,
        )

    sudo_bin = _resolve_sudo(env)
    if sudo_bin is None:
        raise ConfigError("sudo executable not found")
    exec_cmds, missing_tool = _resolve_apply_commands(sudo_bin, cmds, setfacl_bin=setfacl_bin)
    if missing_tool is not None:
        return StageResult(
            EXIT_DRIFT,
            (f"error: cannot resolve trusted system binary: {missing_tool}; state unchanged",),
            False,
        )
    for idx, exec_cmd in enumerate(exec_cmds):
        root_err = _verify_images_root_ancestors(root)
        if root_err is not None:
            return StageResult(
                EXIT_DRIFT,
                (f"error: refusing privileged apply on untrusted images root {root}: {root_err}; state unchanged",),
                False,
            )
        stage_err = _verify_stage_dir_not_symlink(target_dir, must_exist=idx > 0 or live.acl_only_mismatch)
        if stage_err is not None:
            return StageResult(
                EXIT_DRIFT,
                (f"error: refusing privileged apply on {target_dir}: {stage_err}; state unchanged",),
                False,
            )
        try:
            proc = runner(exec_cmd, check=False, stdin=subprocess.DEVNULL, timeout=APPLY_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            return StageResult(
                EXIT_DRIFT,
                (f"error: enable command timed out after {APPLY_TIMEOUT_SECONDS}s; state unchanged",),
                False,
            )
        except OSError as exc:
            return StageResult(
                EXIT_DRIFT,
                (f"error: enable command failed to execute ({exc}); state unchanged",),
                False,
            )
        if getattr(proc, "returncode", 1) != 0:
            return StageResult(
                EXIT_DRIFT,
                (f"error: enable command failed with exit code {getattr(proc, 'returncode', 1)}; state unchanged",),
                False,
            )

    after = inspect_live_dir(target_dir, root, owner_uid, group_gid)
    if after.state != "enabled":
        return StageResult(
            EXIT_DRIFT,
            (
                f"error: post-apply verification failed for {target_dir} ({after.state}: {after.detail}); "
                "state unchanged",
            ),
            False,
        )

    write_state(
        sfile,
        StageState(1, True, str(target_dir), str(root), chosen_group, owner_name, _timestamp(now)),
    )
    return StageResult(EXIT_OK, (enabled_reminder(str(target_dir)),), True)


def run_disable(
    env: Mapping[str, str],
    *,
    stage_dir: str | None = None,
    images_root: str | None = None,
    group: str | None = None,
    state_file: str | None = None,
    apply: bool = False,
    dry_run: bool = False,
    now: dt.datetime | None = None,
    runner: Callable[..., Any] = subprocess.run,
    uid: int | None = None,
    gid: int | None = None,
) -> StageResult:
    target_dir, root, chosen_group, sfile, _ = _resolve_target(
        env, stage_dir=stage_dir, images_root=images_root, group=group, state_file=state_file
    )
    owner_uid, owner_name = current_user(uid)
    group_gid = gid if gid is not None else resolve_group_gid(chosen_group)

    live = inspect_live_dir(target_dir, root, owner_uid, group_gid)
    setfacl_bin = _resolve_setfacl()
    if live.state in ("root_absent", "symlink", "not_dir", "unreadable") or (
        live.state == "mismatch" and (not live.acl_only_mismatch or setfacl_bin is None)
    ):
        extra_note = "; trusted setfacl binary not found" if live.acl_only_mismatch and setfacl_bin is None else ""
        return StageResult(
            EXIT_DRIFT,
            (f"error: refusing to disable {target_dir}: live check failed ({live.state}: {live.detail}{extra_note})",),
            False,
        )

    if live.state in ("absent", "disabled"):
        if not dry_run:
            write_state(
                sfile,
                StageState(1, False, str(target_dir), str(root), chosen_group, owner_name, _timestamp(now)),
            )
        return StageResult(EXIT_OK, (f"KVM staging: disabled ({target_dir})",), False)

    cmds = disable_commands(target_dir, include_setfacl=setfacl_bin is not None)
    if not apply or dry_run:
        joined = " && ".join(format_command(c) for c in cmds)
        lead = (
            f"KVM staging has unexpected POSIX ACLs at {target_dir}."
            if live.acl_only_mismatch
            else f"KVM staging is still enabled at {target_dir}."
        )
        return StageResult(
            EXIT_OK,
            (
                lead,
                "Run as owner to disable, then re-run 'safo kvm-stage disable' to record state:",
                f"  {joined}",
            ),
            True,
        )

    root_err = _verify_images_root_ancestors(root)
    if root_err is not None:
        return StageResult(
            EXIT_DRIFT,
            (f"error: refusing privileged apply on untrusted images root {root}: {root_err}; state unchanged",),
            True,
        )

    sudo_bin = _resolve_sudo(env)
    if sudo_bin is None:
        raise ConfigError("sudo executable not found")
    exec_cmds, missing_tool = _resolve_apply_commands(sudo_bin, cmds, setfacl_bin=setfacl_bin)
    if missing_tool is not None:
        return StageResult(
            EXIT_DRIFT,
            (f"error: cannot resolve trusted system binary: {missing_tool}; state unchanged",),
            True,
        )
    for exec_cmd in exec_cmds:
        root_err = _verify_images_root_ancestors(root)
        if root_err is not None:
            return StageResult(
                EXIT_DRIFT,
                (f"error: refusing privileged apply on untrusted images root {root}: {root_err}; state unchanged",),
                True,
            )
        stage_err = _verify_stage_dir_not_symlink(target_dir, must_exist=True)
        if stage_err is not None:
            return StageResult(
                EXIT_DRIFT,
                (f"error: refusing privileged apply on {target_dir}: {stage_err}; state unchanged",),
                True,
            )
        try:
            proc = runner(exec_cmd, check=False, stdin=subprocess.DEVNULL, timeout=APPLY_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            return StageResult(
                EXIT_DRIFT,
                (f"error: disable command timed out after {APPLY_TIMEOUT_SECONDS}s; state unchanged",),
                True,
            )
        except OSError as exc:
            return StageResult(
                EXIT_DRIFT,
                (f"error: disable command failed to execute ({exc}); state unchanged",),
                True,
            )
        if getattr(proc, "returncode", 1) != 0:
            return StageResult(
                EXIT_DRIFT,
                (f"error: disable command failed with exit code {getattr(proc, 'returncode', 1)}; state unchanged",),
                True,
            )

    after = inspect_live_dir(target_dir, root, owner_uid, group_gid)
    if after.state not in ("absent", "disabled"):
        return StageResult(
            EXIT_DRIFT,
            (
                f"error: post-disable verification failed for {target_dir} ({after.state}: {after.detail}); "
                "state unchanged",
            ),
            True,
        )

    write_state(
        sfile,
        StageState(1, False, str(target_dir), str(root), chosen_group, owner_name, _timestamp(now)),
    )
    return StageResult(EXIT_OK, (f"KVM staging: disabled ({target_dir})",), False)


def run_status(
    env: Mapping[str, str],
    *,
    stage_dir: str | None = None,
    images_root: str | None = None,
    group: str | None = None,
    state_file: str | None = None,
    uid: int | None = None,
    gid: int | None = None,
) -> StageResult:
    target_dir, root, chosen_group, _sfile, state = _resolve_target(
        env, stage_dir=stage_dir, images_root=images_root, group=group, state_file=state_file
    )
    owner_uid, _ = current_user(uid)
    group_gid = gid if gid is not None else resolve_group_gid(chosen_group)
    live = inspect_live_dir(target_dir, root, owner_uid, group_gid)
    scanned, truncated, scan_error = scan_live_stage_dirs(root, owner_uid, group_gid)
    extra = [p for p in scanned if p != target_dir]
    if scan_error == "unreadable_root":
        note_lines: tuple[str, ...] = ("note: images root not listable; checked configured stage dir only",)
        indeterminate_reason = "images root not listable"
    elif scan_error == "stat_failed":
        note_lines = ("note: one or more sibling entries could not be inspected",)
        indeterminate_reason = "one or more sibling entries could not be inspected"
    else:
        note_lines = ()
        indeterminate_reason = ""

    if live.state in ("symlink", "not_dir", "mismatch", "unreadable"):
        return StageResult(
            EXIT_DRIFT,
            (f"KVM staging: MISMATCH ({target_dir}: {live.state}: {live.detail})",),
            False,
        )

    if state is not None and state.enabled and live.state != "enabled":
        return StageResult(
            EXIT_DRIFT,
            (f"KVM staging: MISMATCH ({target_dir}: state enabled, live {live.state}: {live.detail})",),
            False,
        )

    if state is not None and not state.enabled and live.state == "enabled":
        return StageResult(
            EXIT_DRIFT,
            (
                f"KVM staging: MISMATCH ({target_dir}: state disabled, live enabled) -- "
                "run 'safo kvm-stage disable' when KVM testing is done.",
            ),
            True,
        )

    if state is not None and not state.enabled and extra:
        dirs = ", ".join(str(p) for p in extra)
        return StageResult(
            EXIT_DRIFT,
            (
                f"KVM staging: MISMATCH (state disabled, live staging dir active at {dirs}) -- "
                "run 'safo kvm-stage disable' when KVM testing is done.",
            ),
            True,
        )

    if live.state == "enabled":
        all_enabled = [target_dir, *extra]
        return StageResult(EXIT_OK, (enabled_reminder(all_enabled), *note_lines), True)

    if extra:
        return StageResult(EXIT_OK, (enabled_reminder(extra), *note_lines), True)

    if truncated:
        return StageResult(EXIT_DRIFT, ("KVM staging: MISMATCH (images root scan truncated)",), False)

    if scan_error:
        return StageResult(
            EXIT_OK,
            (f"KVM staging: disabled for {target_dir} (indeterminate for other subdirs: {indeterminate_reason})",),
            False,
        )

    return StageResult(EXIT_OK, (f"KVM staging: disabled ({target_dir})",), False)


def _check_state_entry(
    state: StageState,
    owner_uid: int,
    chosen_group: str,
    gid: int | None,
    checked_dirs: set[tuple[Path, int | None]],
) -> str:
    state_root = Path(state.images_root)
    state_dir = Path(state.directory)
    shown_dir = _safe_display_path(state.directory)
    state_gid = gid if (gid is not None and state.group == chosen_group) else resolve_group_gid(state.group)
    checked_dirs.add((state_dir, state_gid))
    live = inspect_live_dir(state_dir, state_root, owner_uid, state_gid)
    if state.enabled:
        if live.state == "enabled":
            return enabled_reminder(shown_dir)
        return (
            f"KVM staging: MISMATCH ({shown_dir}: state enabled, live {live.state}) -- inspect 'safo kvm-stage status'."
        )
    if live.state == "enabled":
        return (
            f"KVM staging: ENABLED ({shown_dir}) (state says disabled; live mismatch) -- "
            "run 'safo kvm-stage disable' when KVM testing is done."
        )
    if live.state in ("symlink", "not_dir", "mismatch"):
        return f"KVM staging: MISMATCH ({shown_dir}: live {live.state}) -- inspect 'safo kvm-stage status'."
    return ""


def _check_root_dirs(
    root: Path,
    owner_uid: int,
    root_gid: int | None,
    checked_dirs: set[tuple[Path, int | None]],
    *,
    extra_dir: Path | None = None,
) -> str:
    candidates: list[Path] = []
    if extra_dir is not None:
        candidates.append(extra_dir)
    candidates.append(root / DEFAULT_STAGE_NAME)

    for candidate in candidates:
        key = (candidate, root_gid)
        if key in checked_dirs:
            continue
        checked_dirs.add(key)
        live = inspect_live_dir(candidate, root, owner_uid, root_gid)
        shown = _safe_display_path(candidate)
        if live.state == "enabled":
            return enabled_reminder(shown)
        if live.state in ("symlink", "not_dir", "mismatch"):
            return f"KVM staging: MISMATCH ({shown}: live {live.state}) -- inspect 'safo kvm-stage status'."

    scanned, truncated, _scan_error = scan_live_stage_dirs(root, owner_uid, root_gid)
    if scanned:
        return enabled_reminder(", ".join(_safe_display_path(p) for p in scanned))
    if truncated:
        return "KVM staging: MISMATCH (images root scan truncated) -- inspect 'safo kvm-stage status'."
    return ""


def session_reminder(
    env: Mapping[str, str],
    *,
    state_file: Path | None = None,
    images_root: Path | None = None,
    group: str | None = None,
    uid: int | None = None,
    gid: int | None = None,
) -> str:
    """SessionStart reminder checking canonical owner state, live os.lstat, and direct subdirs of images_root.

    When state_file / images_root are omitted, always checks the owner's canonical pwd-derived
    state path (<pw_dir>/.local/state/safo/kvm-stage.json, independent of HOME) and canonical
    DEFAULT_IMAGES_ROOT first so inherited environment variables can never suppress a live
    reminder. On 0711 traverse-only (non-listable) images roots such as default
    /var/lib/libvirt/images, canonical pwd-derived owner state plus direct os.lstat of
    DEFAULT_STAGE_NAME (and configured stage paths) provide detection without emitting false
    alarms when staging is disabled.
    """
    try:
        owner_uid, _ = current_user(uid)
        chosen_group = validate_posix_name(group or env.get(ENV_GROUP) or DEFAULT_GROUP, "group")
        group_gid = gid if gid is not None else resolve_group_gid(chosen_group)
    except ConfigError:
        return "KVM staging: MISMATCH (invalid configuration) -- inspect 'safo kvm-stage status'."

    state_files: list[Path] = []
    if state_file is not None:
        state_files.append(state_file)
    else:
        canonical = canonical_state_path(uid)
        state_files.append(canonical)
        env_default = default_state_file(env)
        if env_default not in state_files:
            state_files.append(env_default)
        if env.get(ENV_STATE_FILE):
            try:
                env_sfile = Path(_check_path_chars(env[ENV_STATE_FILE], ENV_STATE_FILE))
            except ConfigError:
                return "KVM staging: MISMATCH (invalid state file configuration) -- inspect 'safo kvm-stage status'."
            if env_sfile not in state_files:
                state_files.append(env_sfile)

    checked_dirs: set[tuple[Path, int | None]] = set()
    for sfile in state_files:
        try:
            state = read_state(sfile)
        except ConfigError:
            return "KVM staging: MISMATCH (invalid state file) -- inspect 'safo kvm-stage status'."
        if state is not None:
            notice = _check_state_entry(state, owner_uid, chosen_group, gid, checked_dirs)
            if notice:
                return notice

    roots_to_check: list[tuple[Path, int | None]] = []
    if images_root is not None:
        try:
            explicit_root = validate_images_root(images_root)
        except ConfigError:
            return "KVM staging: MISMATCH (invalid images root) -- inspect 'safo kvm-stage status'."
        roots_to_check.append((explicit_root, group_gid))
        env_dir_root = explicit_root
    else:
        canonical_gid = gid if (gid is not None and chosen_group == DEFAULT_GROUP) else resolve_group_gid(DEFAULT_GROUP)
        roots_to_check.append((DEFAULT_IMAGES_ROOT, canonical_gid))
        if group_gid != canonical_gid:
            roots_to_check.append((DEFAULT_IMAGES_ROOT, group_gid))
        env_dir_root = DEFAULT_IMAGES_ROOT
        if env.get(ENV_IMAGES_ROOT):
            try:
                env_root = validate_images_root(env[ENV_IMAGES_ROOT])
            except ConfigError:
                return "KVM staging: MISMATCH (invalid images root) -- inspect 'safo kvm-stage status'."
            env_dir_root = env_root
            if (env_root, group_gid) not in roots_to_check:
                roots_to_check.append((env_root, group_gid))

    env_dir_raw = env.get(ENV_STAGE_DIR, "")
    env_dir: Path | None = None
    env_dir_invalid = False
    if env_dir_raw:
        try:
            env_dir = validate_stage_dir(env_dir_raw, env_dir_root)
        except ConfigError:
            env_dir_invalid = True

    for root, root_gid in roots_to_check:
        extra = env_dir if (env_dir is not None and root == env_dir_root) else None
        notice = _check_root_dirs(root, owner_uid, root_gid, checked_dirs, extra_dir=extra)
        if notice:
            return notice

    if env_dir_invalid:
        return "KVM staging: MISMATCH (invalid stage dir configuration) -- inspect 'safo kvm-stage status'."
    return ""
