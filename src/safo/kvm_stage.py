# SPDX-License-Identifier: Apache-2.0
"""Toggleable KVM staging directory manager (`safo kvm-stage`) and SessionStart reminder.

Manages a dedicated staging directory under a libvirt images root (mode 2770, current-user:kvm
when enabled; 0700 root:root or absent when disabled) with fail-closed `os.lstat` verification
and atomic 0600 state persistence. Never grants sudo to agents and never invokes sudo unless the
owner explicitly passes `--apply`.
"""

from __future__ import annotations

import datetime as dt
import grp
import json
import os
import pwd
import re
import shlex
import shutil
import stat
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from safo import bounded
from safo.errors import EXIT_DRIFT, EXIT_OK, ConfigError
from safo.guardlog import bounded_read, file_lock, trusted_dir, write_text

DEFAULT_IMAGES_ROOT = Path("/var/lib/libvirt/images")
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


@dataclass(frozen=True)
class StageResult:
    exit_code: int
    lines: tuple[str, ...]
    enabled: bool


def default_state_file(env: Mapping[str, str]) -> Path:
    xdg = env.get("XDG_STATE_HOME", "")
    if xdg and Path(xdg).is_absolute():
        base = Path(xdg)
    else:
        home = env.get("HOME", "")
        base = (Path(home) if home else Path.home()) / ".local" / "state"
    return base / "safo" / "kvm-stage.json"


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


def read_state(path: Path) -> StageState | None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ConfigError(f"state file cannot be inspected: {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ConfigError("state file must be a regular file, not a symlink")
    if not trusted_dir(path.parent):
        raise ConfigError("state file directory is not trusted (must be owned by user and not group/world writable)")
    try:
        raw = bounded_read(path, STATE_MAX_BYTES)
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
    if expected_gid is not None and st.st_uid == expected_uid and st.st_gid == expected_gid and mode == ENABLED_MODE:
        return LiveCheck("enabled", f"mode={mode:04o} uid={st.st_uid} gid={st.st_gid}", mode, st.st_uid, st.st_gid)
    if st.st_uid == 0 and st.st_gid == 0 and mode == DISABLED_MODE:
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


def scan_live_stage_dirs(images_root: Path, expected_uid: int, expected_gid: int | None) -> list[Path]:
    """Read-only scan of direct subdirectories under images_root for mode-2770 user:group directories.

    Ignores PermissionError and FileNotFoundError and never follows symlinks.
    """
    if expected_gid is None:
        return []
    try:
        root_st = os.lstat(images_root)
    except OSError:
        return []
    if stat.S_ISLNK(root_st.st_mode) or not stat.S_ISDIR(root_st.st_mode):
        return []
    found: list[Path] = []
    try:
        with os.scandir(images_root) as entries:
            for count, entry in enumerate(entries):
                if count >= SCAN_ENTRY_LIMIT:
                    break
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if (
                    not stat.S_ISLNK(st.st_mode)
                    and stat.S_ISDIR(st.st_mode)
                    and st.st_uid == expected_uid
                    and st.st_gid == expected_gid
                    and stat.S_IMODE(st.st_mode) == ENABLED_MODE
                ):
                    found.append(Path(entry.path))
    except OSError:
        return []
    return sorted(found)


def enable_command(stage_dir: Path, owner: str, group: str) -> list[str]:
    return ["sudo", "install", "-d", "-m", "2770", "-o", owner, "-g", group, "--", str(stage_dir)]


def disable_commands(stage_dir: Path, *, include_setfacl: bool = False) -> list[list[str]]:
    cmds = [
        ["sudo", "chown", "-h", "root:root", "--", str(stage_dir)],
        ["sudo", "chmod", "u=rwx,go=,ug-s,o-t", "--", str(stage_dir)],
    ]
    if include_setfacl:
        cmds.append(["sudo", "setfacl", "-b", "--", str(stage_dir)])
    return cmds


def format_command(argv: Sequence[str]) -> str:
    return shlex.join(argv)


def enabled_reminder(target: str | Sequence[Path]) -> str:
    shown = target if isinstance(target, str) else ", ".join(str(p) for p in target)
    return f"KVM staging: ENABLED ({shown}) -- run 'safo kvm-stage disable' when KVM testing is done."


_TRUSTED_SUDO_PATHS: tuple[Path, ...] = (Path("/usr/bin/sudo"), Path("/bin/sudo"))


def _is_trusted_root_dir(folder: Path) -> bool:
    if not folder.is_absolute():
        return False
    try:
        st = os.stat(folder)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not (st.st_mode & 0o022)


def _is_trusted_sudo_binary(candidate: Path) -> bool:
    if not candidate.is_absolute() or not _is_trusted_root_dir(candidate.parent):
        return False
    try:
        lst = os.lstat(candidate)
        if stat.S_ISLNK(lst.st_mode) and lst.st_uid != 0:
            return False
        st = os.stat(candidate)
        resolved_parent = candidate.resolve().parent
    except OSError:
        return False
    if not _is_trusted_root_dir(resolved_parent):
        return False
    return stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not (st.st_mode & 0o022) and os.access(candidate, os.X_OK)


def _resolve_sudo(env: Mapping[str, str]) -> str | None:
    for candidate in _TRUSTED_SUDO_PATHS:
        if _is_trusted_sudo_binary(candidate):
            return str(candidate)
    path_val = env.get("PATH", "")
    if not path_val:
        return None
    for raw_entry in path_val.split(os.pathsep):
        if not raw_entry:
            continue
        entry = Path(raw_entry)
        if not _is_trusted_root_dir(entry):
            continue
        candidate = entry / "sudo"
        if _is_trusted_sudo_binary(candidate):
            return str(candidate)
    return None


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
    if live.state in ("root_absent", "symlink", "not_dir", "mismatch", "unreadable"):
        return StageResult(
            EXIT_DRIFT,
            (f"error: refusing to enable {target_dir}: live check failed ({live.state}: {live.detail})",),
            False,
        )

    if live.state == "enabled":
        if not dry_run:
            write_state(
                sfile,
                StageState(1, True, str(target_dir), str(root), chosen_group, owner_name, _timestamp(now)),
            )
        return StageResult(EXIT_OK, (enabled_reminder(str(target_dir)),), True)

    cmd = enable_command(target_dir, owner_name, chosen_group)
    if not apply or dry_run:
        return StageResult(
            EXIT_OK,
            (
                f"KVM staging is not enabled yet for {target_dir}.",
                "Run as owner to enable, then re-run 'safo kvm-stage enable' to record state:",
                f"  {format_command(cmd)}",
            ),
            False,
        )

    sudo_bin = _resolve_sudo(env)
    if sudo_bin is None:
        raise ConfigError("sudo executable not found")
    exec_cmd = [sudo_bin, *cmd[1:]]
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
    if live.state in ("root_absent", "symlink", "not_dir", "mismatch", "unreadable"):
        return StageResult(
            EXIT_DRIFT,
            (f"error: refusing to disable {target_dir}: live check failed ({live.state}: {live.detail})",),
            False,
        )

    if live.state in ("absent", "disabled"):
        if not dry_run:
            write_state(
                sfile,
                StageState(1, False, str(target_dir), str(root), chosen_group, owner_name, _timestamp(now)),
            )
        return StageResult(EXIT_OK, (f"KVM staging: disabled ({target_dir})",), False)

    path_val = env.get("PATH", "")
    has_setfacl = bool(path_val and shutil.which("setfacl", path=path_val))
    cmds = disable_commands(target_dir, include_setfacl=has_setfacl)
    if not apply or dry_run:
        joined = " && ".join(format_command(c) for c in cmds)
        return StageResult(
            EXIT_OK,
            (
                f"KVM staging is still enabled at {target_dir}.",
                "Run as owner to disable, then re-run 'safo kvm-stage disable' to record state:",
                f"  {joined}",
            ),
            True,
        )

    sudo_bin = _resolve_sudo(env)
    if sudo_bin is None:
        raise ConfigError("sudo executable not found")
    for cmd in cmds:
        exec_cmd = [sudo_bin, *cmd[1:]]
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
    scanned = scan_live_stage_dirs(root, owner_uid, group_gid)
    extra = [p for p in scanned if p != target_dir]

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
        return StageResult(EXIT_OK, (enabled_reminder(all_enabled),), True)

    if extra:
        return StageResult(EXIT_OK, (enabled_reminder(extra),), True)

    return StageResult(EXIT_OK, (f"KVM staging: disabled ({target_dir})",), False)


def session_reminder(
    env: Mapping[str, str],
    *,
    state_file: Path | None = None,
    images_root: Path | None = None,
    group: str | None = None,
    uid: int | None = None,
    gid: int | None = None,
) -> str:
    """SessionStart reminder checking BOTH the state file AND live os.lstat plus direct subdirs of images_root."""
    try:
        owner_uid, _ = current_user(uid)
        chosen_group = validate_posix_name(group or env.get(ENV_GROUP) or DEFAULT_GROUP, "group")
        group_gid = gid if gid is not None else resolve_group_gid(chosen_group)
        root = validate_images_root(images_root or env.get(ENV_IMAGES_ROOT) or DEFAULT_IMAGES_ROOT)
        sfile = (
            state_file
            if state_file is not None
            else (
                Path(_check_path_chars(env[ENV_STATE_FILE], ENV_STATE_FILE))
                if env.get(ENV_STATE_FILE)
                else default_state_file(env)
            )
        )
    except ConfigError as exc:
        return f"KVM staging: MISMATCH ({exc}) -- inspect 'safo kvm-stage status'."

    try:
        state = read_state(sfile)
    except ConfigError as exc:
        return f"KVM staging: MISMATCH ({exc}) -- inspect 'safo kvm-stage status'."

    checked_dirs: set[Path] = set()
    if state is not None:
        state_root = Path(state.images_root)
        state_dir = Path(state.directory)
        checked_dirs.add(state_dir)
        state_gid = gid if (gid is not None and state.group == chosen_group) else resolve_group_gid(state.group)
        live = inspect_live_dir(state_dir, state_root, owner_uid, state_gid)
        if state.enabled:
            if live.state == "enabled":
                return enabled_reminder(state.directory)
            return (
                f"KVM staging: MISMATCH ({state.directory}: state enabled, live {live.state}: {live.detail}) -- "
                "inspect 'safo kvm-stage status'."
            )
        if live.state == "enabled":
            return (
                f"KVM staging: ENABLED ({state.directory}) (state says disabled; live mismatch) -- "
                "run 'safo kvm-stage disable' when KVM testing is done."
            )
        if live.state in ("symlink", "not_dir", "mismatch"):
            return (
                f"KVM staging: MISMATCH ({state.directory}: live {live.state}: {live.detail}) -- "
                "inspect 'safo kvm-stage status'."
            )

    env_dir_raw = env.get(ENV_STAGE_DIR, "")
    if env_dir_raw:
        try:
            env_dir = validate_stage_dir(env_dir_raw, root)
        except ConfigError as exc:
            return f"KVM staging: MISMATCH ({exc}) -- inspect 'safo kvm-stage status'."
        if env_dir not in checked_dirs:
            checked_dirs.add(env_dir)
            live = inspect_live_dir(env_dir, root, owner_uid, group_gid)
            if live.state == "enabled":
                return enabled_reminder(str(env_dir))
            if live.state in ("symlink", "not_dir", "mismatch"):
                return (
                    f"KVM staging: MISMATCH ({env_dir}: live {live.state}: {live.detail}) -- "
                    "inspect 'safo kvm-stage status'."
                )

    default_dir = root / DEFAULT_STAGE_NAME
    if default_dir not in checked_dirs:
        checked_dirs.add(default_dir)
        live = inspect_live_dir(default_dir, root, owner_uid, group_gid)
        if live.state == "enabled":
            return enabled_reminder(str(default_dir))
        if live.state in ("symlink", "not_dir", "mismatch"):
            return (
                f"KVM staging: MISMATCH ({default_dir}: live {live.state}: {live.detail}) -- "
                "inspect 'safo kvm-stage status'."
            )

    scanned = scan_live_stage_dirs(root, owner_uid, group_gid)
    if scanned:
        return enabled_reminder(scanned)
    return ""
