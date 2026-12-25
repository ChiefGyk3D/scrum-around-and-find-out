# SPDX-License-Identifier: Apache-2.0
"""The trust policy for a local private file that carries a profile (spec section 7.2, rule 2).

This is not `guardlog.trusted_dir`. That function judges one directory, follows a symlink to it and never looks at the
file. A profile is text that ends up in files an agent obeys, so the file itself and every directory above it matter:
whoever can write to either can change what the profile says.

`trusted_regular_file(path)` walks the absolute path one component at a time from the root, each opened relative to the
directory above it without following a symlink, and judges everything on the open descriptors, not on the path:

- the file is a regular file (a FIFO is opened `O_NONBLOCK`, so it cannot hang us, and is then refused), owned by the
  effective user, and not writable by its group or by others;
- every directory above it is owned by the effective user or by root and is not writable by its group or by others,
  unless it is root-owned with the sticky bit (as `/tmp` is).

Every failure is a `ConfigError` that names the rule and never the path. A repository checkout does not go through this
policy: its files belong to the runner, and the control there is review (section 7.2, rule 1).
"""

from __future__ import annotations

import grp
import os
import pwd
import stat
import struct
from pathlib import Path
from typing import Any

from safo.errors import ConfigError

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
GROUP_OR_OTHER_WRITE = stat.S_IWGRP | stat.S_IWOTH
ELF_MAGIC = bytes([0x7F]) + b"ELF"
# Program header type for a dynamic loader.
PT_INTERP = 3
# Program header type for dynamic linking metadata.
PT_DYNAMIC = 2
# Bound the number of program headers parsed.
MAX_PROGRAM_HEADERS = 128
# Bound the size of each program header.
MAX_PROGRAM_HEADER_SIZE = 256
# Bound the region containing program headers.
MAX_ELF_HEADER_REGION = 1024 * 1024
SYSTEM_EXECUTABLE_DIRS = ("/usr/local/bin", "/usr/bin", "/bin")


class TooLargeError(ConfigError):
    """The file passes the policy but is larger than the caller's limit."""


class ReadFailedError(ConfigError):
    """The file passes the policy but reading it failed."""


def effective_uid() -> int:
    return os.geteuid()


def private_group(gid: int) -> bool:
    """True only when nobody but this user is in the group: no other listed member and no other account whose primary
    group it is. Any lookup error is "not private". The same rule as `safo local report` (modes/local_report.py)."""
    try:
        me = pwd.getpwuid(effective_uid()).pw_name
        if any(member != me for member in grp.getgrgid(gid).gr_mem):
            return False
        return all(entry.pw_uid == effective_uid() for entry in pwd.getpwall() if entry.pw_gid == gid)
    except (KeyError, OSError, ValueError):
        return False


def _private_group_dir(info: os.stat_result, allowed: bool) -> bool:
    """Allow group write only for the owner's sole-member effective group."""
    return (
        allowed
        and not info.st_mode & stat.S_IWOTH
        and info.st_uid == effective_uid()
        and info.st_gid == os.getegid()
        and private_group(info.st_gid)
    )


def _check_directory(fd: int, allow_private_group: bool = False) -> None:
    info = os.fstat(fd)
    if info.st_uid not in (effective_uid(), 0):
        raise ConfigError("a directory above the file is not owned by this user or root")
    sticky_root = bool(info.st_mode & stat.S_ISVTX) and info.st_uid == 0
    if info.st_mode & GROUP_OR_OTHER_WRITE and not sticky_root and not _private_group_dir(info, allow_private_group):
        raise ConfigError("a directory above the file is writable by its group or by others")


def _check_file(fd: int, *, allow_root: bool = False, allow_private_group_file: bool = False) -> os.stat_result:
    """Judge the open file and return the metadata that was judged: the 'before' of the read's snapshot."""
    info = os.fstat(fd)
    _judge(info, allow_root=allow_root, allow_private_group_file=allow_private_group_file)
    return info


def _judge(info: os.stat_result, *, allow_root: bool = False, allow_private_group_file: bool = False) -> None:
    """The file policy, judged on one set of descriptor metadata."""
    if not stat.S_ISREG(info.st_mode):
        raise ConfigError("the file is not a regular file")
    if info.st_uid != effective_uid() and not (allow_root and info.st_uid == 0):
        raise ConfigError("the file is not owned by this user")
    if info.st_mode & GROUP_OR_OTHER_WRITE and not _private_group_dir(info, allow_private_group_file):
        raise ConfigError("the file is writable by its group or by others")


def _snapshot(info: Any) -> tuple[int, ...]:
    """What must be identical before and after a read: the identity, size, mode, owner and both change times."""
    return (
        info.st_dev,
        info.st_ino,
        info.st_size,
        info.st_mode,
        info.st_uid,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _open_checked(
    path: Path, allow_private_group: bool = False, *, allow_root: bool = False, allow_private_group_file: bool = False
) -> tuple[int, os.stat_result]:
    """A descriptor for the file, opened through checked directories, and the metadata it was judged on; the caller
    closes the descriptor."""
    parts = Path(os.path.abspath(path)).parts
    dir_fd: int | None = None
    try:
        dir_fd = os.open(parts[0], _DIR_FLAGS)
        _check_directory(dir_fd, allow_private_group)
        for part in parts[1:-1]:
            nxt = os.open(part, _DIR_FLAGS, dir_fd=dir_fd)
            os.close(dir_fd)
            dir_fd = nxt
            _check_directory(dir_fd, allow_private_group)
        file_fd = os.open(parts[-1], _FILE_FLAGS, dir_fd=dir_fd)
    except OSError:
        raise ConfigError(
            "the file cannot be opened without following a symbolic link (a link, a missing path or no permission)"
        ) from None
    finally:
        if dir_fd is not None:
            os.close(dir_fd)
    try:
        if allow_root or allow_private_group_file:
            info = _check_file(file_fd, allow_root=allow_root, allow_private_group_file=allow_private_group_file)
        else:
            info = _check_file(file_fd)
    except BaseException:
        os.close(file_fd)
        raise
    return file_fd, info


def _owner_uid(info: os.stat_result) -> int:
    """Return the owner of a path component."""
    return info.st_uid


def _static_elf(fd: int, size: int) -> bool:
    """Check the ELF program headers using only the already-open descriptor."""
    try:
        ident = os.pread(fd, 16, 0)
        if len(ident) != 16 or ident[4] not in (1, 2) or ident[5] not in (1, 2):
            return False
        is64 = ident[4] == 2
        endian = "<" if ident[5] == 1 else ">"
        header_format = endian + ("HHIQQQIHHHHHH" if is64 else "HHIIIIIHHHHHH")
        header_size = struct.calcsize(header_format)
        header = os.pread(fd, header_size, 16)
        if len(header) != header_size:
            return False
        fields = struct.unpack(header_format, header)
        offset, entry_size, count = fields[4], fields[8], fields[9]
        minimum = 56 if is64 else 32
        end = offset + entry_size * count
        if not (1 <= count <= MAX_PROGRAM_HEADERS and minimum <= entry_size <= MAX_PROGRAM_HEADER_SIZE):
            return False
        if end > size or end > MAX_ELF_HEADER_REGION:
            return False
        for index in range(count):
            entry = os.pread(fd, entry_size, offset + index * entry_size)
            if len(entry) != entry_size or struct.unpack_from(endian + "I", entry)[0] in (PT_INTERP, PT_DYNAMIC):
                return False
        return True
    except OSError:
        return False


def _strict_executable_chain(path: Path) -> bool:
    """Require a root-owned executable and root-owned, non-writable directory chain."""
    parts = path.parts
    current = Path(parts[0])
    for part in parts[1:]:
        info = os.lstat(current)
        if not stat.S_ISDIR(info.st_mode) or _owner_uid(info) != 0 or info.st_mode & GROUP_OR_OTHER_WRITE:
            return False
        current /= part
    info = os.lstat(current)
    if not (
        stat.S_ISREG(info.st_mode)
        and _owner_uid(info) == 0
        and not info.st_mode & GROUP_OR_OTHER_WRITE
        and not info.st_mode & (stat.S_ISUID | stat.S_ISGID)
        and info.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    ):
        return False
    fd = os.open(current, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        opened = os.fstat(fd)
        return (
            (opened.st_dev, opened.st_ino) == (info.st_dev, info.st_ino)
            and os.read(fd, 4) == ELF_MAGIC
            and _static_elf(fd, opened.st_size)
        )
    finally:
        os.close(fd)


def trusted_executable(name: str) -> str | None:
    """Find an executable in fixed system directories with a root-controlled resolved path."""
    if not name or os.path.basename(name) != name or name in (".", ".."):
        return None
    for directory in SYSTEM_EXECUTABLE_DIRS:
        try:
            path = Path(directory, name).resolve(strict=True)
            if _strict_executable_chain(path):
                return str(path)
        except (OSError, RuntimeError):
            continue
    return None


def _root_owned_lexical_chain(path: Path, *, is_dir: bool = False) -> bool:
    """Require every directory or symlink component of a lexical path to be root-owned and non-writable."""
    parts = path.parts
    if not parts or parts[0] != os.sep or len(parts) < 2 or ".." in parts:
        return False
    current = Path(parts[0])
    for part in parts[1:]:
        info = os.lstat(current)
        if stat.S_ISDIR(info.st_mode):
            if _owner_uid(info) != 0 or info.st_mode & GROUP_OR_OTHER_WRITE:
                return False
        elif stat.S_ISLNK(info.st_mode):
            if _owner_uid(info) != 0:
                return False
        else:
            return False
        current /= part
    info = os.lstat(current)
    if stat.S_ISLNK(info.st_mode):
        return _owner_uid(info) == 0
    if is_dir:
        return stat.S_ISDIR(info.st_mode) and _owner_uid(info) == 0 and not info.st_mode & GROUP_OR_OTHER_WRITE
    return (
        stat.S_ISREG(info.st_mode)
        and _owner_uid(info) == 0
        and not info.st_mode & GROUP_OR_OTHER_WRITE
        and not info.st_mode & (stat.S_ISUID | stat.S_ISGID)
    )


def _open_trusted_system_dir(resolved: Path) -> int | None:
    """Open `resolved` descriptor-by-descriptor without following symlinks, requiring root-owned non-writable dirs."""
    parts = resolved.parts
    if not parts or parts[0] != os.sep or ".." in parts:
        return None
    dir_fd: int | None = None
    try:
        dir_fd = os.open(parts[0], _DIR_FLAGS)
        info = os.fstat(dir_fd)
        if not stat.S_ISDIR(info.st_mode) or _owner_uid(info) != 0 or info.st_mode & GROUP_OR_OTHER_WRITE:
            os.close(dir_fd)
            return None
        for part in parts[1:]:
            nxt = os.open(part, _DIR_FLAGS, dir_fd=dir_fd)
            os.close(dir_fd)
            dir_fd = nxt
            info = os.fstat(dir_fd)
            if not stat.S_ISDIR(info.st_mode) or _owner_uid(info) != 0 or info.st_mode & GROUP_OR_OTHER_WRITE:
                os.close(dir_fd)
                return None
        return dir_fd
    except OSError:
        if dir_fd is not None:
            os.close(dir_fd)
        return None


def _open_trusted_system_executable(resolved: Path) -> bool:
    """Verify a resolved system executable descriptor-by-descriptor without following symlinks."""
    parts = resolved.parts
    if not parts or parts[0] != os.sep or len(parts) < 2 or ".." in parts:
        return False
    if str(resolved.parent) not in SYSTEM_EXECUTABLE_DIRS:
        return False
    dir_fd = _open_trusted_system_dir(resolved.parent)
    if dir_fd is None:
        return False
    file_fd: int | None = None
    try:
        file_fd = os.open(parts[-1], _FILE_FLAGS, dir_fd=dir_fd)
        opened = os.fstat(file_fd)
        return bool(
            stat.S_ISREG(opened.st_mode)
            and _owner_uid(opened) == 0
            and not opened.st_mode & GROUP_OR_OTHER_WRITE
            and not opened.st_mode & (stat.S_ISUID | stat.S_ISGID)
            and opened.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        )
    except OSError:
        return False
    finally:
        if file_fd is not None:
            os.close(file_fd)
        os.close(dir_fd)


_GIT_SHADOW_NAMES = frozenset(
    {
        "git",
        "ssh",
        "ssh-keygen",
        "gpg",
        "gpg2",
        "cat",
        "false",
        "true",
        "less",
        "more",
        "vi",
        "vim",
        "nano",
        "ed",
        "sh",
        "bash",
        "dash",
        "env",
    }
)
MAX_PATH_DIR_ENTRIES = 10_000


def _is_trusted_system_dir(path: Path) -> bool:
    """True iff `path` is a root-owned non-writable directory resolving inside SYSTEM_EXECUTABLE_DIRS."""
    try:
        if not _root_owned_lexical_chain(path, is_dir=True):
            return False
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError):
        return False
    if str(resolved) not in SYSTEM_EXECUTABLE_DIRS:
        return False
    dir_fd = _open_trusted_system_dir(resolved)
    if dir_fd is None:
        return False
    os.close(dir_fd)
    return True


def path_all_trusted_dirs(path_env: str | None) -> bool:
    """True iff `path_env` is non-empty and every entry is a root-owned non-writable system executable directory."""
    if not path_env:
        return False
    entries = path_env.split(os.pathsep)
    if any(not entry or not os.path.isabs(entry) or ".." in Path(entry).parts for entry in entries):
        return False
    return all(_is_trusted_system_dir(Path(entry)) for entry in entries)


def no_untrusted_git_helpers_on_path(path_env: str | None) -> bool:
    """Scan every non-system directory on `path_env` and fail closed if any entry could shadow `git`, any `git-*`
    helper, or a default pager/editor/shell/companion binary (`ssh`, `ssh-keygen`, `gpg`, `gpg2`, `cat`, `false`,
    `true`, `less`, `more`, `vi`, `vim`, `nano`, `ed`, `sh`, `bash`, `dash`, `env`)."""
    if not path_env:
        return False
    entries = path_env.split(os.pathsep)
    if any(not entry or not os.path.isabs(entry) or ".." in Path(entry).parts for entry in entries):
        return False
    for entry in entries:
        path = Path(entry)
        if _is_trusted_system_dir(path):
            continue
        try:
            with os.scandir(path) as listing:
                for count, item in enumerate(listing, start=1):
                    if count > MAX_PATH_DIR_ENTRIES:
                        return False
                    name = item.name
                    if name in _GIT_SHADOW_NAMES or name.startswith("git-"):
                        return False
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError:
            return False
    return True


def _find_on_path(name: str, path_env: str | None) -> tuple[bool, Path | None]:
    """Walk validated absolute PATH entries for `name`.

    Returns `(True, path)` on the first non-directory match, `(True, None)` when absent across every entry, or
    `(False, None)` on an invalid name, missing/invalid PATH, or unexpected OSError."""
    if not name or os.path.basename(name) != name or name in (".", "..") or not path_env:
        return False, None
    entries = path_env.split(os.pathsep)
    if any(not entry or not os.path.isabs(entry) or ".." in Path(entry).parts for entry in entries):
        return False, None
    for entry in entries:
        candidate = Path(entry) / name
        try:
            info = os.lstat(candidate)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError:
            return False, None
        if stat.S_ISDIR(info.st_mode):
            continue
        return True, candidate
    return True, None


def trusted_system_executable_path(raw_path: str | Path) -> str | None:
    """Verify an explicit absolute path is a root-owned system executable with root-owned, non-writable ancestors."""
    path = Path(raw_path)
    if not path.is_absolute() or ".." in path.parts:
        return None
    try:
        if not _root_owned_lexical_chain(path):
            return None
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    return str(resolved) if _open_trusted_system_executable(resolved) else None


def trusted_path_executable(name: str, path_env: str | None) -> str | None:
    """Resolve `name` on `path_env` and accept it only when both the PATH entry and resolved target are root-owned
    system executables with root-owned, non-writable ancestors."""
    ok, found = _find_on_path(name, path_env)
    if not ok or found is None:
        return None
    return trusted_system_executable_path(found)


def trusted_regular_file(path: Path) -> None:
    """Raise ConfigError unless `path` passes the policy above; return None when it does."""
    fd, _ = _open_checked(path)
    os.close(fd)


def read_trusted_regular_file(path: Path, limit: int, *, allow_private_group: bool = False) -> bytes:
    """The bytes of a file that passes the policy, judged on the descriptor that is read; at most `limit` bytes.

    `allow_private_group` lets a directory above the file be group-writable when it is this user's, its group is the
    user's own and nobody else is in it (a home with a private group, `~/.cache` mode 0775). Other-writable
    directories, a shared group and a group-writable file stay refused."""
    fd, before = _open_checked(path, allow_private_group)  # `before` is what the checks were made on
    try:
        if before.st_size > limit:
            raise TooLargeError(f"the file is larger than {limit} bytes")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65_536, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                break
        after = os.fstat(fd)
    except OSError:
        raise ReadFailedError("the file cannot be read") from None
    finally:
        os.close(fd)
    if total > limit:
        raise TooLargeError(f"the file is larger than {limit} bytes")
    if _snapshot(before) != _snapshot(after) or total != before.st_size:
        raise ConfigError("the file changed while it was being read")
    return b"".join(chunks)
