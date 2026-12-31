# SPDX-License-Identifier: Apache-2.0
"""The trust policy for a local private file that carries a profile (spec section 7.2, rule 2).

A profile is text that ends up in files an agent obeys, so the file itself and every directory above it matter:
whoever can write to either can change what the profile says.

`trusted_regular_file(path)` walks the absolute path one component at a time from the root, each opened relative to the
directory above it without following a symlink, and judges everything on the open descriptors, not on the path:

- the file is a regular file (a FIFO is opened `O_NONBLOCK`, so it cannot hang us, and is then refused), owned by the
  effective user, and not writable by its group or by others;
- every directory above it is owned by the effective user or by root and is not writable by its group or by others,
  unless it is root-owned with the sticky bit (as `/tmp` is) or writable only by the owner through a private group.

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
    """Require the effective user's same-name primary group, with no other members."""
    try:
        uid = effective_uid()
        user = pwd.getpwuid(uid)
        if gid != os.getegid() or gid != user.pw_gid:
            return False
        group = grp.getgrgid(gid)
        if group.gr_name != user.pw_name or any(member != user.pw_name for member in group.gr_mem):
            return False
        return all(entry.pw_uid == uid for entry in pwd.getpwall() if entry.pw_gid == gid)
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


def trusted_directory(
    info: os.stat_result, *, allow_sticky_root: bool = True, allow_private_group: bool = True
) -> bool:
    """Judge one lstat or fstat result. Root sticky ancestors allow paths below /tmp."""
    if not stat.S_ISDIR(info.st_mode) or info.st_uid not in (effective_uid(), 0):
        return False
    if not info.st_mode & GROUP_OR_OTHER_WRITE:
        return True
    if allow_sticky_root and info.st_uid == 0 and info.st_mode & stat.S_ISVTX:
        return True
    return _private_group_dir(info, allow_private_group)


def trusted_directory_chain(path: Path, *, allow_sticky_root: bool = True) -> bool:
    """Check every component including the named directory without resolving links."""
    if ".." in path.parts:
        return False
    try:
        absolute = path.absolute()
        return all(
            trusted_directory(part.lstat(), allow_sticky_root=allow_sticky_root)
            for part in (*reversed(absolute.parents), absolute)
        )
    except (OSError, ValueError):
        return False


def _check_directory(fd: int, allow_private_group: bool = True) -> None:
    info = os.fstat(fd)
    if info.st_uid not in (effective_uid(), 0):
        raise ConfigError("a directory above the file is not owned by this user or root")
    if not trusted_directory(info, allow_private_group=allow_private_group):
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
    path: Path, allow_private_group: bool = True, *, allow_root: bool = False, allow_private_group_file: bool = False
) -> tuple[int, os.stat_result]:
    """A descriptor for the file, opened through checked directories, and the metadata it was judged on; the caller
    closes the descriptor."""
    if ".." in path.parts:
        raise ConfigError("a trusted file path cannot contain parent traversal")
    parts = path.absolute().parts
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


def trusted_regular_file(path: Path) -> None:
    """Raise ConfigError unless `path` passes the policy above; return None when it does."""
    fd, _ = _open_checked(path)
    os.close(fd)


def read_trusted_regular_file(path: Path, limit: int, *, allow_private_group: bool = True) -> bytes:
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
