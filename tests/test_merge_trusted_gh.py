# SPDX-License-Identifier: Apache-2.0
"""The merge credential is only given to a trusted system executable."""

import os
import stat
import struct
from pathlib import Path
from unittest.mock import patch

import pytest

from safo import credentials, trust


def elf_fixture(bits: int = 64, endian: str = "<", types: tuple[int, ...] = (1,)) -> bytes:
    is64 = bits == 64
    ident = trust.ELF_MAGIC + bytes((2 if is64 else 1, 1 if endian == "<" else 2, 1)) + bytes(9)
    header_format = endian + ("HHIQQQIHHHHHH" if is64 else "HHIIIIIHHHHHH")
    header_size, entry_size = (64, 56) if is64 else (52, 32)
    header = struct.pack(
        header_format, 2, 62 if is64 else 3, 1, 0, header_size, 0, 0, header_size, entry_size, len(types), 0, 0, 0
    )
    return ident + header + b"".join(struct.pack(endian + "I", kind) + bytes(entry_size - 4) for kind in types)


def executable(directory: Path, mode: int = 0o755) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "gh"
    path.write_bytes(elf_fixture())
    path.chmod(mode)
    return path


def root_chain(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(trust, "_owner_uid", lambda info: 0, raising=False)
    # The sandbox's /tmp may be writable; simulate safe ancestors outside the fixture.
    original = os.lstat

    def safe_ancestors(path: str | Path) -> os.stat_result:
        info = original(path)
        if str(path) == "/tmp":
            values = list(info)
            values[0] = stat.S_IFDIR | 0o755
            return os.stat_result(values)
        return info

    monkeypatch.setattr(trust.os, "lstat", safe_ancestors)


def test_user_owned_executable_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    candidate = executable(tmp_path / "system")
    monkeypatch.setattr(trust, "SYSTEM_EXECUTABLE_DIRS", (str(candidate.parent),))
    assert trust.trusted_executable("gh") is None


def test_ignores_caller_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    attacker = executable(tmp_path / "attacker")
    good = executable(tmp_path / "system")
    root_chain(monkeypatch)
    monkeypatch.setenv("PATH", str(attacker.parent))
    monkeypatch.setattr(trust, "SYSTEM_EXECUTABLE_DIRS", (str(good.parent),))
    assert trust.trusted_executable("gh") == str(good)


@pytest.mark.parametrize("part", ["file", "parent", "ancestor"])
def test_non_root_at_each_depth_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, part: str) -> None:
    candidate = executable(tmp_path / "ancestor" / "parent")
    root_chain(monkeypatch)
    target = {"file": candidate, "parent": candidate.parent, "ancestor": candidate.parent.parent}[part]
    target_ino = target.lstat().st_ino
    monkeypatch.setattr(trust, "_owner_uid", lambda info: 12345 if info.st_ino == target_ino else 0, raising=False)
    monkeypatch.setattr(trust, "SYSTEM_EXECUTABLE_DIRS", (str(candidate.parent),))
    assert trust.trusted_executable("gh") is None


@pytest.mark.parametrize(
    "part,mode", [("file", 0o775), ("file", 0o757), ("parent", 0o775), ("parent", 0o757), ("parent", 0o1777)]
)
def test_writable_components_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, part: str, mode: int) -> None:
    candidate = executable(tmp_path / "system")
    (candidate if part == "file" else candidate.parent).chmod(mode)
    root_chain(monkeypatch)
    monkeypatch.setattr(trust, "SYSTEM_EXECUTABLE_DIRS", (str(candidate.parent),))
    assert trust.trusted_executable("gh") is None


@pytest.mark.parametrize("mode,owner", [(0o1777, 0), (0o755, 12345)])
def test_symlink_into_unsafe_directory_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: int, owner: int
) -> None:
    target = executable(tmp_path / "unsafe")
    target.parent.chmod(mode)
    system = tmp_path / "system"
    system.mkdir()
    (system / "gh").symlink_to(target)
    root_chain(monkeypatch)
    unsafe_ino = target.parent.lstat().st_ino
    monkeypatch.setattr(trust, "_owner_uid", lambda info: owner if info.st_ino == unsafe_ino else 0, raising=False)
    monkeypatch.setattr(trust, "SYSTEM_EXECUTABLE_DIRS", (str(system),))
    assert trust.trusted_executable("gh") is None


def test_resolved_path_component_symlink_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    candidate = executable(tmp_path / "system")
    root_chain(monkeypatch)
    original = os.lstat

    def replaced_component(path: str | Path) -> os.stat_result:
        info = original(path)
        if Path(path) == candidate.parent:
            values = list(info)
            values[0] = stat.S_IFLNK | 0o777
            return os.stat_result(values)
        return info

    monkeypatch.setattr(trust.os, "lstat", replaced_component)
    monkeypatch.setattr(trust, "SYSTEM_EXECUTABLE_DIRS", (str(candidate.parent),))
    assert trust.trusted_executable("gh") is None


def test_does_not_use_os_access(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    candidate = executable(tmp_path / "system")
    root_chain(monkeypatch)
    monkeypatch.setattr(trust, "SYSTEM_EXECUTABLE_DIRS", (str(candidate.parent),))
    monkeypatch.setattr(trust.os, "access", lambda *args: pytest.fail("os.access called"))
    assert trust.trusted_executable("gh") == str(candidate)


def test_explicit_gh_never_searches_path(tmp_path: Path) -> None:
    gh = executable(tmp_path / "system")
    with patch.object(credentials, "find_gh", side_effect=AssertionError("PATH searched")):
        assert credentials.from_gh({"PATH": "/hostile"}, executable=str(gh)) is None


@pytest.mark.parametrize("content", [b"#!/bin/sh\nexit 0\n", b"", b"ELF"])
def test_non_elf_executable_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: bytes) -> None:
    candidate = executable(tmp_path / "system")
    candidate.write_bytes(content)
    root_chain(monkeypatch)
    monkeypatch.setattr(trust, "SYSTEM_EXECUTABLE_DIRS", (str(candidate.parent),))
    assert trust.trusted_executable("gh") is None


def test_elf_executable_accepted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    candidate = executable(tmp_path / "system")
    root_chain(monkeypatch)
    monkeypatch.setattr(trust, "SYSTEM_EXECUTABLE_DIRS", (str(candidate.parent),))
    assert trust.trusted_executable("gh") == str(candidate)


@pytest.mark.parametrize("mode", [0o4755, 0o2755])
def test_privileged_executable_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: int) -> None:
    candidate = executable(tmp_path / "system", mode)
    root_chain(monkeypatch)
    monkeypatch.setattr(trust, "SYSTEM_EXECUTABLE_DIRS", (str(candidate.parent),))
    assert trust.trusted_executable("gh") is None


def test_opened_inode_must_match_walk(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    candidate = executable(tmp_path / "system")
    substitute = tmp_path / "substitute"
    substitute.write_bytes(elf_fixture())
    root_chain(monkeypatch)
    monkeypatch.setattr(trust, "SYSTEM_EXECUTABLE_DIRS", (str(candidate.parent),))
    original_open = os.open

    def swapped_open(path: str | Path, flags: int) -> int:
        if Path(path) == candidate:
            return original_open(substitute, flags)
        return original_open(path, flags)

    monkeypatch.setattr(trust.os, "open", swapped_open)
    assert trust.trusted_executable("gh") is None


@pytest.mark.parametrize(
    "content,accepted",
    [
        (elf_fixture(), True),
        (elf_fixture(types=(1, 3)), False),
        (elf_fixture(types=(1, 2)), False),
        (elf_fixture(bits=32), True),
        (elf_fixture(bits=32, endian=">", types=(1, 3)), False),
        (elf_fixture()[:4] + b"\x03" + elf_fixture()[5:], False),
        (elf_fixture()[:5] + b"\x03" + elf_fixture()[6:], False),
        (elf_fixture()[:56] + struct.pack("<H", 0) + elf_fixture()[58:], False),
        (elf_fixture()[:56] + struct.pack("<H", 129) + elf_fixture()[58:], False),
        (elf_fixture()[:54] + struct.pack("<H", 8) + elf_fixture()[56:], False),
        (elf_fixture()[:32] + struct.pack("<Q", 4096) + elf_fixture()[40:], False),
        (elf_fixture()[:40], False),
        (trust.ELF_MAGIC, False),
    ],
)
def test_static_elf_headers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: bytes, accepted: bool) -> None:
    candidate = executable(tmp_path / "system")
    candidate.write_bytes(content)
    root_chain(monkeypatch)
    monkeypatch.setattr(trust, "SYSTEM_EXECUTABLE_DIRS", (str(candidate.parent),))
    assert (trust.trusted_executable("gh") == str(candidate)) is accepted


def test_elf_read_error_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    candidate = executable(tmp_path / "system")
    root_chain(monkeypatch)
    monkeypatch.setattr(trust, "SYSTEM_EXECUTABLE_DIRS", (str(candidate.parent),))
    monkeypatch.setattr(trust.os, "pread", lambda *args: (_ for _ in ()).throw(OSError("read failed")))
    assert trust.trusted_executable("gh") is None
