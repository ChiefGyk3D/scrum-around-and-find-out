# SPDX-License-Identifier: Apache-2.0
"""System policy precedence, trust checks and diagnostics (#1150)."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from safo import system_policy as policy

NAME = "rules.json"


@pytest.fixture
def roots(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    system = tmp_path / "system"
    user = Path.home() / ".config" / "safo"
    system.mkdir(mode=0o755)
    user.mkdir(parents=True, mode=0o700)
    (user / NAME).write_bytes(b"user")
    monkeypatch.setattr(policy, "SYSTEM_DIR", system)
    monkeypatch.setattr(policy, "_owner_uid", lambda info: 0)

    # Some user namespaces expose root as uid 65534. Preserve all other directory checks.
    mapped = {(info.st_dev, info.st_ino) for parent in tmp_path.parents if (info := parent.stat()).st_uid == 65534}
    real_fstat = os.fstat

    def namespace_fstat(fd: int) -> os.stat_result:
        info = real_fstat(fd)
        if (info.st_dev, info.st_ino) in mapped:
            fields = list(info)
            fields[stat.ST_UID] = 0
            return os.stat_result(fields)
        return info

    monkeypatch.setattr(os, "fstat", namespace_fstat)
    return system, user


@pytest.mark.parametrize(
    "name", ["", ".", "..", ".hidden", "-bad", "_bad", "a..b", "a/b", "/a", "a\\b", "a\0b", "a b", "a\n", "ü", "a" * 65]
)
def test_invalid_name(roots: tuple[Path, Path], name: str) -> None:
    system, user = roots
    with pytest.raises(policy.SystemPolicyError):
        policy.resolve_policy_file(name, user_dir=user, system_dir=system)
    with pytest.raises(policy.SystemPolicyError):
        policy.read_policy_bytes(name, user_dir=user, system_dir=system)


@pytest.mark.parametrize("name", [NAME, "1a_A-b.z", "x" * 64])
def test_system_wins(roots: tuple[Path, Path], name: str) -> None:
    system, user = roots
    (user / name).write_bytes(b"user")
    path = system / name
    path.write_bytes(b"system")
    path.chmod(0o644)
    source = policy.resolve_policy_file(name, user_dir=user, system_dir=system)
    assert source == policy.PolicySource(path=path, scope="system", read_only=True, uid=0, mode=0o644)
    assert policy.read_policy_bytes(name, user_dir=user, system_dir=system, limit=6) == (source, b"system")
    audit = policy.audit_system_dir(system)
    assert audit["status"] == "trusted"
    assert audit["files"] == [name]


def test_read_policy_json(roots: tuple[Path, Path]) -> None:
    system, user = roots
    (system / NAME).write_bytes(b'{"rules":[true,1.5]}')
    source, data = policy.read_policy_json(NAME, user_dir=user, system_dir=system)
    assert source.scope == "system"
    assert data == {"rules": [True, 1.5]}


@pytest.mark.parametrize(
    "raw",
    [
        b'{"key":1,"key":2}',
        b'{"value":NaN}',
        b'{"value":Infinity}',
        b'{"value":-Infinity}',
        b'{"values":[1e999]}',
        b"[]",
        b"null",
        b'{"key":',
        b'{"key":"\xff"}',
    ],
)
def test_invalid_policy_json_blocks_fallback(roots: tuple[Path, Path], raw: bytes) -> None:
    system, user = roots
    (user / NAME).write_bytes(b"{}")
    (system / NAME).write_bytes(raw)
    with pytest.raises(policy.SystemPolicyError, match=r"^invalid policy JSON$"):
        policy.read_policy_json(NAME, user_dir=user, system_dir=system)


def test_policy_json_size_limit(roots: tuple[Path, Path]) -> None:
    system, user = roots
    (user / NAME).write_bytes(b"{}".ljust(policy.MAX_POLICY_BYTES + 1))
    with pytest.raises(policy.SystemPolicyError, match="size limit"):
        policy.read_policy_json(NAME, user_dir=user, system_dir=system)


@pytest.mark.parametrize("missing_dir", [False, True])
def test_fallback_only_when_absent(roots: tuple[Path, Path], missing_dir: bool) -> None:
    system, user = roots
    if missing_dir:
        system.rmdir()
        assert policy.audit_system_dir(system)["status"] == "absent"
    else:
        (system / "other.json").write_bytes(b"other")
    source = policy.resolve_policy_file(NAME, user_dir=user, system_dir=system)
    assert source is not None
    assert source.uid == os.geteuid()
    assert source.path == user / NAME and source.scope == "user" and not source.read_only
    assert policy.read_policy_bytes(NAME, user_dir=user, system_dir=system) == (source, b"user")
    (user / NAME).unlink()
    assert policy.resolve_policy_file(NAME, user_dir=user, system_dir=system) is None
    with pytest.raises(policy.SystemPolicyError):
        policy.read_policy_bytes(NAME, user_dir=user, system_dir=system)


@pytest.mark.parametrize("problem", ["symlink", "world"])
def test_unsafe_sibling_blocks_fallback(roots: tuple[Path, Path], problem: str) -> None:
    system, user = roots
    sibling = system / "other.json"
    if problem == "symlink":
        sibling.symlink_to(user / NAME)
    else:
        sibling.touch()
        sibling.chmod(0o646)
    assert_refused(system, user)


@pytest.mark.parametrize("before_listing", [True, False])
def test_system_policy_appears_during_audit(
    roots: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch, before_listing: bool
) -> None:
    system, user = roots
    real_listdir = os.listdir

    def racing_listdir(parent: int) -> list[str]:
        if before_listing:
            (system / NAME).touch()
        names = real_listdir(parent)
        if not before_listing:
            (system / NAME).touch()
        return names

    with monkeypatch.context() as patch:
        patch.setattr(os, "listdir", racing_listdir)
        with pytest.raises(policy.SystemPolicyError, match="appeared"):
            policy.resolve_policy_file(NAME, user_dir=user, system_dir=system)


def test_hardlinked_user_policy_refused(roots: tuple[Path, Path]) -> None:
    system, user = roots
    (user / "alias").hardlink_to(user / NAME)
    with pytest.raises(policy.SystemPolicyError, match="user policy must have exactly one link"):
        policy.resolve_policy_file(NAME, user_dir=user, system_dir=system)
    with pytest.raises(policy.SystemPolicyError):
        policy.read_policy_bytes(NAME, user_dir=user, system_dir=system)


def test_user_file_translates_config_error(roots: tuple[Path, Path]) -> None:
    _, user = roots
    (user / NAME).chmod(0o660)
    parent = os.open(user, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(policy.SystemPolicyError, match="writable"), policy._file(parent, NAME, "user"):
            pass
    finally:
        os.close(parent)


def test_cli_unsafe_user_policy(roots: tuple[Path, Path], capsys: pytest.CaptureFixture[str]) -> None:
    _, user = roots
    (user / NAME).chmod(0o660)
    assert policy.run_cli(["resolve", NAME, "--json"]) == 2
    output = capsys.readouterr()
    report = json.loads(output.out)
    assert report["status"] == "unsafe"
    assert "writable" in report["reason"]
    assert not output.err


@pytest.mark.parametrize("directory", [True, False])
def test_unsafe_user_fallback(roots: tuple[Path, Path], directory: bool) -> None:
    system, user = roots
    target = user if directory else user / NAME
    target.chmod(0o777 if directory else 0o666)
    with pytest.raises(policy.SystemPolicyError):
        policy.resolve_policy_file(NAME, user_dir=user, system_dir=system)
    with pytest.raises(policy.SystemPolicyError):
        policy.read_policy_bytes(NAME, user_dir=user, system_dir=system)


def assert_refused(system: Path, user: Path) -> None:
    with pytest.raises(policy.SystemPolicyError):
        policy.resolve_policy_file(NAME, user_dir=user, system_dir=system)
    with pytest.raises(policy.SystemPolicyError):
        policy.read_policy_bytes(NAME, user_dir=user, system_dir=system)
    audit = policy.audit_system_dir(system)
    assert audit["status"] == "unsafe"
    assert audit["reason"]


@pytest.mark.parametrize("directory", [False, True])
@pytest.mark.parametrize("problem", ["group", "world", "owner", "symlink", "dangling"])
def test_unsafe_system_never_falls_back(
    roots: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch, directory: bool, problem: str
) -> None:
    system, user = roots
    path = system / NAME
    path.write_bytes(b"system")
    target = system if directory else path
    if problem == "owner":
        inode = target.stat().st_ino
        monkeypatch.setattr(policy, "_owner_uid", lambda info: 1234 if info.st_ino == inode else 0)
    elif problem in {"symlink", "dangling"}:
        moved = target.rename(system.parent / "moved")
        target.symlink_to(moved if problem == "symlink" else system.parent / "absent", target_is_directory=directory)
    else:
        target.chmod((0o755 if directory else 0o644) | (0o020 if problem == "group" else 0o002))
    assert_refused(system, user)


def test_sticky_target_policy_directory_refused(roots: tuple[Path, Path]) -> None:
    system, user = roots
    system.chmod(0o1777)
    (system / NAME).write_bytes(b"system")
    assert_refused(system, user)


@pytest.mark.parametrize("kind", ["hardlink", "directory"])
def test_requires_single_link_regular_file(roots: tuple[Path, Path], kind: str) -> None:
    system, user = roots
    path = system / NAME
    if kind == "hardlink":
        path.hardlink_to(user / NAME)
    else:
        path.mkdir()
    assert_refused(system, user)


def test_oversized_read_never_falls_back(roots: tuple[Path, Path]) -> None:
    system, user = roots
    (system / NAME).write_bytes(b"x" * 65537)
    with pytest.raises(policy.SystemPolicyError):
        policy.read_policy_bytes(NAME, user_dir=user, system_dir=system)


def test_changed_during_read(roots: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch) -> None:
    system, user = roots
    path = system / NAME
    path.write_bytes(b"system")
    real_read = os.read
    changed = False

    def read_then_change(fd: int, size: int) -> bytes:
        nonlocal changed
        data = real_read(fd, size)
        if not changed and data:
            changed = True
            path.chmod(0o400)
        return data

    monkeypatch.setattr(os, "read", read_then_change)
    with pytest.raises(policy.SystemPolicyError):
        policy.read_policy_bytes(NAME, user_dir=user, system_dir=system)
    assert changed


def test_cli_json(roots: tuple[Path, Path], capsys: pytest.CaptureFixture[str]) -> None:
    system, _ = roots
    system.rmdir()
    assert policy.run_cli(["status", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "absent"
    assert policy.run_cli(["resolve", NAME, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["scope"] == "user"
    system.mkdir()
    path = system / NAME
    path.write_bytes(b"private contents")
    assert policy.run_cli(["resolve", NAME, "--json"]) == 0
    output = capsys.readouterr()
    assert json.loads(output.out)["scope"] == "system"
    assert "private contents" not in output.out + output.err
    path.chmod(0o666)
    assert policy.run_cli(["status", "--json"]) == 2
    assert json.loads(capsys.readouterr().out)["status"] == "unsafe"
    assert policy.run_cli(["resolve", NAME]) == 2
    output = capsys.readouterr()
    assert output.out or output.err
    assert "private contents" not in output.out + output.err


def test_audit_lists_only_verified_names(roots: tuple[Path, Path]) -> None:
    system, _ = roots
    (system / "bad\nname").touch()
    (system / NAME).touch()
    report = policy.audit_system_dir(system)
    assert report["status"] == "unsafe"
    assert report["files"] == [NAME]
    assert "bad" not in str(report["reason"])
    assert len(str(report["reason"]).splitlines()) == 1


def test_parent_is_checked_before_absent_child(roots: tuple[Path, Path]) -> None:
    system, user = roots
    system.chmod(0o775)
    assert_refused(system / "absent", user)


def test_cli_missing(roots: tuple[Path, Path], capsys: pytest.CaptureFixture[str]) -> None:
    assert policy.run_cli(["status"]) == 0
    assert "trusted" in capsys.readouterr().out
    assert policy.run_cli(["resolve", "absent"]) == 0
    assert capsys.readouterr().out.strip() == "missing"
