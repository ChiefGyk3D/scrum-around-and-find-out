# SPDX-License-Identifier: Apache-2.0
"""#1335: codexrun Antigravity bwrap 0777 read-only stub handling and owner-locked /tmp/claude-<uid> --attach."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from codexrundata import PROMPT_CANARY, World, make_world
from safo import codexrun, trust

AGY_UUID = "3184cfc8-4bb9-4026-9f35-a736702810d7"


@pytest.fixture(autouse=True)
def _no_dispatch_gate(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(codexrun, "require_dispatch_ok", lambda prompt, cls, home: None)


@pytest.fixture
def world(tmp_path: Path) -> World:
    return make_world(tmp_path)


def fake_confinement(world: World) -> None:
    fake = world.bin / "fake-bwrap"
    fake.write_text('#!/bin/sh\nwhile [ "$1" != "--" ]; do shift; done\nshift\nexec "$@"\n')
    fake.chmod(0o755)
    world.configure(confinement="bwrap", bwrap=str(fake))


def go(w: World, cls: str, *extra: str, prompt: Path | None = None) -> int:
    argv = ["--class", cls, "--prompt-file", str(prompt or w.prompt)]
    if cls in ("implementer", "review"):
        argv += ["--worktree", str(w.worktree)]
    return codexrun.main([*argv, *extra], env=w.env, home=str(w.home))


def refused(world: World, code: int) -> None:
    assert code == 2
    assert world.calls() == []
    assert world.ledger() == []


def make_agy_scratch(world: World, uuid: str = AGY_UUID) -> Path:
    scratch = world.home / ".gemini" / "antigravity-cli" / "brain" / uuid / "scratch"
    scratch.mkdir(parents=True, exist_ok=True)
    return scratch


def make_claude_scratch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: int = 0o700) -> Path:
    parent = tmp_path / "claude-tmp"
    parent.mkdir(mode=0o755)
    monkeypatch.setattr(codexrun, "CLAUDE_SCRATCH_PARENT", str(parent))
    root = parent / f"claude-{os.geteuid()}"
    root.mkdir(mode=mode)
    root.chmod(mode)
    return root


def _stub_sandbox_mount(
    monkeypatch: pytest.MonkeyPatch,
    target_dir: Path,
    *,
    st_rdonly: bool = True,
    uid_count: int = 1,
    mount_opts: str = "ro,relatime",
    fstype: str = "tmpfs",
    dev_override: str | None = None,
) -> None:
    target_st = target_dir.stat()
    dev_id = dev_override or f"{os.major(target_st.st_dev)}:{os.minor(target_st.st_dev)}"
    real_fstatvfs = os.fstatvfs

    def fake_fstatvfs(fd: int) -> Any:
        st = os.fstat(fd)
        res = real_fstatvfs(fd)
        if (st.st_dev, st.st_ino) == (target_st.st_dev, target_st.st_ino):
            flag = (res.f_flag | os.ST_RDONLY) if st_rdonly else (res.f_flag & ~os.ST_RDONLY)
            return SimpleNamespace(f_flag=flag)
        return res

    uid_map = f"      {os.geteuid()}       {os.geteuid()}          {uid_count}\n"
    mountinfo = (
        f"2096 1936 {dev_id} /setup/deny3 {target_dir} {mount_opts} "
        f"- {fstype}  rw,uid={os.geteuid()},gid={os.getegid()}\n"
    )

    def fake_read_proc(path: str, limit: int) -> str | None:
        if path == codexrun._PROC_UID_MAP:
            return uid_map
        if path == codexrun._PROC_MOUNTINFO:
            return mountinfo
        return None

    monkeypatch.setattr(os, "fstatvfs", fake_fstatvfs)
    monkeypatch.setattr(codexrun, "_read_proc_text", fake_read_proc)


# -- 1. Part 2a: Antigravity bwrap read-only 0777 stub directory ------------------------------------------------------


def test_antigravity_cli_0777_readonly_sandbox_tmpfs_stub_accepted(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_confinement(world)
    scratch = make_agy_scratch(world)
    agy_cli = world.home / ".gemini" / "antigravity-cli"
    agy_cli.chmod(0o777)
    prompt_file = scratch / "prompt.md"
    prompt_file.write_text(f"Review scratch prompt. {PROMPT_CANARY}\n")
    prompt_file.chmod(0o600)
    attach_file = scratch / "diff.patch"
    attach_file.write_text("--- a/f.sh\n+++ b/f.sh\n@@ -1 +1 @@\n-a\n+b\n")
    attach_file.chmod(0o600)

    # Without read-only tmpfs sandbox proof, 0777 MUST be refused.
    refused(world, go(world, "review", prompt=prompt_file))
    refused(world, go(world, "security", "--attach", str(attach_file), prompt=prompt_file))

    # With kernel proof of single-UID read-only tmpfs stub on ~/.gemini/antigravity-cli, both prompt and attach pass.
    _stub_sandbox_mount(monkeypatch, agy_cli)
    assert go(world, "review", prompt=prompt_file) == 0
    assert go(world, "security", "--attach", str(attach_file), prompt=prompt_file) == 0


@pytest.mark.parametrize(
    ("case", "kwargs"),
    [
        ("writable-mount", {"st_rdonly": False}),
        ("multi-uid-host", {"uid_count": 4294967295}),
        ("non-tmpfs-btrfs", {"fstype": "btrfs"}),
        ("rw-mount-option", {"mount_opts": "rw,relatime"}),
        ("mismatched-dev", {"dev_override": "0:999"}),
    ],
)
def test_antigravity_cli_0777_refused_when_sandbox_stub_invariants_fail(
    world: World, monkeypatch: pytest.MonkeyPatch, case: str, kwargs: dict[str, Any]
) -> None:
    fake_confinement(world)
    scratch = make_agy_scratch(world)
    agy_cli = world.home / ".gemini" / "antigravity-cli"
    agy_cli.chmod(0o777)
    prompt_file = scratch / "prompt.md"
    prompt_file.write_text("Review.\n")
    prompt_file.chmod(0o600)
    _stub_sandbox_mount(monkeypatch, agy_cli, **kwargs)
    refused(world, go(world, "review", prompt=prompt_file))


@pytest.mark.parametrize("bad_dir", ["scratch", "uuid", "brain", "gemini"])
def test_other_antigravity_dirs_0777_refused_even_if_readonly_tmpfs(
    world: World, monkeypatch: pytest.MonkeyPatch, bad_dir: str
) -> None:
    scratch = make_agy_scratch(world)
    prompt_file = scratch / "prompt.md"
    prompt_file.write_text("Review.\n")
    prompt_file.chmod(0o600)
    targets = {
        "scratch": scratch,
        "uuid": scratch.parent,
        "brain": scratch.parent.parent,
        "gemini": world.home / ".gemini",
    }
    target = targets[bad_dir]
    target.chmod(0o777)
    _stub_sandbox_mount(monkeypatch, target)
    refused(world, go(world, "review", prompt=prompt_file))


def test_antigravity_cli_0777_root_owned_refused_even_if_readonly_tmpfs(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    scratch = make_agy_scratch(world)
    agy_cli = world.home / ".gemini" / "antigravity-cli"
    agy_cli.chmod(0o777)
    prompt_file = scratch / "prompt.md"
    prompt_file.write_text("Review.\n")
    prompt_file.chmod(0o600)
    _stub_sandbox_mount(monkeypatch, agy_cli)
    real_fstat = os.fstat
    agy_ino = agy_cli.stat().st_ino

    def root_fstat(fd: int) -> os.stat_result:
        st = real_fstat(fd)
        if st.st_ino == agy_ino:
            return os.stat_result(
                (st.st_mode, st.st_ino, st.st_dev, st.st_nlink, 0, 0, st.st_size, st.st_atime, st.st_mtime, st.st_ctime)
            )
        return st

    monkeypatch.setattr(os, "fstat", root_fstat)
    refused(world, go(world, "review", prompt=prompt_file))


# -- 2. Part 2b: owner-locked /tmp/claude-<uid>/... --attach ----------------------------------------------------------


@pytest.mark.parametrize("rel", ["agents/worker-1/diff.patch", "review.diff", "sub/context.py", "notes.md"])
def test_claude_scratch_attach_accepted(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rel: str
) -> None:
    fake_confinement(world)
    monkeypatch.setattr("safo.codexrun.secrets.token_hex", lambda n: "c" * (2 * n))
    claude_root = make_claude_scratch(tmp_path, monkeypatch, mode=0o700)
    target = claude_root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    body = "--- a/bin/x.sh\n+++ b/bin/x.sh\n@@ -1 +1 @@\n-old\n+new\n"
    target.write_text(body)
    target.chmod(0o600)

    resolved, display = codexrun._attachment_path(str(target), str(world.home))
    assert resolved == target
    assert display == f"claude-{os.geteuid()}/{rel}"
    assert go(world, "security", "--attach", str(target)) == 0
    call = world.calls()[-1]
    start, end = codexrun._attach_frame("c" * 24, display, body.encode())
    expected_stdin = world.prompt.read_text() + start.decode() + body + end.decode()
    assert call["stdin"] == expected_stdin
    row = world.ledger()[-1]
    assert row["prompt_bytes"] == len(expected_stdin.encode())
    assert row["prompt_sha256"] == hashlib.sha256(expected_stdin.encode()).hexdigest()


def test_claude_scratch_attach_private_group_file_accepted(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_confinement(world)
    monkeypatch.setattr(trust, "private_group", lambda gid: True)
    claude_root = make_claude_scratch(tmp_path, monkeypatch, mode=0o700)
    target = claude_root / "agents" / "diff.patch"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("diff --git a/a b/a\n")
    target.chmod(0o664)
    assert go(world, "security", "--attach", str(target)) == 0


@pytest.mark.parametrize("bad_mode", [0o755, 0o750, 0o770, 0o775, 0o777])
def test_claude_scratch_non_0700_root_refused_for_prompt_and_attach(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_mode: int
) -> None:
    fake_confinement(world)
    monkeypatch.setattr(trust, "private_group", lambda gid: True)
    claude_root = make_claude_scratch(tmp_path, monkeypatch, mode=bad_mode)
    target = claude_root / "diff.patch"
    target.write_text("diff text\n")
    target.chmod(0o600)
    refused(world, go(world, "security", "--attach", str(target)))
    refused(world, go(world, "review", prompt=target))


@pytest.mark.parametrize(
    "rel",
    [
        ".env",
        ".npmrc",
        "auth.json",
        "auth.patch",
        "secrets.diff",
        "token.yaml",
        "prod-api-key.yaml",
        "password.txt",
        "kubeconfig.yaml",
        ".ssh/key.txt",
        ".hidden/file.py",
        "credentials/a.txt",
        "secrets/a.py",
        "archive.bin",
        "noext",
    ],
)
def test_claude_scratch_attach_sensitive_or_unsupported_refused(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rel: str
) -> None:
    fake_confinement(world)
    claude_root = make_claude_scratch(tmp_path, monkeypatch, mode=0o700)
    target = claude_root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("dummy content\n")
    target.chmod(0o600)
    with pytest.raises(codexrun.CodexRunError, match="attachment"):
        codexrun._attachment_path(str(target), str(world.home))
    refused(world, go(world, "security", "--attach", str(target)))


def test_claude_scratch_attach_wrong_uid_and_traversal_refused(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_confinement(world)
    claude_root = make_claude_scratch(tmp_path, monkeypatch, mode=0o700)
    other_uid_dir = claude_root.parent / f"claude-{os.geteuid() + 1}"
    other_uid_dir.mkdir(mode=0o700)
    other_file = other_uid_dir / "diff.patch"
    other_file.write_text("other\n")
    other_file.chmod(0o600)
    for bad in (
        str(other_file),
        str(claude_root),
        f"{claude_root}/",
        f"{claude_root}/../claude-{os.geteuid() + 1}/diff.patch",
        f"{claude_root}/agents/../../claude-{os.geteuid() + 1}/diff.patch",
    ):
        with pytest.raises(codexrun.CodexRunError, match="attachment"):
            codexrun._attachment_path(bad, str(world.home))
        refused(world, go(world, "security", "--attach", bad))


@pytest.mark.parametrize(
    "case",
    [
        "root-symlink",
        "subdir-symlink",
        "leaf-symlink",
        "hardlink",
        "fifo",
        "folder",
        "subdir-world",
        "subdir-shared-group",
        "file-world",
        "file-shared-group",
        "root-owned-file",
        "root-owned-dir",
        "binary",
        "secret",
        "changed-during-read",
    ],
)
def test_claude_scratch_attach_unsafe_refused(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    fake_confinement(world)
    claude_root = make_claude_scratch(tmp_path, monkeypatch, mode=0o700)
    outside_dir = world.home / "src" / "repo"
    outside_dir.mkdir(parents=True)
    outside_file = outside_dir / "a.patch"
    outside_file.write_text("outside\n")
    outside_file.chmod(0o600)

    target = claude_root / "diff.patch"
    if case == "root-symlink":
        claude_root.rmdir()
        claude_root.symlink_to(outside_dir)
        target = claude_root / "a.patch"
    elif case == "subdir-symlink":
        (claude_root / "sub").symlink_to(outside_dir)
        target = claude_root / "sub" / "a.patch"
    elif case == "leaf-symlink":
        target.symlink_to(outside_file)
    elif case == "hardlink":
        other = claude_root / "orig.patch"
        other.write_text("x\n")
        other.chmod(0o600)
        target.hardlink_to(other)
    elif case == "fifo":
        os.mkfifo(target, 0o600)
    elif case == "folder":
        target.mkdir()
    elif case == "subdir-world":
        sub = claude_root / "sub"
        sub.mkdir()
        target = sub / "diff.patch"
        target.write_text("x\n")
        target.chmod(0o600)
        sub.chmod(0o777)
    elif case == "subdir-shared-group":
        monkeypatch.setattr(trust, "private_group", lambda gid: False)
        sub = claude_root / "sub"
        sub.mkdir()
        target = sub / "diff.patch"
        target.write_text("x\n")
        target.chmod(0o600)
        sub.chmod(0o775)
    elif case == "file-world":
        target.write_text("x\n")
        target.chmod(0o666)
    elif case == "file-shared-group":
        monkeypatch.setattr(trust, "private_group", lambda gid: False)
        target.write_text("x\n")
        target.chmod(0o664)
    elif case in ("root-owned-file", "root-owned-dir"):
        target.write_text("x\n")
        target.chmod(0o600)
        real_fstat = os.fstat
        bad_ino = target.stat().st_ino if case == "root-owned-file" else claude_root.stat().st_ino

        def root_fstat(fd: int) -> os.stat_result:
            st = real_fstat(fd)
            if st.st_ino == bad_ino:
                return os.stat_result(
                    (
                        st.st_mode,
                        st.st_ino,
                        st.st_dev,
                        st.st_nlink,
                        0,
                        0,
                        st.st_size,
                        st.st_atime,
                        st.st_mtime,
                        st.st_ctime,
                    )
                )
            return st

        monkeypatch.setattr(os, "fstat", root_fstat)
    elif case == "binary":
        target.write_bytes(b"diff\0bad")
        target.chmod(0o600)
    elif case == "secret":
        target.write_text("TOKEN = 'ghp_" + "a1B2" * 9 + "'\n")
        target.chmod(0o600)
    else:
        assert case == "changed-during-read"
        target.write_text("diff text\n")
        target.chmod(0o600)
        real_snapshot = trust._snapshot
        calls = 0

        def mutated_snapshot(info: Any) -> tuple[int, ...]:
            nonlocal calls
            calls += 1
            snap = real_snapshot(info)
            return (*snap[:-1], snap[-1] + calls)

        monkeypatch.setattr(trust, "_snapshot", mutated_snapshot)

    for ancestor in (
        world.home,
        world.home / ".local",
        world.home / ".local" / "share",
        world.dev,
        world.prompt.parent,
    ):
        ancestor.chmod(0o755)
    refused(world, go(world, "security", "--attach", str(target)))
