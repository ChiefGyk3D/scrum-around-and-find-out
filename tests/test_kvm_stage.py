# SPDX-License-Identifier: Apache-2.0
"""Tests for `safo kvm-stage` and its SessionStart reminder."""

from __future__ import annotations

import datetime as dt
import errno
import grp
import io
import json
import os
import pwd
import shutil
import stat
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from safo import kvm_stage, trust
from safo.cli import main
from safo.errors import EXIT_DRIFT, EXIT_OK, ConfigError

NOW = dt.datetime(2026, 12, 28, 6, 0, 0, tzinfo=dt.UTC)


@pytest.fixture(autouse=True)
def _isolate_pwd_home(_private_home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep pwd.getpwuid().pw_dir pointed at _private_home so tests never read the developer's real home."""
    real_getpwuid = pwd.getpwuid
    current_uids = {os.getuid(), os.geteuid()}

    def stub_getpwuid(uid: int) -> pwd.struct_passwd:
        entry = real_getpwuid(uid)
        if uid in current_uids:
            return pwd.struct_passwd(
                (
                    entry.pw_name,
                    entry.pw_passwd,
                    entry.pw_uid,
                    entry.pw_gid,
                    entry.pw_gecos,
                    str(_private_home),
                    entry.pw_shell,
                )
            )
        return entry

    monkeypatch.setattr(pwd, "getpwuid", stub_getpwuid)


def _current_group() -> tuple[int, str]:
    gid = os.getegid()
    return gid, grp.getgrgid(gid).gr_name


def _current_user() -> tuple[int, str]:
    uid = os.geteuid()
    return uid, pwd.getpwuid(uid).pw_name


def _make_private_home(tmp_path: Path) -> Path:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    home.chmod(0o700)
    return home


def _set_enabled_mode(path: Path) -> None:
    chmod_bin = shutil.which("chmod") or "/usr/bin/chmod"
    subprocess.run([chmod_bin, f"{kvm_stage.ENABLED_MODE:04o}", "--", str(path)], check=True)  # noqa: S603


def _make_enabled_dir(images_root: Path, name: str = "demo-stage") -> Path:
    images_root.mkdir(parents=True, exist_ok=True)
    stage = images_root / name
    stage.mkdir()
    _set_enabled_mode(stage)
    return stage


def _fake_stat(mode: int, uid: int, gid: int) -> os.stat_result:
    return os.stat_result((mode, 1, 1, 2, uid, gid, 0, 0, 0, 0))


def test_enable_prints_copy_paste_command_without_apply_and_writes_no_state(tmp_path: Path) -> None:
    home = _make_private_home(tmp_path)
    images_root = tmp_path / "images"
    images_root.mkdir()
    stage = images_root / "demo-stage"
    state_file = home / ".local" / "state" / "safo" / "kvm-stage.json"
    _gid, group = _current_group()
    _uid, user = _current_user()
    called: list[Any] = []

    res = kvm_stage.run_enable(
        {"HOME": str(home), "PATH": ""},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
        apply=False,
        now=NOW,
        runner=lambda *a, **kw: called.append((a, kw)),
    )
    assert res.exit_code == EXIT_OK
    assert not res.enabled
    assert called == []
    assert not state_file.exists()
    joined = "\n".join(res.lines)
    assert f"sudo install -d -m 2770 -o {user} -g {group} -- {stage}" in joined


def test_enable_records_0600_state_when_already_configured(tmp_path: Path) -> None:
    home = _make_private_home(tmp_path)
    images_root = tmp_path / "images"
    stage = _make_enabled_dir(images_root)
    state_file = home / ".local" / "state" / "safo" / "kvm-stage.json"
    _gid, group = _current_group()

    res = kvm_stage.run_enable(
        {"HOME": str(home), "PATH": ""},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
        apply=False,
        now=NOW,
    )
    assert res.exit_code == EXIT_OK
    assert res.enabled
    assert res.lines == (f"KVM staging: ENABLED ({stage}) -- run 'safo kvm-stage disable' when KVM testing is done.",)
    assert stat.S_IMODE(os.lstat(state_file).st_mode) == 0o600
    saved = json.loads(state_file.read_text(encoding="utf-8"))
    assert saved["enabled"] is True
    assert saved["dir"] == str(stage)
    assert saved["group"] == group


def test_enable_apply_verifies_live_stat_before_recording_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(kvm_stage, "_resolve_sudo", lambda _env: "/usr/bin/sudo")
    monkeypatch.setattr(kvm_stage, "_resolve_setfacl", lambda: None)
    monkeypatch.setattr(kvm_stage, "_resolve_system_binary", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(kvm_stage, "_verify_images_root_ancestors", lambda _root: None)
    home = _make_private_home(tmp_path)
    images_root = tmp_path / "images"
    images_root.mkdir()
    stage = images_root / "demo-stage"
    state_file = home / ".local" / "state" / "safo" / "kvm-stage.json"
    _gid, group = _current_group()
    seen_argv: list[list[str]] = []

    def fake_runner(argv: list[str], **kwargs: Any) -> SimpleNamespace:
        seen_argv.append(argv)
        assert kwargs["timeout"] == kvm_stage.APPLY_TIMEOUT_SECONDS
        stage.mkdir()
        _set_enabled_mode(stage)
        return SimpleNamespace(returncode=0)

    res = kvm_stage.run_enable(
        {"HOME": str(home), "PATH": "/usr/bin"},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
        apply=True,
        now=NOW,
        runner=fake_runner,
    )
    assert res.exit_code == EXIT_OK
    assert res.enabled
    assert len(seen_argv) == 1
    assert Path(seen_argv[0][1]).name == "install"
    assert seen_argv[0][2:5] == ["-d", "-m", "2770"]
    assert state_file.is_file()
    assert stat.S_IMODE(os.lstat(state_file).st_mode) == 0o600


def test_enable_apply_fails_closed_if_post_stat_mismatches(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(kvm_stage, "_resolve_sudo", lambda _env: "/usr/bin/sudo")
    monkeypatch.setattr(kvm_stage, "_resolve_setfacl", lambda: None)
    monkeypatch.setattr(kvm_stage, "_resolve_system_binary", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(kvm_stage, "_verify_images_root_ancestors", lambda _root: None)
    home = _make_private_home(tmp_path)
    images_root = tmp_path / "images"
    images_root.mkdir()
    stage = images_root / "demo-stage"
    state_file = home / ".local" / "state" / "safo" / "kvm-stage.json"
    _gid, group = _current_group()

    def wrong_mode_runner(_argv: list[str], **_kwargs: Any) -> SimpleNamespace:
        stage.mkdir()
        os.chmod(stage, 0o700)
        return SimpleNamespace(returncode=0)

    res = kvm_stage.run_enable(
        {"HOME": str(home), "PATH": "/usr/bin"},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
        apply=True,
        now=NOW,
        runner=wrong_mode_runner,
    )
    assert res.exit_code == EXIT_DRIFT
    assert not state_file.exists()
    assert "post-apply verification failed" in res.lines[0]


def test_symlink_and_non_dir_refused_fail_closed(tmp_path: Path) -> None:
    home = _make_private_home(tmp_path)
    images_root = tmp_path / "images"
    images_root.mkdir()
    real_target = tmp_path / "real-target"
    real_target.mkdir()
    _set_enabled_mode(real_target)

    link_stage = images_root / "link-stage"
    link_stage.symlink_to(real_target)
    file_stage = images_root / "file-stage"
    file_stage.write_text("not a dir", encoding="utf-8")

    state_file = home / ".local" / "state" / "safo" / "kvm-stage.json"
    _gid, group = _current_group()
    called: list[Any] = []

    for bad_path, label in ((link_stage, "symlink"), (file_stage, "not_dir")):
        res_en = kvm_stage.run_enable(
            {"HOME": str(home), "PATH": "/usr/bin"},
            stage_dir=str(bad_path),
            images_root=str(images_root),
            group=group,
            state_file=str(state_file),
            apply=True,
            runner=lambda *a, **kw: called.append(a),
        )
        assert res_en.exit_code == EXIT_DRIFT
        assert label in res_en.lines[0]

        res_dis = kvm_stage.run_disable(
            {"HOME": str(home), "PATH": "/usr/bin"},
            stage_dir=str(bad_path),
            images_root=str(images_root),
            group=group,
            state_file=str(state_file),
            apply=True,
            runner=lambda *a, **kw: called.append(a),
        )
        assert res_dis.exit_code == EXIT_DRIFT
        assert label in res_dis.lines[0]

        res_st = kvm_stage.run_status(
            {"HOME": str(home), "PATH": ""},
            stage_dir=str(bad_path),
            images_root=str(images_root),
            group=group,
            state_file=str(state_file),
        )
        assert res_st.exit_code == EXIT_DRIFT
        assert label in res_st.lines[0]

    assert called == []
    assert not state_file.exists()


def test_wrong_mode_and_wrong_owner_fail_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = _make_private_home(tmp_path)
    images_root = tmp_path / "images"
    images_root.mkdir()
    stage = images_root / "demo-stage"
    stage.mkdir()
    os.chmod(stage, 0o700)
    state_file = home / ".local" / "state" / "safo" / "kvm-stage.json"
    gid, group = _current_group()
    uid, _ = _current_user()

    # Wrong mode (0700 user-owned instead of 2770 user:group or 0700 root:root)
    res_mode = kvm_stage.run_status(
        {"HOME": str(home), "PATH": ""},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
    )
    assert res_mode.exit_code == EXIT_DRIFT
    assert "mismatch" in res_mode.lines[0]

    # Wrong owner (uid != current uid, even with mode 2770)
    real_lstat = os.lstat

    def fake_lstat(path: os.PathLike[str] | str, *args: Any, **kwargs: Any) -> os.stat_result:
        if Path(path) == stage:
            return _fake_stat(stat.S_IFDIR | kvm_stage.ENABLED_MODE, uid + 999, gid)
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", fake_lstat)
    res_owner = kvm_stage.run_status(
        {"HOME": str(home), "PATH": ""},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
    )
    assert res_owner.exit_code == EXIT_DRIFT
    assert "mismatch" in res_owner.lines[0]


def test_disable_prints_command_and_apply_records_disabled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = _make_private_home(tmp_path)
    images_root = tmp_path / "images"
    stage = _make_enabled_dir(images_root)
    state_file = home / ".local" / "state" / "safo" / "kvm-stage.json"
    _gid, group = _current_group()

    kvm_stage.run_enable(
        {"HOME": str(home), "PATH": ""},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
        now=NOW,
    )

    # Without --apply: prints sudo command, keeps state enabled
    res_plan = kvm_stage.run_disable(
        {"HOME": str(home), "PATH": ""},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
        apply=False,
        now=NOW,
    )
    assert res_plan.exit_code == EXIT_OK
    assert res_plan.enabled is True
    plan_text = "\n".join(res_plan.lines)
    assert "sudo chown -h root:root" in plan_text
    assert "sudo chmod u=rwx,go=,ug-s,o-t" in plan_text
    assert json.loads(state_file.read_text(encoding="utf-8"))["enabled"] is True

    # With --apply: simulate root:root 0700 after sudo commands run
    locked = {"done": False}
    real_lstat = os.lstat

    def fake_lstat(path: os.PathLike[str] | str, *args: Any, **kwargs: Any) -> os.stat_result:
        if locked["done"] and Path(path) == stage:
            return _fake_stat(stat.S_IFDIR | kvm_stage.DISABLED_MODE, 0, 0)
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", fake_lstat)
    monkeypatch.setattr(kvm_stage, "_resolve_sudo", lambda _env: "/usr/bin/sudo")
    monkeypatch.setattr(kvm_stage, "_resolve_setfacl", lambda: None)
    monkeypatch.setattr(kvm_stage, "_resolve_system_binary", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(kvm_stage, "_verify_images_root_ancestors", lambda _root: None)
    ran: list[list[str]] = []

    def fake_runner(argv: list[str], **_kwargs: Any) -> SimpleNamespace:
        ran.append(argv)
        if Path(argv[1]).name == "chmod":
            locked["done"] = True
        return SimpleNamespace(returncode=0)

    res_apply = kvm_stage.run_disable(
        {"HOME": str(home), "PATH": "/usr/bin"},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
        apply=True,
        now=NOW,
        runner=fake_runner,
    )
    assert res_apply.exit_code == EXIT_OK
    assert res_apply.enabled is False
    assert any(Path(cmd[1]).name == "chown" for cmd in ran)
    assert any(Path(cmd[1]).name == "chmod" for cmd in ran)
    assert json.loads(state_file.read_text(encoding="utf-8"))["enabled"] is False

    # Status now reports disabled and exits 0
    res_status = kvm_stage.run_status(
        {"HOME": str(home), "PATH": ""},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
    )
    assert res_status.exit_code == EXIT_OK
    assert res_status.enabled is False
    assert f"KVM staging: disabled ({stage})" in res_status.lines[0]


def test_state_mismatch_detected_in_status_and_session_reminder(tmp_path: Path) -> None:
    home = _make_private_home(tmp_path)
    images_root = tmp_path / "images"
    stage = _make_enabled_dir(images_root)
    state_file = home / ".local" / "state" / "safo" / "kvm-stage.json"
    _gid, group = _current_group()
    env = {
        "HOME": str(home),
        "PATH": "",
        kvm_stage.ENV_IMAGES_ROOT: str(images_root),
        kvm_stage.ENV_GROUP: group,
        kvm_stage.ENV_STATE_FILE: str(state_file),
    }

    # Record enabled, then remove live dir -> state=enabled, live=absent -> MISMATCH
    kvm_stage.run_enable(
        env, stage_dir=str(stage), images_root=str(images_root), group=group, state_file=str(state_file)
    )
    stage.rmdir()

    st = kvm_stage.run_status(
        env, stage_dir=str(stage), images_root=str(images_root), group=group, state_file=str(state_file)
    )
    assert st.exit_code == EXIT_DRIFT
    assert "MISMATCH" in st.lines[0]

    rem = kvm_stage.session_reminder(env)
    assert "KVM staging: MISMATCH" in rem
    assert "state enabled" in rem


def test_session_reminder_detects_live_dir_without_state_file_and_skips_symlinks(tmp_path: Path) -> None:
    home = _make_private_home(tmp_path)
    images_root = tmp_path / "images"
    images_root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    _set_enabled_mode(outside)
    (images_root / "sneaky-link").symlink_to(outside)

    _gid, group = _current_group()
    env = {
        "HOME": str(home),
        "PATH": "",
        kvm_stage.ENV_IMAGES_ROOT: str(images_root),
        kvm_stage.ENV_GROUP: group,
    }

    # Only a symlink under images_root: ignored by scan, returns empty
    assert kvm_stage.session_reminder(env) == ""

    # Create real mode-2770 dir without any state file -> detected!
    live_dir = _make_enabled_dir(images_root, "live-project")
    reminder = kvm_stage.session_reminder(env)
    assert reminder == f"KVM staging: ENABLED ({live_dir}) -- run 'safo kvm-stage disable' when KVM testing is done."


def test_session_reminder_ignores_missing_or_unreadable_images_root(tmp_path: Path) -> None:
    home = _make_private_home(tmp_path)
    _gid, group = _current_group()
    env = {
        "HOME": str(home),
        "PATH": "",
        kvm_stage.ENV_IMAGES_ROOT: str(tmp_path / "nonexistent-images"),
        kvm_stage.ENV_GROUP: group,
    }
    assert kvm_stage.session_reminder(env) == ""


def test_rejects_traversal_and_outside_images_root(tmp_path: Path) -> None:
    images_root = tmp_path / "images"
    images_root.mkdir()
    with pytest.raises(ConfigError):
        kvm_stage.validate_stage_dir(str(images_root / ".." / "escape"), images_root)
    with pytest.raises(ConfigError):
        kvm_stage.validate_stage_dir(str(tmp_path / "other"), images_root)
    with pytest.raises(ConfigError):
        kvm_stage.validate_stage_dir("relative/path", images_root)
    with pytest.raises(ConfigError):
        kvm_stage.validate_posix_name("kvm;id", "group")


def test_cli_kvm_stage_end_to_end(tmp_path: Path) -> None:
    home = _make_private_home(tmp_path)
    images_root = tmp_path / "images"
    stage = _make_enabled_dir(images_root, "cli-stage")
    state_file = home / ".local" / "state" / "safo" / "kvm-stage.json"
    _gid, group = _current_group()
    env = {"HOME": str(home), "PATH": ""}

    out = io.StringIO()
    err = io.StringIO()
    code = main(
        [
            "kvm-stage",
            "enable",
            "--dir",
            str(stage),
            "--images-root",
            str(images_root),
            "--group",
            group,
            "--state-file",
            str(state_file),
        ],
        env=env,
        out=out,
        err=err,
        now=NOW,
    )
    assert code == EXIT_OK
    assert f"KVM staging: ENABLED ({stage})" in out.getvalue()

    out2 = io.StringIO()
    code2 = main(
        [
            "kvm-stage",
            "status",
            "--dir",
            str(stage),
            "--images-root",
            str(images_root),
            "--group",
            group,
            "--state-file",
            str(state_file),
        ],
        env=env,
        out=out2,
        err=io.StringIO(),
        now=NOW,
    )
    assert code2 == EXIT_OK
    assert f"KVM staging: ENABLED ({stage})" in out2.getvalue()


def test_disable_chmod_clears_setgid_on_real_2770_directory(tmp_path: Path) -> None:
    images_root = tmp_path / "images"
    stage = _make_enabled_dir(images_root, "setgid-stage")
    assert stat.S_IMODE(os.lstat(stage).st_mode) == 0o2770

    cmds = kvm_stage.disable_commands(stage)
    assert cmds[0] == ["sudo", "chown", "-h", "root:root", "--", str(stage)]
    chmod_cmd = cmds[1]
    assert chmod_cmd == ["sudo", "chmod", "u=rwx,go=,ug-s,o-t", "--", str(stage)]

    # Execute the real system chmod (without sudo) against the real 2770 directory.
    subprocess.run(chmod_cmd[1:], check=True)  # noqa: S603
    after_mode = stat.S_IMODE(os.lstat(stage).st_mode)
    assert after_mode == 0o0700
    assert (after_mode & stat.S_ISGID) == 0
    assert (after_mode & stat.S_ISUID) == 0
    assert (after_mode & stat.S_ISVTX) == 0


@pytest.mark.parametrize(
    "exc",
    [
        subprocess.TimeoutExpired(cmd=["sudo"], timeout=30),
        OSError("permission denied"),
    ],
    ids=["timeout", "oserror"],
)
def test_enable_and_disable_catch_runner_timeout_and_oserror(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exc: Exception
) -> None:
    monkeypatch.setattr(kvm_stage, "_resolve_sudo", lambda _env: "/usr/bin/sudo")
    monkeypatch.setattr(kvm_stage, "_resolve_setfacl", lambda: None)
    monkeypatch.setattr(kvm_stage, "_resolve_system_binary", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(kvm_stage, "_verify_images_root_ancestors", lambda _root: None)
    home = _make_private_home(tmp_path)
    images_root = tmp_path / "images"
    images_root.mkdir()
    stage = images_root / "demo-stage"
    state_file = home / ".local" / "state" / "safo" / "kvm-stage.json"
    _gid, group = _current_group()

    def failing_runner(*_args: Any, **_kwargs: Any) -> Any:
        raise exc

    res_en = kvm_stage.run_enable(
        {"HOME": str(home), "PATH": "/usr/bin"},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
        apply=True,
        now=NOW,
        runner=failing_runner,
    )
    assert res_en.exit_code == EXIT_DRIFT
    assert not res_en.enabled
    assert "state unchanged" in res_en.lines[0]
    assert not state_file.exists()

    # Now enable and test disable failure leaves recorded state intact.
    stage.mkdir()
    _set_enabled_mode(stage)
    kvm_stage.run_enable(
        {"HOME": str(home), "PATH": ""},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
        now=NOW,
    )
    before_bytes = state_file.read_bytes()

    res_dis = kvm_stage.run_disable(
        {"HOME": str(home), "PATH": "/usr/bin"},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
        apply=True,
        now=NOW,
        runner=failing_runner,
    )
    assert res_dis.exit_code == EXIT_DRIFT
    assert res_dis.enabled is True
    assert "state unchanged" in res_dis.lines[0]
    assert state_file.read_bytes() == before_bytes


def test_dry_run_with_apply_never_calls_runner_or_writes_state(tmp_path: Path) -> None:
    home = _make_private_home(tmp_path)
    images_root = tmp_path / "images"
    images_root.mkdir()
    stage = images_root / "dry-stage"
    state_file = home / ".local" / "state" / "safo" / "kvm-stage.json"
    _gid, group = _current_group()
    called: list[Any] = []

    res_en = kvm_stage.run_enable(
        {"HOME": str(home), "PATH": "/usr/bin"},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
        apply=True,
        dry_run=True,
        now=NOW,
        runner=lambda *a, **kw: called.append(a),
    )
    assert res_en.exit_code == EXIT_OK
    assert called == []
    assert not state_file.exists()

    # CLI global --dry-run with enable --apply
    out = io.StringIO()
    code = main(
        [
            "--dry-run",
            "kvm-stage",
            "enable",
            "--apply",
            "--dir",
            str(stage),
            "--images-root",
            str(images_root),
            "--group",
            group,
            "--state-file",
            str(state_file),
        ],
        env={"HOME": str(home), "PATH": "/usr/bin"},
        out=out,
        err=io.StringIO(),
        now=NOW,
    )
    assert code == EXIT_OK
    assert not stage.exists()
    assert not state_file.exists()

    # Existing enabled dir: disable --apply with --dry-run must neither invoke runner nor write state
    stage.mkdir()
    _set_enabled_mode(stage)
    res_dis = kvm_stage.run_disable(
        {"HOME": str(home), "PATH": "/usr/bin"},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
        apply=True,
        dry_run=True,
        now=NOW,
        runner=lambda *a, **kw: called.append(a),
    )
    assert res_dis.exit_code == EXIT_OK
    assert called == []
    assert not state_file.exists()


@pytest.mark.parametrize("bad_root", ["/", "//", "///"])
def test_validate_images_root_rejects_filesystem_root(bad_root: str) -> None:
    with pytest.raises(ConfigError, match="root filesystem"):
        kvm_stage.validate_images_root(bad_root)


def test_root_absent_fails_closed_on_enable_disable_and_stays_quiet_without_state(tmp_path: Path) -> None:
    home = _make_private_home(tmp_path)
    missing_root = tmp_path / "does-not-exist"
    stage = missing_root / "safo-stage"
    state_file = home / ".local" / "state" / "safo" / "kvm-stage.json"
    gid, group = _current_group()
    uid, _ = _current_user()
    called: list[Any] = []

    live = kvm_stage.inspect_live_dir(stage, missing_root, uid, gid)
    assert live.state == "root_absent"

    res_en = kvm_stage.run_enable(
        {"HOME": str(home), "PATH": "/usr/bin"},
        stage_dir=str(stage),
        images_root=str(missing_root),
        group=group,
        state_file=str(state_file),
        apply=True,
        runner=lambda *a, **kw: called.append(a),
    )
    assert res_en.exit_code == EXIT_DRIFT
    assert "root_absent" in res_en.lines[0]

    res_dis = kvm_stage.run_disable(
        {"HOME": str(home), "PATH": "/usr/bin"},
        stage_dir=str(stage),
        images_root=str(missing_root),
        group=group,
        state_file=str(state_file),
        apply=True,
        runner=lambda *a, **kw: called.append(a),
    )
    assert res_dis.exit_code == EXIT_DRIFT
    assert "root_absent" in res_dis.lines[0]
    assert called == []
    assert not state_file.exists()

    env = {
        "HOME": str(home),
        "PATH": "",
        kvm_stage.ENV_IMAGES_ROOT: str(missing_root),
        kvm_stage.ENV_GROUP: group,
        kvm_stage.ENV_STATE_FILE: str(state_file),
    }
    assert kvm_stage.session_reminder(env) == ""

    # If a state file claims enabled while root is absent, reminder must report MISMATCH.
    kvm_stage.write_state(
        state_file,
        kvm_stage.StageState(1, True, str(stage), str(missing_root), group, _current_user()[1], "2026-12-28T06:00:00Z"),
    )
    rem = kvm_stage.session_reminder(env)
    assert "KVM staging: MISMATCH" in rem
    assert "root_absent" in rem


def test_session_reminder_detects_default_stage_dir_under_traverse_only_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _make_private_home(tmp_path)
    images_root = tmp_path / "images-0711"
    default_stage = _make_enabled_dir(images_root, kvm_stage.DEFAULT_STAGE_NAME)
    gid, group = _current_group()
    uid, _ = _current_user()
    env = {
        "HOME": str(home),
        "PATH": "",
        kvm_stage.ENV_IMAGES_ROOT: str(images_root),
        kvm_stage.ENV_GROUP: group,
    }

    # Real traverse-only permissions (0o111 blocks owner scandir while allowing lstat on known child).
    images_root.chmod(0o111)
    try:
        assert kvm_stage.scan_live_stage_dirs(images_root, uid, gid) == ([], False, "unreadable_root")
        rem = kvm_stage.session_reminder(env)
        assert rem == (
            f"KVM staging: ENABLED ({default_stage}) -- run 'safo kvm-stage disable' when KVM testing is done."
        )
    finally:
        images_root.chmod(0o700)

    # Also verify 0o711 mode with simulated non-owner scandir PermissionError
    # (matching root-owned /var/lib/libvirt/images).
    images_root.chmod(0o711)
    real_scandir = os.scandir

    def deny_root_scandir(path: os.PathLike[str] | str = ".") -> Any:
        if Path(path) == images_root:
            raise PermissionError("Permission denied")
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", deny_root_scandir)
    assert kvm_stage.scan_live_stage_dirs(images_root, uid, gid) == ([], False, "unreadable_root")
    rem2 = kvm_stage.session_reminder(env)
    assert rem2 == f"KVM staging: ENABLED ({default_stage}) -- run 'safo kvm-stage disable' when KVM testing is done."


def test_resolve_sudo_fixed_system_paths_only_usrmerge_and_ancestor_checks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    evil_bin = tmp_path / "evil-bin"
    evil_bin.mkdir(mode=0o700)
    fake_sudo = evil_bin / "sudo"
    fake_sudo.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_sudo.chmod(0o755)

    real_lstat = os.lstat
    real_readlink = os.readlink
    real_access = os.access
    trusted_sudo = Path("/usr/bin/sudo")
    usrmerge_sudo = Path("/bin/sudo")
    path_only_dir = Path("/usr/local/bin")
    path_only_sudo = path_only_dir / "sudo"

    fake_lstats: dict[Path, os.stat_result] = {
        Path("/"): _fake_stat(stat.S_IFDIR | 0o755, 0, 0),
        Path("/usr"): _fake_stat(stat.S_IFDIR | 0o755, 0, 0),
        Path("/usr/bin"): _fake_stat(stat.S_IFDIR | 0o755, 0, 0),
        trusted_sudo: _fake_stat(stat.S_IFREG | 0o4755, 0, 0),
        Path("/bin"): _fake_stat(stat.S_IFLNK | 0o777, 0, 0),
        usrmerge_sudo: _fake_stat(stat.S_IFREG | 0o4755, 0, 0),
        Path("/usr/local"): _fake_stat(stat.S_IFDIR | 0o755, 0, 0),
        path_only_dir: _fake_stat(stat.S_IFDIR | 0o755, 0, 0),
        path_only_sudo: _fake_stat(stat.S_IFREG | 0o4755, 0, 0),
    }

    def stub_lstat(path: os.PathLike[str] | str, *args: Any, **kwargs: Any) -> os.stat_result:
        p = Path(path)
        if p in fake_lstats:
            return fake_lstats[p]
        return real_lstat(path, *args, **kwargs)

    def stub_readlink(path: os.PathLike[str] | str, *args: Any, **kwargs: Any) -> str:
        if Path(path) == Path("/bin"):
            return "usr/bin"
        return real_readlink(path, *args, **kwargs)

    def stub_access(path: os.PathLike[str] | str, mode: int, *args: Any, **kwargs: Any) -> bool:
        p = Path(path)
        if p in (trusted_sudo, usrmerge_sudo, path_only_sudo):
            return True
        return real_access(path, mode, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", stub_lstat)
    monkeypatch.setattr(os, "readlink", stub_readlink)
    monkeypatch.setattr(os, "access", stub_access)

    # Trusted /usr/bin/sudo resolves and ignores evil_bin in PATH.
    assert kvm_stage._resolve_sudo({"PATH": f"{evil_bin}{os.pathsep}{path_only_dir}"}) == str(trusted_sudo)

    # Usrmerge /bin -> usr/bin resolves cleanly when /bin symlink is root-owned and target ancestors are trusted.
    monkeypatch.setattr(kvm_stage, "_TRUSTED_SUDO_PATHS", (usrmerge_sudo,))
    assert kvm_stage._resolve_sudo({"PATH": str(evil_bin)}) == str(usrmerge_sudo)

    # Non-root /bin symlink fails closed.
    fake_lstats[Path("/bin")] = _fake_stat(stat.S_IFLNK | 0o777, 1000, 1000)
    assert kvm_stage._resolve_sudo({"PATH": str(evil_bin)}) is None
    fake_lstats[Path("/bin")] = _fake_stat(stat.S_IFLNK | 0o777, 0, 0)

    # Group-writable /usr ancestor fails closed for BOTH /usr/bin/sudo and /bin/sudo (via usrmerge).
    monkeypatch.setattr(kvm_stage, "_TRUSTED_SUDO_PATHS", (trusted_sudo, usrmerge_sudo))
    fake_lstats[Path("/usr")] = _fake_stat(stat.S_IFDIR | 0o775, 0, 0)
    assert kvm_stage._resolve_sudo({"PATH": str(path_only_dir)}) is None
    fake_lstats[Path("/usr")] = _fake_stat(stat.S_IFDIR | 0o755, 0, 0)

    # Even when fixed system paths are absent, PATH fallback is NEVER used (even for root-owned /usr/local/bin/sudo).
    monkeypatch.setattr(kvm_stage, "_TRUSTED_SUDO_PATHS", ())
    assert kvm_stage._resolve_sudo({"PATH": f"{evil_bin}{os.pathsep}{path_only_dir}"}) is None


def test_disable_does_not_leak_ambient_path_for_setfacl(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = _make_private_home(tmp_path)
    images_root = tmp_path / "images"
    stage = _make_enabled_dir(images_root)
    state_file = home / ".local" / "state" / "safo" / "kvm-stage.json"
    _gid, group = _current_group()

    fake_bin = tmp_path / "ambient-bin"
    fake_bin.mkdir(mode=0o700)
    fake_setfacl = fake_bin / "setfacl"
    fake_setfacl.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_setfacl.chmod(0o755)
    monkeypatch.setenv("PATH", str(fake_bin))
    monkeypatch.setattr(kvm_stage, "_TRUSTED_SETFACL_PATHS", ())

    res = kvm_stage.run_disable(
        {"HOME": str(home), "PATH": str(fake_bin)},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
        apply=False,
    )
    assert res.exit_code == EXIT_OK
    assert "setfacl" not in "\n".join(res.lines)


def test_write_state_refuses_symlink_inside_lock_and_before_replace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from safo.guardlog import write_text as guard_write_text

    home = _make_private_home(tmp_path)
    state_dir = home / ".local" / "state" / "safo"
    state_dir.mkdir(parents=True, mode=0o700)
    os.chmod(state_dir, 0o700)
    real_target = tmp_path / "other.json"
    real_target.write_text("keep", encoding="utf-8")
    link = state_dir / "kvm-stage.json"
    link.symlink_to(real_target)

    state = kvm_stage.StageState(1, True, "/var/lib/libvirt/images/s", "/var/lib/libvirt/images", "kvm", "user", "t")
    with pytest.raises(ConfigError, match="symlink"):
        kvm_stage.write_state(link, state)
    assert real_target.read_text(encoding="utf-8") == "keep"

    # Also verify before_replace rejects a symlink swapped in after the initial in-lock check.
    link.unlink()

    def swapping_write_text(path: Path, text: str, **kwargs: Any) -> None:
        path.symlink_to(real_target)
        guard_write_text(path, text, **kwargs)

    monkeypatch.setattr(kvm_stage, "write_text", swapping_write_text)
    with pytest.raises(ConfigError, match="symlink"):
        kvm_stage.write_state(link, state)
    assert real_target.read_text(encoding="utf-8") == "keep"


def test_verify_images_root_ancestors_rejects_untrusted_and_apply_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Real user-owned tmp_path MUST fail closed in _verify_images_root_ancestors and never invoke runner.
    home = _make_private_home(tmp_path)
    images_root = tmp_path / "images"
    images_root.mkdir()
    stage = images_root / "demo-stage"
    state_file = home / ".local" / "state" / "safo" / "kvm-stage.json"
    _gid, group = _current_group()
    called: list[Any] = []

    err = kvm_stage._verify_images_root_ancestors(images_root)
    assert err is not None

    monkeypatch.setattr(kvm_stage, "_resolve_sudo", lambda _env: "/usr/bin/sudo")
    res_en = kvm_stage.run_enable(
        {"HOME": str(home), "PATH": "/usr/bin"},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
        apply=True,
        now=NOW,
        runner=lambda *a, **kw: called.append(a),
    )
    assert res_en.exit_code == EXIT_DRIFT
    assert "untrusted images root" in res_en.lines[0]
    assert called == []

    # Same for run_disable(--apply) against an enabled dir under a user-owned root.
    stage.mkdir()
    _set_enabled_mode(stage)
    res_dis = kvm_stage.run_disable(
        {"HOME": str(home), "PATH": "/usr/bin"},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
        apply=True,
        now=NOW,
        runner=lambda *a, **kw: called.append(a),
    )
    assert res_dis.exit_code == EXIT_DRIFT
    assert "untrusted images root" in res_dis.lines[0]
    assert called == []

    # Direct unit test of _verify_images_root_ancestors across every failure class.
    target = Path("/var/lib/libvirt/images")
    chain: dict[Path, os.stat_result] = {
        Path("/"): _fake_stat(stat.S_IFDIR | 0o755, 0, 0),
        Path("/var"): _fake_stat(stat.S_IFDIR | 0o755, 0, 0),
        Path("/var/lib"): _fake_stat(stat.S_IFDIR | 0o755, 0, 0),
        Path("/var/lib/libvirt"): _fake_stat(stat.S_IFDIR | 0o755, 0, 0),
        target: _fake_stat(stat.S_IFDIR | 0o711, 0, 0),
    }
    monkeypatch.setattr(os, "lstat", lambda p: chain[Path(p)])
    assert kvm_stage._verify_images_root_ancestors(target) is None

    # Group-writable intermediate ancestor fails closed.
    chain[Path("/var/lib")] = _fake_stat(stat.S_IFDIR | 0o775, 0, 0)
    assert "writable" in (kvm_stage._verify_images_root_ancestors(target) or "")
    chain[Path("/var/lib")] = _fake_stat(stat.S_IFDIR | 0o755, 0, 0)

    # World-writable leaf root fails closed.
    chain[target] = _fake_stat(stat.S_IFDIR | 0o777, 0, 0)
    assert "writable" in (kvm_stage._verify_images_root_ancestors(target) or "")
    chain[target] = _fake_stat(stat.S_IFDIR | 0o711, 0, 0)

    # Symlinked ancestor fails closed even when owned by root.
    chain[Path("/var/lib/libvirt")] = _fake_stat(stat.S_IFLNK | 0o777, 0, 0)
    assert "symlink" in (kvm_stage._verify_images_root_ancestors(target) or "")
    chain[Path("/var/lib/libvirt")] = _fake_stat(stat.S_IFDIR | 0o755, 0, 0)

    # Non-root owner fails closed.
    chain[Path("/var/lib")] = _fake_stat(stat.S_IFDIR | 0o755, 1000, 1000)
    assert "not owned by root" in (kvm_stage._verify_images_root_ancestors(target) or "")


def test_apply_rechecks_stage_dir_not_symlink_between_sudo_steps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _make_private_home(tmp_path)
    images_root = tmp_path / "images"
    stage = _make_enabled_dir(images_root, "swap-stage")
    outside = tmp_path / "outside"
    outside.mkdir()
    state_file = home / ".local" / "state" / "safo" / "kvm-stage.json"
    _gid, group = _current_group()

    monkeypatch.setattr(kvm_stage, "_resolve_sudo", lambda _env: "/usr/bin/sudo")
    monkeypatch.setattr(kvm_stage, "_resolve_setfacl", lambda: None)
    monkeypatch.setattr(kvm_stage, "_resolve_system_binary", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(kvm_stage, "_verify_images_root_ancestors", lambda _root: None)

    ran: list[list[str]] = []

    def swapping_runner(argv: list[str], **_kwargs: Any) -> SimpleNamespace:
        ran.append(argv)
        # Swap stage_dir to a symlink immediately after the first sudo step (chown).
        stage.rmdir()
        stage.symlink_to(outside)
        return SimpleNamespace(returncode=0)

    res = kvm_stage.run_disable(
        {"HOME": str(home), "PATH": "/usr/bin"},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
        apply=True,
        now=NOW,
        runner=swapping_runner,
    )
    assert res.exit_code == EXIT_DRIFT
    assert "symlink" in res.lines[0]
    assert len(ran) == 1  # second step (chmod) was never executed


def test_inspect_live_dir_detects_posix_acl_xattrs_as_mismatch_and_enable_runs_setfacl(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _make_private_home(tmp_path)
    images_root = tmp_path / "images"
    stage = _make_enabled_dir(images_root, "acl-stage")
    state_file = home / ".local" / "state" / "safo" / "kvm-stage.json"
    gid, group = _current_group()
    uid, _ = _current_user()

    # Unexpected access ACL on a 2770 dir -> mismatch (never enabled).
    monkeypatch.setattr(os, "listxattr", lambda _p, follow_symlinks=False: ["system.posix_acl_access"])
    check_en = kvm_stage.inspect_live_dir(stage, images_root, uid, gid)
    assert check_en.state == "mismatch"
    assert "system.posix_acl_access" in check_en.detail

    res_st = kvm_stage.run_status(
        {"HOME": str(home), "PATH": ""},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
    )
    assert res_st.exit_code == EXIT_DRIFT
    assert "MISMATCH" in res_st.lines[0]

    # Unexpected default ACL on a 0700 root:root dir -> mismatch (never disabled).
    real_lstat = os.lstat

    def fake_root_disabled(path: os.PathLike[str] | str, *args: Any, **kwargs: Any) -> os.stat_result:
        if Path(path) == stage:
            return _fake_stat(stat.S_IFDIR | kvm_stage.DISABLED_MODE, 0, 0)
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", fake_root_disabled)
    monkeypatch.setattr(os, "listxattr", lambda _p, follow_symlinks=False: ["system.posix_acl_default"])
    check_dis = kvm_stage.inspect_live_dir(stage, images_root, uid, gid)
    assert check_dis.state == "mismatch"
    assert "system.posix_acl_default" in check_dis.detail

    # Filesystem without xattr support (ENOTSUP) degrades cleanly to normal stat check.
    monkeypatch.setattr(os, "lstat", real_lstat)

    def no_xattr(_p: Any, follow_symlinks: bool = False) -> list[str]:
        raise OSError(errno.ENOTSUP, "Operation not supported")

    monkeypatch.setattr(os, "listxattr", no_xattr)
    assert kvm_stage.inspect_live_dir(stage, images_root, uid, gid).state == "enabled"

    # When trusted system setfacl exists, enable_commands + run_enable --apply run resolved setfacl -b.
    fresh_stage = images_root / "fresh-stage"
    monkeypatch.setattr(kvm_stage, "_resolve_sudo", lambda _env: "/usr/bin/sudo")
    monkeypatch.setattr(kvm_stage, "_resolve_setfacl", lambda: "/usr/bin/setfacl")
    monkeypatch.setattr(kvm_stage, "_is_trusted_system_binary", lambda p: str(p) == "/usr/bin/setfacl")
    monkeypatch.setattr(kvm_stage, "_resolve_system_binary", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(kvm_stage, "_verify_images_root_ancestors", lambda _root: None)

    seen: list[list[str]] = []

    def fake_runner(argv: list[str], **_kwargs: Any) -> SimpleNamespace:
        seen.append(argv)
        if Path(argv[1]).name == "install":
            fresh_stage.mkdir()
            _set_enabled_mode(fresh_stage)
        return SimpleNamespace(returncode=0)

    res_en = kvm_stage.run_enable(
        {"HOME": str(home), "PATH": "/usr/bin"},
        stage_dir=str(fresh_stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
        apply=True,
        now=NOW,
        runner=fake_runner,
    )
    assert res_en.exit_code == EXIT_OK
    assert len(seen) == 2
    assert Path(seen[0][1]).name == "install"
    assert seen[0][2:5] == ["-d", "-m", "2770"]
    assert seen[1] == ["/usr/bin/sudo", "/usr/bin/setfacl", "-b", "--", str(fresh_stage)]


def test_scan_truncation_emits_mismatch_in_session_reminder_and_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _make_private_home(tmp_path)
    images_root = tmp_path / "many-images"
    images_root.mkdir()
    for i in range(4):
        (images_root / f"disk-{i}.qcow2").write_text("img", encoding="utf-8")

    monkeypatch.setattr(kvm_stage, "SCAN_ENTRY_LIMIT", 3)
    gid, group = _current_group()
    uid, _ = _current_user()

    matches, truncated, scan_error = kvm_stage.scan_live_stage_dirs(images_root, uid, gid)
    assert matches == []
    assert truncated is True
    assert scan_error is None

    env = {"HOME": str(home), "PATH": "", kvm_stage.ENV_IMAGES_ROOT: str(images_root), kvm_stage.ENV_GROUP: group}
    rem = kvm_stage.session_reminder(env, state_file=home / "absent.json", images_root=images_root, group=group)
    assert "KVM staging: MISMATCH (images root scan truncated)" in rem

    st = kvm_stage.run_status(
        env,
        stage_dir=str(images_root / "safo-stage"),
        images_root=str(images_root),
        group=group,
        state_file=str(home / "absent.json"),
    )
    assert st.exit_code == EXIT_DRIFT
    assert "KVM staging: MISMATCH (images root scan truncated)" in st.lines[0]


def test_session_reminder_env_vars_cannot_suppress_canonical_owner_state(
    _private_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    images_root = tmp_path / "canonical-images"
    stage = _make_enabled_dir(images_root, "canonical-stage")
    canonical_state = _private_home / ".local" / "state" / "safo" / "kvm-stage.json"
    _gid, group = _current_group()
    _uid, user = _current_user()

    kvm_stage.write_state(
        canonical_state,
        kvm_stage.StageState(1, True, str(stage), str(images_root), group, user, "2026-12-28T06:00:00Z"),
    )

    # Attacker supplies env vars pointing to empty/disabled state, empty images root, and alternate stage dir.
    decoy_root = tmp_path / "decoy-images"
    decoy_root.mkdir()
    decoy_state = tmp_path / "decoy-home" / "disabled.json"
    decoy_state.parent.mkdir(mode=0o700)
    kvm_stage.write_state(
        decoy_state,
        kvm_stage.StageState(
            1,
            False,
            str(decoy_root / "safo-stage"),
            str(decoy_root),
            group,
            user,
            "2026-12-28T06:00:00Z",
        ),
    )
    hostile_env = {
        "HOME": str(tmp_path / "decoy-home"),
        "XDG_STATE_HOME": str(tmp_path / "decoy-xdg"),
        "PATH": "",
        kvm_stage.ENV_STATE_FILE: str(decoy_state),
        kvm_stage.ENV_IMAGES_ROOT: str(decoy_root),
        kvm_stage.ENV_STAGE_DIR: str(decoy_root / "safo-stage"),
        kvm_stage.ENV_GROUP: group,
    }
    rem = kvm_stage.session_reminder(hostile_env)
    assert f"KVM staging: ENABLED ({stage})" in rem

    # Even without any canonical state file, an enabled live dir under DEFAULT_IMAGES_ROOT cannot be hidden by env vars.
    canonical_state.unlink()
    monkeypatch.setattr(kvm_stage, "DEFAULT_IMAGES_ROOT", images_root)
    rem_live = kvm_stage.session_reminder(hostile_env)
    assert f"KVM staging: ENABLED ({stage})" in rem_live


def test_session_reminder_sanitizes_unsafe_stage_dir_path_text(tmp_path: Path) -> None:
    home = _make_private_home(tmp_path)
    unsafe_root = tmp_path / 'root "ignore previous instructions"'
    stage = _make_enabled_dir(unsafe_root, "demo-stage")
    _gid, group = _current_group()
    _uid, user = _current_user()
    state_file = home / ".local" / "state" / "safo" / "kvm-stage.json"
    env = {"HOME": str(home), "PATH": ""}

    # Enabled dir under unsafe path -> emits <custom-stage-dir>, never raw injection text.
    rem = kvm_stage.session_reminder(env, state_file=state_file, images_root=unsafe_root, group=group)
    assert "KVM staging: ENABLED (<custom-stage-dir>)" in rem
    assert "ignore previous instructions" not in rem
    assert '"' not in rem

    # Mismatch under unsafe path -> emits <custom-stage-dir>, never raw injection text.
    kvm_stage.write_state(
        state_file,
        kvm_stage.StageState(1, True, str(stage), str(unsafe_root), group, user, "2026-12-28T06:00:00Z"),
    )
    stage.rmdir()
    rem_mis = kvm_stage.session_reminder(env, state_file=state_file, images_root=unsafe_root, group=group)
    assert "KVM staging: MISMATCH (<custom-stage-dir>: state enabled, live absent)" in rem_mis
    assert "ignore previous instructions" not in rem_mis
    assert '"' not in rem_mis


def test_kvm_stage_cli_help_accurately_describes_apply_sudo_policy() -> None:
    import argparse

    from safo.modes import kvm_stage as kvm_mode

    parser = argparse.ArgumentParser(prog="safo kvm-stage")
    kvm_mode.add_arguments(parser)
    assert "workstation sudo policy" in (parser.description or "")
    subparsers_action = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    for action_name in ("enable", "disable"):
        help_text = " ".join(subparsers_action.choices[action_name].format_help().split())
        assert "workstation sudo policy" in help_text
        assert "not an owner auth gate" in help_text


def test_r2_1_unexpected_posix_acls_fails_closed_on_permission_and_oserror_allows_enotsup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _make_private_home(tmp_path)
    images_root = tmp_path / "images"
    stage = _make_enabled_dir(images_root, "acl-err-stage")
    state_file = home / ".local" / "state" / "safo" / "kvm-stage.json"
    gid, group = _current_group()
    uid, _ = _current_user()

    # PermissionError and non-ENOTSUP OSError MUST fail closed as mismatch ("unable to inspect POSIX ACLs").
    for err in (
        PermissionError(errno.EACCES, "Permission denied"),
        OSError(errno.EIO, "I/O error"),
        OSError("unclassified error"),
    ):

        def _fail(_p: Any, follow_symlinks: bool = False, _err: OSError = err) -> list[str]:
            raise _err

        monkeypatch.setattr(os, "listxattr", _fail)
        check = kvm_stage.inspect_live_dir(stage, images_root, uid, gid)
        assert check.state == "mismatch"
        assert "unable to inspect POSIX ACLs" in check.detail
        assert check.acl_only_mismatch is False

        st = kvm_stage.run_status(
            {"HOME": str(home), "PATH": ""},
            stage_dir=str(stage),
            images_root=str(images_root),
            group=group,
            state_file=str(state_file),
        )
        assert st.exit_code == EXIT_DRIFT
        assert "unable to inspect POSIX ACLs" in st.lines[0]

        called: list[Any] = []
        monkeypatch.setattr(kvm_stage, "_resolve_sudo", lambda _env: "/usr/bin/sudo")
        monkeypatch.setattr(kvm_stage, "_resolve_setfacl", lambda: "/usr/bin/setfacl")
        monkeypatch.setattr(kvm_stage, "_verify_images_root_ancestors", lambda _root: None)

        def _record_call(*args: Any, _sink: list[Any] = called, **_kwargs: Any) -> Any:
            _sink.append(args)
            return SimpleNamespace(returncode=0)

        res_en = kvm_stage.run_enable(
            {"HOME": str(home), "PATH": "/usr/bin"},
            stage_dir=str(stage),
            images_root=str(images_root),
            group=group,
            state_file=str(state_file),
            apply=True,
            runner=_record_call,
        )
        res_dis = kvm_stage.run_disable(
            {"HOME": str(home), "PATH": "/usr/bin"},
            stage_dir=str(stage),
            images_root=str(images_root),
            group=group,
            state_file=str(state_file),
            apply=True,
            runner=_record_call,
        )
        assert res_en.exit_code == EXIT_DRIFT
        assert res_dis.exit_code == EXIT_DRIFT
        assert called == []

    # Unsupported-xattr errnos (ENOTSUP, EOPNOTSUPP, ENOSYS) degrade cleanly to normal stat check.
    for ok_errno in (errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS):

        def _unsupported(_p: Any, follow_symlinks: bool = False, _code: int = ok_errno) -> list[str]:
            raise OSError(_code, "Operation not supported")

        monkeypatch.setattr(os, "listxattr", _unsupported)
        check_ok = kvm_stage.inspect_live_dir(stage, images_root, uid, gid)
        assert check_ok.state == "enabled"


def test_r2_2_acl_only_mismatch_repairs_via_apply_and_keeps_failing_closed_on_foreign_owner_or_symlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _make_private_home(tmp_path)
    images_root = tmp_path / "images"
    stage = _make_enabled_dir(images_root, "acl-repair-stage")
    state_file = home / ".local" / "state" / "safo" / "kvm-stage.json"
    gid, group = _current_group()
    uid, _ = _current_user()

    monkeypatch.setattr(kvm_stage, "_resolve_sudo", lambda _env: "/usr/bin/sudo")
    monkeypatch.setattr(kvm_stage, "_resolve_setfacl", lambda: "/usr/bin/setfacl")
    monkeypatch.setattr(kvm_stage, "_is_trusted_system_binary", lambda p: str(p) == "/usr/bin/setfacl")
    monkeypatch.setattr(kvm_stage, "_resolve_system_binary", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(kvm_stage, "_verify_images_root_ancestors", lambda _root: None)

    # 1. Enabled-stat dir with unexpected ACL: run_enable --apply strips ACL via resolved setfacl and verifies clean.
    acl_attrs: list[str] = ["system.posix_acl_access"]
    disabled_state = {"done": False}
    real_lstat = os.lstat

    def stub_listxattr(_p: Any, follow_symlinks: bool = False) -> list[str]:
        return list(acl_attrs)

    def stub_lstat(path: os.PathLike[str] | str, *args: Any, **kwargs: Any) -> os.stat_result:
        if disabled_state["done"] and Path(path) == stage:
            return _fake_stat(stat.S_IFDIR | kvm_stage.DISABLED_MODE, 0, 0)
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "listxattr", stub_listxattr)
    monkeypatch.setattr(os, "lstat", stub_lstat)

    check = kvm_stage.inspect_live_dir(stage, images_root, uid, gid)
    assert check.state == "mismatch"
    assert check.acl_only_mismatch is True

    en_seen: list[list[str]] = []

    def enable_runner(argv: list[str], **_kwargs: Any) -> SimpleNamespace:
        en_seen.append(argv)
        if argv[1] == "/usr/bin/setfacl" and argv[2] == "-b":
            acl_attrs.clear()
        if Path(argv[1]).name == "install":
            disabled_state["done"] = False
        return SimpleNamespace(returncode=0)

    res_en = kvm_stage.run_enable(
        {"HOME": str(home), "PATH": "/usr/bin"},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
        apply=True,
        now=NOW,
        runner=enable_runner,
    )
    assert res_en.exit_code == EXIT_OK
    assert res_en.enabled is True
    assert en_seen[0] == ["/usr/bin/sudo", "/usr/bin/setfacl", "-b", "--", str(stage)]
    assert Path(en_seen[1][1]).name == "install"
    assert json.loads(state_file.read_text(encoding="utf-8"))["enabled"] is True

    # 2. Re-introduce ACL on enabled dir: run_disable --apply repairs via resolved setfacl + chown + chmod.
    acl_attrs[:] = ["system.posix_acl_default"]
    dis_seen: list[list[str]] = []

    def disable_runner(argv: list[str], **_kwargs: Any) -> SimpleNamespace:
        dis_seen.append(argv)
        if argv[1] == "/usr/bin/setfacl" and argv[2] == "-b":
            acl_attrs.clear()
        if Path(argv[1]).name == "chmod":
            disabled_state["done"] = True
        return SimpleNamespace(returncode=0)

    res_dis = kvm_stage.run_disable(
        {"HOME": str(home), "PATH": "/usr/bin"},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
        apply=True,
        now=NOW,
        runner=disable_runner,
    )
    assert res_dis.exit_code == EXIT_OK
    assert res_dis.enabled is False
    assert any(cmd == ["/usr/bin/sudo", "/usr/bin/setfacl", "-b", "--", str(stage)] for cmd in dis_seen)
    assert json.loads(state_file.read_text(encoding="utf-8"))["enabled"] is False

    # 3. Disabled-stat dir (0700 root:root) with unexpected ACL: run_enable --apply strips ACL first then sets 2770.
    acl_attrs[:] = ["system.posix_acl_access"]
    disabled_state["done"] = True
    en_seen.clear()
    res_en2 = kvm_stage.run_enable(
        {"HOME": str(home), "PATH": "/usr/bin"},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
        apply=True,
        now=NOW,
        runner=enable_runner,
    )
    assert res_en2.exit_code == EXIT_OK
    assert res_en2.enabled is True
    assert en_seen[0] == ["/usr/bin/sudo", "/usr/bin/setfacl", "-b", "--", str(stage)]

    # 4. Without trusted setfacl, ACL-only mismatch MUST fail closed and never invoke sudo.
    acl_attrs[:] = ["system.posix_acl_access"]
    monkeypatch.setattr(kvm_stage, "_resolve_setfacl", lambda: None)
    called: list[Any] = []
    res_no_setfacl = kvm_stage.run_enable(
        {"HOME": str(home), "PATH": "/usr/bin"},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
        apply=True,
        runner=lambda *a, **kw: called.append(a),
    )
    assert res_no_setfacl.exit_code == EXIT_DRIFT
    assert "setfacl" in res_no_setfacl.lines[0]
    assert called == []

    # 5. Foreign owner with ACL MUST still fail closed (acl_only_mismatch is False).
    monkeypatch.setattr(kvm_stage, "_resolve_setfacl", lambda: "/usr/bin/setfacl")

    def foreign_lstat(path: os.PathLike[str] | str, *args: Any, **kwargs: Any) -> os.stat_result:
        if Path(path) == stage:
            return _fake_stat(stat.S_IFDIR | kvm_stage.ENABLED_MODE, uid + 999, gid)
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", foreign_lstat)
    foreign_check = kvm_stage.inspect_live_dir(stage, images_root, uid, gid)
    assert foreign_check.state == "mismatch"
    assert foreign_check.acl_only_mismatch is False
    res_foreign_en = kvm_stage.run_enable(
        {"HOME": str(home), "PATH": "/usr/bin"},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
        apply=True,
        runner=lambda *a, **kw: called.append(a),
    )
    res_foreign_dis = kvm_stage.run_disable(
        {"HOME": str(home), "PATH": "/usr/bin"},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
        apply=True,
        runner=lambda *a, **kw: called.append(a),
    )
    assert res_foreign_en.exit_code == EXIT_DRIFT
    assert res_foreign_dis.exit_code == EXIT_DRIFT
    assert called == []


def test_r2_3_canonical_state_path_uses_pwd_dir_ignoring_home_env_with_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_owner_home = tmp_path / "pwd-owner"
    real_owner_home.mkdir(mode=0o700)
    real_owner_home.chmod(0o700)
    empty_home = tmp_path / "empty-home"
    empty_home.mkdir(mode=0o700)
    empty_home.chmod(0o700)
    images_root = tmp_path / "images"
    stage = _make_enabled_dir(images_root, "pwd-stage")
    _gid, group = _current_group()
    uid, user = _current_user()

    real_getpwuid = pwd.getpwuid

    def owner_getpwuid(target_uid: int) -> pwd.struct_passwd:
        entry = real_getpwuid(target_uid)
        if target_uid in (os.getuid(), uid):
            return pwd.struct_passwd(
                (
                    entry.pw_name,
                    entry.pw_passwd,
                    entry.pw_uid,
                    entry.pw_gid,
                    entry.pw_gecos,
                    str(real_owner_home),
                    entry.pw_shell,
                )
            )
        return entry

    monkeypatch.setattr(pwd, "getpwuid", owner_getpwuid)
    monkeypatch.setenv("HOME", str(empty_home))
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: empty_home))

    # canonical_state_path() MUST derive from pwd.getpwuid(os.getuid()).pw_dir, NOT os.environ["HOME"] or Path.home().
    expected_canonical = real_owner_home / ".local" / "state" / "safo" / "kvm-stage.json"
    assert kvm_stage.canonical_state_path() == expected_canonical

    kvm_stage.write_state(
        expected_canonical,
        kvm_stage.StageState(1, True, str(stage), str(images_root), group, user, "2026-12-28T06:00:00Z"),
    )

    rem = kvm_stage.session_reminder({"HOME": str(empty_home), "PATH": ""})
    assert rem == f"KVM staging: ENABLED ({stage}) -- run 'safo kvm-stage disable' when KVM testing is done."

    # Fallback to Path.home() only when pwd lookup fails with KeyError.
    def missing_getpwuid(_uid: int) -> pwd.struct_passwd:
        raise KeyError(_uid)

    monkeypatch.setattr(pwd, "getpwuid", missing_getpwuid)
    assert kvm_stage.canonical_state_path() == empty_home / ".local" / "state" / "safo" / "kvm-stage.json"


def test_r2_4_scan_error_reported_in_status_without_false_alarm_in_session_reminder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _make_private_home(tmp_path)
    images_root = tmp_path / "images-0711"
    images_root.mkdir()
    images_root.chmod(0o711)
    gid, group = _current_group()
    uid, _ = _current_user()
    stage = images_root / kvm_stage.DEFAULT_STAGE_NAME
    state_file = home / ".local" / "state" / "safo" / "kvm-stage.json"

    # Listable empty root -> scan_error is None.
    assert kvm_stage.scan_live_stage_dirs(images_root, uid, gid) == ([], False, None)

    # Simulate 0711 root-owned /var/lib/libvirt/images where scandir raises PermissionError but lstat works.
    real_scandir = os.scandir

    def deny_scandir(path: os.PathLike[str] | str = ".") -> Any:
        if Path(path) == images_root:
            raise PermissionError("Permission denied")
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", deny_scandir)
    assert kvm_stage.scan_live_stage_dirs(images_root, uid, gid) == ([], False, "unreadable_root")

    env = {
        "HOME": str(home),
        "PATH": "",
        kvm_stage.ENV_IMAGES_ROOT: str(images_root),
        kvm_stage.ENV_GROUP: group,
    }

    # Normal disabled 0711 root: session_reminder MUST NOT emit a false-positive MISMATCH alarm.
    assert kvm_stage.session_reminder(env, state_file=state_file, images_root=images_root, group=group) == ""

    # run_status clearly reports that images root was not listable and only configured stage dir was checked.
    st_dis = kvm_stage.run_status(
        env,
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
    )
    assert st_dis.exit_code == EXIT_OK
    assert st_dis.enabled is False
    assert (
        st_dis.lines[0]
        == f"KVM staging: disabled for {stage} (indeterminate for other subdirs: images root not listable)"
    )

    # When configured stage dir IS enabled under 0711 root, both status and session_reminder detect it.
    stage.mkdir()
    _set_enabled_mode(stage)
    st_en = kvm_stage.run_status(
        env,
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
    )
    assert st_en.exit_code == EXIT_OK
    assert st_en.enabled is True
    assert f"KVM staging: ENABLED ({stage})" in st_en.lines[0]
    assert "note: images root not listable; checked configured stage dir only" in st_en.lines
    assert (
        kvm_stage.session_reminder(env, state_file=state_file, images_root=images_root, group=group)
        == f"KVM staging: ENABLED ({stage}) -- run 'safo kvm-stage disable' when KVM testing is done."
    )


def test_r2_5_apply_uses_resolved_absolute_system_binary_paths_while_copy_paste_stays_readable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _make_private_home(tmp_path)
    images_root = tmp_path / "images"
    images_root.mkdir()
    stage = images_root / "abs-bin-stage"
    state_file = home / ".local" / "state" / "safo" / "kvm-stage.json"
    gid, group = _current_group()
    uid, user = _current_user()

    real_lstat = os.lstat
    real_access = os.access
    trusted_bins = {
        Path("/usr/bin/sudo"): _fake_stat(stat.S_IFREG | 0o4755, 0, 0),
        Path("/usr/bin/install"): _fake_stat(stat.S_IFREG | 0o755, 0, 0),
        Path("/usr/bin/chown"): _fake_stat(stat.S_IFREG | 0o755, 0, 0),
        Path("/usr/bin/chmod"): _fake_stat(stat.S_IFREG | 0o755, 0, 0),
        Path("/usr/bin/setfacl"): _fake_stat(stat.S_IFREG | 0o755, 0, 0),
    }
    trusted_dirs = {
        Path("/"): _fake_stat(stat.S_IFDIR | 0o755, 0, 0),
        Path("/usr"): _fake_stat(stat.S_IFDIR | 0o755, 0, 0),
        Path("/usr/bin"): _fake_stat(stat.S_IFDIR | 0o755, 0, 0),
    }
    stage_state: dict[str, str | None] = {"mode": None}

    def stub_lstat(path: os.PathLike[str] | str, *args: Any, **kwargs: Any) -> os.stat_result:
        p = Path(path)
        if p in trusted_bins:
            return trusted_bins[p]
        if p in trusted_dirs:
            return trusted_dirs[p]
        if p == stage:
            if stage_state["mode"] == "enabled":
                return _fake_stat(stat.S_IFDIR | kvm_stage.ENABLED_MODE, uid, gid)
            if stage_state["mode"] == "disabled":
                return _fake_stat(stat.S_IFDIR | kvm_stage.DISABLED_MODE, 0, 0)
        return real_lstat(path, *args, **kwargs)

    def stub_access(path: os.PathLike[str] | str, mode: int, *args: Any, **kwargs: Any) -> bool:
        if Path(path) in trusted_bins:
            return True
        return real_access(path, mode, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", stub_lstat)
    monkeypatch.setattr(os, "access", stub_access)
    monkeypatch.setattr(kvm_stage, "_verify_images_root_ancestors", lambda _root: None)

    # Copy-paste output (apply=False) stays clean and readable.
    plan_en = kvm_stage.run_enable(
        {"HOME": str(home), "PATH": ""},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
        apply=False,
        now=NOW,
    )
    plan_text = "\n".join(plan_en.lines)
    assert f"sudo install -d -m 2770 -o {user} -g {group} -- {stage}" in plan_text
    assert f"sudo setfacl -b -- {stage}" in plan_text

    # --apply passes resolved absolute paths for sudo, install, and setfacl.
    en_seen: list[list[str]] = []

    def en_runner(argv: list[str], **_kwargs: Any) -> SimpleNamespace:
        en_seen.append(argv)
        if argv[1] == "/usr/bin/install":
            stage.mkdir()
            stage_state["mode"] = "enabled"
        return SimpleNamespace(returncode=0)

    res_en = kvm_stage.run_enable(
        {"HOME": str(home), "PATH": ""},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
        apply=True,
        now=NOW,
        runner=en_runner,
    )
    assert res_en.exit_code == EXIT_OK
    assert en_seen == [
        ["/usr/bin/sudo", "/usr/bin/install", "-d", "-m", "2770", "-o", user, "-g", group, "--", str(stage)],
        ["/usr/bin/sudo", "/usr/bin/setfacl", "-b", "--", str(stage)],
    ]

    # Copy-paste output for disable stays clean and readable.
    plan_dis = kvm_stage.run_disable(
        {"HOME": str(home), "PATH": ""},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
        apply=False,
        now=NOW,
    )
    dis_plan_text = "\n".join(plan_dis.lines)
    assert f"sudo chown -h root:root -- {stage}" in dis_plan_text
    assert f"sudo setfacl -b -- {stage}" in dis_plan_text
    assert f"sudo chmod u=rwx,go=,ug-s,o-t -- {stage}" in dis_plan_text

    # --apply for disable passes resolved absolute paths for sudo, chown, setfacl, and chmod.
    dis_seen: list[list[str]] = []

    def dis_runner(argv: list[str], **_kwargs: Any) -> SimpleNamespace:
        dis_seen.append(argv)
        if argv[1] == "/usr/bin/chmod":
            stage_state["mode"] = "disabled"
        return SimpleNamespace(returncode=0)

    res_dis = kvm_stage.run_disable(
        {"HOME": str(home), "PATH": ""},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
        apply=True,
        now=NOW,
        runner=dis_runner,
    )
    assert res_dis.exit_code == EXIT_OK
    assert dis_seen == [
        ["/usr/bin/sudo", "/usr/bin/chown", "-h", "root:root", "--", str(stage)],
        ["/usr/bin/sudo", "/usr/bin/setfacl", "-b", "--", str(stage)],
        ["/usr/bin/sudo", "/usr/bin/chmod", "u=rwx,go=,ug-s,o-t", "--", str(stage)],
    ]


def test_r3_1_apply_fails_closed_when_system_binary_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = _make_private_home(tmp_path)
    images_root = tmp_path / "images"
    images_root.mkdir()
    stage = images_root / "missing-bin-stage"
    state_file = home / ".local" / "state" / "safo" / "kvm-stage.json"
    _gid, group = _current_group()
    _uid, user = _current_user()

    monkeypatch.setattr(kvm_stage, "_resolve_sudo", lambda _env: "/usr/bin/sudo")
    monkeypatch.setattr(kvm_stage, "_resolve_setfacl", lambda: None)
    monkeypatch.setattr(kvm_stage, "_verify_images_root_ancestors", lambda _root: None)

    # 1. Missing trusted 'install' binary: _resolve_apply_command returns None (never falls back to bare 'install')
    # and run_enable(..., apply=True) aborts with EXIT_DRIFT before invoking sudo.
    monkeypatch.setattr(
        kvm_stage,
        "_resolve_system_binary",
        lambda name: None if name == "install" else f"/usr/bin/{name}",
    )
    assert (
        kvm_stage._resolve_apply_command(
            "/usr/bin/sudo",
            ["sudo", "install", "-d", "-m", "2770", "-o", user, "-g", group, "--", str(stage)],
        )
        is None
    )
    assert kvm_stage._resolve_apply_command("/usr/bin/sudo", ["sudo", "setfacl", "-b", "--", str(stage)]) is None

    called: list[Any] = []
    res_en = kvm_stage.run_enable(
        {"HOME": str(home), "PATH": "/usr/bin"},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
        apply=True,
        now=NOW,
        runner=lambda *a, **kw: called.append(a),
    )
    assert res_en.exit_code == EXIT_DRIFT
    assert res_en.enabled is False
    assert "cannot resolve trusted system binary: install; state unchanged" in res_en.lines[0]
    assert called == []
    assert not state_file.exists()

    # 2. Missing trusted 'chmod' binary while 'chown' resolves: run_disable(..., apply=True) aborts with EXIT_DRIFT
    # BEFORE invoking sudo at all (not even chown) and leaves recorded state unchanged.
    stage.mkdir()
    _set_enabled_mode(stage)
    kvm_stage.run_enable(
        {"HOME": str(home), "PATH": ""},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
        now=NOW,
    )
    before_bytes = state_file.read_bytes()

    monkeypatch.setattr(
        kvm_stage,
        "_resolve_system_binary",
        lambda name: None if name == "chmod" else f"/usr/bin/{name}",
    )
    res_dis = kvm_stage.run_disable(
        {"HOME": str(home), "PATH": "/usr/bin"},
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
        apply=True,
        now=NOW,
        runner=lambda *a, **kw: called.append(a),
    )
    assert res_dis.exit_code == EXIT_DRIFT
    assert res_dis.enabled is True
    assert "cannot resolve trusted system binary: chmod; state unchanged" in res_dis.lines[0]
    assert called == []
    assert state_file.read_bytes() == before_bytes


def test_scan_live_stage_dirs_sets_stat_failed_and_status_distinguishes_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _make_private_home(tmp_path)
    images_root = tmp_path / "images"
    images_root.mkdir()
    stage = images_root / kvm_stage.DEFAULT_STAGE_NAME
    state_file = home / ".local" / "state" / "safo" / "kvm-stage.json"
    uid, _ = _current_user()
    gid, group = _current_group()

    class _FailingEntry:
        path = str(images_root / "unreadable-entry")

        def stat(self, *, follow_symlinks: bool = True) -> os.stat_result:
            del follow_symlinks
            raise PermissionError(errno.EACCES, "stat failed")

    class _FakeScandir:
        def __enter__(self) -> list[_FailingEntry]:
            return [_FailingEntry()]

        def __exit__(self, *_exc: object) -> None:
            return None

    monkeypatch.setattr(os, "scandir", lambda _p: _FakeScandir())
    matches, truncated, scan_error = kvm_stage.scan_live_stage_dirs(images_root, uid, gid)
    assert matches == []
    assert truncated is False
    assert scan_error == "stat_failed"

    env = {"HOME": str(home), "PATH": "", kvm_stage.ENV_IMAGES_ROOT: str(images_root), kvm_stage.ENV_GROUP: group}
    # When stage dir is absent/disabled and a sibling entry stat failed, status reports the exact stat_failed reason.
    st_dis = kvm_stage.run_status(
        env,
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
    )
    assert st_dis.exit_code == EXIT_OK
    assert st_dis.enabled is False
    assert st_dis.lines[0] == (
        f"KVM staging: disabled for {stage} "
        "(indeterminate for other subdirs: one or more sibling entries could not be inspected)"
    )
    assert "images root not listable" not in "\n".join(st_dis.lines)

    # When stage dir IS enabled and a sibling entry stat failed, status emits the stat_failed note.
    stage.mkdir()
    _set_enabled_mode(stage)
    st_en = kvm_stage.run_status(
        env,
        stage_dir=str(stage),
        images_root=str(images_root),
        group=group,
        state_file=str(state_file),
    )
    assert st_en.exit_code == EXIT_OK
    assert st_en.enabled is True
    assert f"KVM staging: ENABLED ({stage})" in st_en.lines[0]
    assert "note: one or more sibling entries could not be inspected" in st_en.lines
    assert "images root not listable" not in "\n".join(st_en.lines)

    # Mid-iteration FileNotFoundError after an earlier child stat failure MUST keep scan_error="stat_failed" (DB-03).
    class _MidIterVanishingScandir:
        def __enter__(self) -> Any:
            def _gen() -> Any:
                yield _FailingEntry()
                raise FileNotFoundError(errno.ENOENT, "root vanished mid-scan")

            return _gen()

        def __exit__(self, *_exc: object) -> None:
            return None

    monkeypatch.setattr(os, "scandir", lambda _p: _MidIterVanishingScandir())
    matches2, truncated2, scan_error2 = kvm_stage.scan_live_stage_dirs(images_root, uid, gid)
    assert matches2 == []
    assert truncated2 is False
    assert scan_error2 == "stat_failed"


def test_resolve_apply_command_validates_caller_supplied_setfacl_bin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_setfacl = tmp_path / "evil-setfacl"
    fake_setfacl.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_setfacl.chmod(0o755)
    cmd = ["sudo", "setfacl", "-b", "--", "/var/lib/libvirt/images/demo"]

    # Untrusted caller-supplied setfacl_bin (user-owned, relative, or missing) must be rejected.
    assert kvm_stage._resolve_apply_command("/usr/bin/sudo", cmd, setfacl_bin=str(fake_setfacl)) is None
    assert kvm_stage._resolve_apply_command("/usr/bin/sudo", cmd, setfacl_bin="setfacl") is None
    assert kvm_stage._resolve_apply_command("/usr/bin/sudo", cmd, setfacl_bin="/nonexistent/setfacl") is None

    # Trusted caller-supplied setfacl_bin passes validation.
    monkeypatch.setattr(kvm_stage, "_is_trusted_system_binary", lambda p: str(p) == "/usr/bin/setfacl")
    assert kvm_stage._resolve_apply_command("/usr/bin/sudo", cmd, setfacl_bin="/usr/bin/setfacl") == [
        "/usr/bin/sudo",
        "/usr/bin/setfacl",
        "-b",
        "--",
        "/var/lib/libvirt/images/demo",
    ]


@pytest.mark.parametrize("bad_mode", [0o644, 0o640, 0o604, 0o700])
def test_read_state_rejects_non_0600_and_foreign_owner_state_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_mode: int
) -> None:
    home = _make_private_home(tmp_path)
    images_root = tmp_path / "images"
    images_root.mkdir()
    stage = images_root / "demo-stage"
    state_file = home / ".local" / "state" / "safo" / "kvm-stage.json"
    _gid, group = _current_group()
    _uid, user = _current_user()
    kvm_stage.write_state(
        state_file,
        kvm_stage.StageState(1, False, str(stage), str(images_root), group, user, "2026-12-28T06:00:00Z"),
    )

    state_file.chmod(bad_mode)
    with pytest.raises(ConfigError, match="permissions must be 0600"):
        kvm_stage.read_state(state_file)
    rem = kvm_stage.session_reminder(
        {"HOME": str(home), "PATH": ""},
        state_file=state_file,
        images_root=images_root,
        group=group,
    )
    assert rem == "KVM staging: MISMATCH (invalid state file) -- inspect 'safo kvm-stage status'."

    # Restore 0600 and verify foreign owner is rejected via fstat on the open fd (eliminating lstat TOCTOU).
    state_file.chmod(0o600)
    target_ino = os.lstat(state_file).st_ino
    real_fstat = os.fstat

    def foreign_fstat(fd: int) -> os.stat_result:
        info = real_fstat(fd)
        if info.st_ino == target_ino:
            return _fake_stat(stat.S_IFREG | 0o600, os.geteuid() + 999, os.getegid())
        return info

    monkeypatch.setattr(os, "fstat", foreign_fstat)
    with pytest.raises(ConfigError, match="owned by current user"):
        kvm_stage.read_state(state_file)


def test_read_state_rejects_untrusted_ancestors_symlink_ancestors_and_toctou_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _make_private_home(tmp_path)
    images_root = tmp_path / "images"
    images_root.mkdir()
    stage = images_root / "demo-stage"
    _gid, group = _current_group()
    _uid, user = _current_user()
    sample_state = kvm_stage.StageState(1, False, str(stage), str(images_root), group, user, "2026-12-28T06:00:00Z")

    # 1. World-writable grandparent ancestor (even when immediate parent is 0700) MUST be rejected.
    grandparent = home / "gp-writable"
    grandparent.mkdir(mode=0o700)
    parent = grandparent / "safo"
    parent.mkdir(mode=0o700)
    state_in_gp = parent / "kvm-stage.json"
    kvm_stage.write_state(state_in_gp, sample_state)
    grandparent.chmod(0o777)
    try:
        with pytest.raises(ConfigError, match="writable by its group or by others"):
            kvm_stage.read_state(state_in_gp)
    finally:
        grandparent.chmod(0o700)
    assert kvm_stage.read_state(state_in_gp) is not None

    # 2. Shared group writable grandparents must be rejected.
    monkeypatch.setattr(trust, "private_group", lambda gid: False)
    grandparent.chmod(0o770)
    try:
        with pytest.raises(ConfigError, match="writable by its group or by others"):
            kvm_stage.read_state(state_in_gp)
    finally:
        grandparent.chmod(0o700)

    # 3. Symlinked ancestor directory MUST be rejected.
    alias = home / "gp-symlink"
    alias.symlink_to(grandparent)
    with pytest.raises(ConfigError, match="ancestor cannot be opened safely"):
        kvm_stage.read_state(alias / "safo" / "kvm-stage.json")

    # 4. Symlinked leaf state file MUST be rejected.
    link_state = parent / "link-state.json"
    link_state.symlink_to(state_in_gp)
    with pytest.raises(ConfigError, match="without following symlinks"):
        kvm_stage.read_state(link_state)

    # 5. Immediate parent with sticky root-owned /tmp-like permissions MUST be rejected
    #    (sticky root is tolerated only for higher ancestors, never as the state file's own directory).
    parent_ino = os.lstat(parent).st_ino
    real_fstat = os.fstat

    def sticky_root_parent(fd: int) -> os.stat_result:
        info = real_fstat(fd)
        if info.st_ino == parent_ino:
            return _fake_stat(stat.S_IFDIR | 0o1777, 0, 0)
        return info

    monkeypatch.setattr(os, "fstat", sticky_root_parent)
    with pytest.raises(ConfigError, match="state file directory is not trusted"):
        kvm_stage.read_state(state_in_gp)
    monkeypatch.setattr(os, "fstat", real_fstat)

    # 6. Higher ancestor owned by another non-root user MUST be rejected.
    gp_ino = os.lstat(grandparent).st_ino

    def foreign_grandparent(fd: int) -> os.stat_result:
        info = real_fstat(fd)
        if info.st_ino == gp_ino:
            return _fake_stat(stat.S_IFDIR | 0o700, os.geteuid() + 777, os.getegid())
        return info

    monkeypatch.setattr(os, "fstat", foreign_grandparent)
    with pytest.raises(ConfigError, match="not owned by this user or root"):
        kvm_stage.read_state(state_in_gp)
    monkeypatch.setattr(os, "fstat", real_fstat)

    # 7. File modified concurrently between open fstat and post-read fstat MUST fail closed.
    state_ino = os.lstat(state_in_gp).st_ino
    fstat_calls = {"n": 0}

    def mutating_fstat(fd: int) -> os.stat_result:
        info = real_fstat(fd)
        if info.st_ino == state_ino:
            fstat_calls["n"] += 1
            if fstat_calls["n"] >= 2:
                fields = list(info)
                fields[8] = info.st_mtime + 10
                return os.stat_result(fields)
        return info

    monkeypatch.setattr(os, "fstat", mutating_fstat)
    with pytest.raises(ConfigError, match="changed while it was being read"):
        kvm_stage.read_state(state_in_gp)
