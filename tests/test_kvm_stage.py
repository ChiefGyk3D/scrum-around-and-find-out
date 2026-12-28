# SPDX-License-Identifier: Apache-2.0
"""Tests for `safo kvm-stage` and its SessionStart reminder."""

from __future__ import annotations

import datetime as dt
import grp
import io
import json
import os
import pwd
import stat
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from safo import kvm_stage
from safo.cli import main
from safo.errors import EXIT_DRIFT, EXIT_OK, ConfigError

NOW = dt.datetime(2026, 12, 28, 6, 0, 0, tzinfo=dt.UTC)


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


def _make_enabled_dir(images_root: Path, name: str = "demo-stage") -> Path:
    images_root.mkdir(parents=True, exist_ok=True)
    stage = images_root / name
    stage.mkdir()
    os.chmod(stage, kvm_stage.ENABLED_MODE)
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
        os.chmod(stage, kvm_stage.ENABLED_MODE)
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
    assert seen_argv[0][1:5] == ["install", "-d", "-m", "2770"]
    assert state_file.is_file()
    assert stat.S_IMODE(os.lstat(state_file).st_mode) == 0o600


def test_enable_apply_fails_closed_if_post_stat_mismatches(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(kvm_stage, "_resolve_sudo", lambda _env: "/usr/bin/sudo")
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
    os.chmod(real_target, kvm_stage.ENABLED_MODE)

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
    ran: list[list[str]] = []

    def fake_runner(argv: list[str], **_kwargs: Any) -> SimpleNamespace:
        ran.append(argv)
        if "chmod" in argv:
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
    assert any("chown" in cmd for cmd in ran)
    assert any("chmod" in cmd for cmd in ran)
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
    os.chmod(outside, kvm_stage.ENABLED_MODE)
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
    os.chmod(stage, kvm_stage.ENABLED_MODE)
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
    os.chmod(stage, kvm_stage.ENABLED_MODE)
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
        assert kvm_stage.scan_live_stage_dirs(images_root, uid, gid) == []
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
    assert kvm_stage.scan_live_stage_dirs(images_root, uid, gid) == []
    rem2 = kvm_stage.session_reminder(env)
    assert rem2 == f"KVM staging: ENABLED ({default_stage}) -- run 'safo kvm-stage disable' when KVM testing is done."


def test_resolve_sudo_prefers_trusted_paths_and_rejects_untrusted_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    evil_bin = tmp_path / "evil-bin"
    evil_bin.mkdir(mode=0o700)
    fake_sudo = evil_bin / "sudo"
    fake_sudo.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_sudo.chmod(0o755)

    # Even if trusted system paths are absent, non-root PATH directories are rejected.
    monkeypatch.setattr(kvm_stage, "_TRUSTED_SUDO_PATHS", ())
    assert kvm_stage._resolve_sudo({"PATH": str(evil_bin)}) is None

    # With trusted root-owned /usr/bin/sudo present, it is preferred over evil_bin first in PATH.
    real_stat = os.stat
    real_lstat = os.lstat
    real_access = os.access
    trusted_root_dir = Path("/usr/bin")
    trusted_sudo = Path("/usr/bin/sudo")
    fallback_dir = Path("/usr/local/bin")
    fallback_sudo = fallback_dir / "sudo"
    writable_root_dir = Path("/opt/writable-bin")
    writable_sudo = writable_root_dir / "sudo"

    fake_entries: dict[Path, os.stat_result] = {
        trusted_root_dir: _fake_stat(stat.S_IFDIR | 0o755, 0, 0),
        trusted_sudo: _fake_stat(stat.S_IFREG | 0o4755, 0, 0),
        fallback_dir: _fake_stat(stat.S_IFDIR | 0o755, 0, 0),
        fallback_sudo: _fake_stat(stat.S_IFREG | 0o4755, 0, 0),
        writable_root_dir: _fake_stat(stat.S_IFDIR | 0o775, 0, 0),
        writable_sudo: _fake_stat(stat.S_IFREG | 0o4755, 0, 0),
    }

    def stub_stat(path: os.PathLike[str] | str, *args: Any, **kwargs: Any) -> os.stat_result:
        p = Path(path)
        if p in fake_entries:
            return fake_entries[p]
        return real_stat(path, *args, **kwargs)

    def stub_lstat(path: os.PathLike[str] | str, *args: Any, **kwargs: Any) -> os.stat_result:
        p = Path(path)
        if p in fake_entries:
            return fake_entries[p]
        return real_lstat(path, *args, **kwargs)

    def stub_access(path: os.PathLike[str] | str, mode: int, *args: Any, **kwargs: Any) -> bool:
        p = Path(path)
        if p in (trusted_sudo, fallback_sudo, writable_sudo):
            return True
        return real_access(path, mode, *args, **kwargs)

    monkeypatch.setattr(os, "stat", stub_stat)
    monkeypatch.setattr(os, "lstat", stub_lstat)
    monkeypatch.setattr(os, "access", stub_access)
    monkeypatch.setattr(kvm_stage, "_TRUSTED_SUDO_PATHS", (trusted_sudo, Path("/bin/sudo")))

    resolved = kvm_stage._resolve_sudo({"PATH": f"{evil_bin}{os.pathsep}{fallback_dir}"})
    assert resolved == str(trusted_sudo)

    # When trusted system paths are absent, PATH fallback skips non-root and group-writable dirs
    # and only accepts root-owned non-writable absolute directories.
    monkeypatch.setattr(kvm_stage, "_TRUSTED_SUDO_PATHS", ())
    assert kvm_stage._resolve_sudo({"PATH": f"{evil_bin}{os.pathsep}{writable_root_dir}"}) is None
    assert kvm_stage._resolve_sudo(
        {"PATH": f"{evil_bin}{os.pathsep}{writable_root_dir}{os.pathsep}{fallback_dir}"}
    ) == str(fallback_sudo)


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

    res = kvm_stage.run_disable(
        {"HOME": str(home), "PATH": ""},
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
