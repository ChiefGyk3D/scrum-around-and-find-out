# SPDX-License-Identifier: Apache-2.0
"""Runner and guard directory policies on a private-group workstation."""

import os
from pathlib import Path

import pytest

from safo import codexrun, guardlog, idea_gate_io, rmguard, trust, wrapper
from safo import runner_check as rc
from safo.errors import SafoError


@pytest.fixture(autouse=True)
def private_group_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    original = os.lstat

    def metadata(path: str | os.PathLike[str], *, dir_fd: int | None = None) -> os.stat_result:
        info = original(path, dir_fd=dir_fd)
        if Path(path) in tmp_path.parents:
            # Model a normal root and sticky /tmp even in a user namespace.
            fields = list(info)
            fields[4] = 0
            return os.stat_result(fields)
        return info

    monkeypatch.setattr(os, "lstat", metadata)
    monkeypatch.setattr(Path, "lstat", metadata)
    monkeypatch.setattr(trust, "private_group", lambda gid: True)


@pytest.mark.parametrize("xdg", [True, False])
def test_runner_accepts_only_private_group_ancestors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, xdg: bool
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    container = (tmp_path if xdg else home) / ".config"
    cfg = container / "safo"
    cfg.mkdir(parents=True)
    (cfg / "public-owners").write_text("example\n", encoding="utf-8")
    env = {"HOME": str(home)}
    if xdg:
        env["XDG_CONFIG_HOME"] = str(container)
    container.chmod(0o775)
    cfg.chmod(0o775)
    assert rc._config_lines(env, "public-owners")[0] == "ok"
    cfg.chmod(0o700)
    monkeypatch.setattr(trust, "private_group", lambda gid: False)
    assert rc._config_lines(env, "public-owners")[0] == "bad"
    monkeypatch.setattr(trust, "private_group", lambda gid: True)
    container.chmod(0o777)
    assert rc._config_lines(env, "public-owners")[0] == "bad"
    container.chmod(0o775)
    (cfg / "public-owners").chmod(0o664)
    assert rc._config_lines(env, "public-owners")[0] == "bad"
    (cfg / "public-owners").chmod(0o600)
    target = container.rename(container.with_name("actual"))
    container.symlink_to(target)
    assert rc._config_lines(env, "public-owners")[0] == "bad"


def test_gh_home_accepts_upg_but_config_stays_strict(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    cfg = home / "cfg"
    cfg.mkdir(parents=True)
    home.chmod(0o775)
    cfg.chmod(0o775)
    env = {"HOME": str(home), "GH_CONFIG_DIR": str(cfg)}
    assert "GH_CONFIG_DIR" not in idea_gate_io.child_env(env, "gh")
    cfg.chmod(0o700)
    assert idea_gate_io.child_env(env, "gh")["GH_CONFIG_DIR"] == str(cfg)
    monkeypatch.setattr(trust, "private_group", lambda gid: False)
    with pytest.raises(SafoError, match="HOME"):
        idea_gate_io.child_env(env, "gh")
    home.chmod(0o700)
    home.symlink_to(home.rename(tmp_path / "real"))
    with pytest.raises(SafoError, match="HOME"):
        idea_gate_io.child_env(env, "gh")


def test_wrapper_accepts_private_ancestor_but_keeps_scratch_strict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    ancestor = home / wrapper.SCRATCH_PARENT[0]
    ancestor.mkdir(parents=True)
    ancestor.chmod(0o775)
    scratch = Path(wrapper.scratch_root(str(home)))
    assert scratch.stat().st_mode & 0o777 == 0o700
    scratch.chmod(0o775)
    with pytest.raises(wrapper.WrapperError):
        wrapper.scratch_root(str(home))
    assert scratch.stat().st_mode & 0o777 == 0o775
    scratch.chmod(0o700)
    monkeypatch.setattr(trust, "private_group", lambda gid: False)
    with pytest.raises(wrapper.WrapperError):
        wrapper.scratch_root(str(home))


@pytest.mark.parametrize(
    ("mode", "private", "linked", "allowed"),
    [(0o775, True, False, True), (0o775, False, False, False), (0o777, True, False, False), (0o755, True, True, False)],
)
def test_guard_state_and_runner_binary_ancestors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: int, private: bool, linked: bool, allowed: bool
) -> None:
    monkeypatch.setattr(trust, "private_group", lambda gid: private)
    parent = tmp_path / "parent"
    state = parent / "state"
    state.mkdir(parents=True, mode=0o700)
    binary = parent / "runner"
    binary.touch(mode=0o700)
    parent.chmod(mode)
    if linked:
        parent.symlink_to(parent.rename(tmp_path / "real"))
    assert guardlog.trusted_dir(state) is allowed
    if allowed:
        assert codexrun.trusted_binary(str(binary), "runner") == str(binary)
        state.chmod(0o775)
        assert not guardlog.trusted_dir(state)
        binary.chmod(0o775)
    with pytest.raises(codexrun.CodexRunError):
        codexrun.trusted_binary(str(binary), "runner")


def test_guard_python_directory_chain(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Model a workstation PATH entry outside the temporary area, including on CI.
    original = os.lstat

    def workstation(path: str) -> os.stat_result:
        info = original(path)
        if Path(path) in tmp_path.parents:
            fields = list(info)
            fields[0] = info.st_mode & ~0o022
            return os.stat_result(fields)
        return info

    monkeypatch.setattr(os, "lstat", workstation)
    monkeypatch.setattr(rmguard, "_UNTRUSTED_PATH_TMP_ROOTS", ())
    monkeypatch.setattr(rmguard, "_UNTRUSTED_PATH_TMP_PREFIXES", ())
    parent = tmp_path / "parent"
    folder = parent / "bin"
    folder.mkdir(parents=True)
    (folder / "python3").touch(mode=0o700)
    monkeypatch.setenv("PATH", str(folder))
    zones = rmguard.Zones(str(tmp_path))
    parent.chmod(0o775)
    assert rmguard._safe_python_path_env(zones, None, "python3")
    monkeypatch.setattr(trust, "private_group", lambda gid: False)
    assert not rmguard._safe_python_path_env(zones, None, "python3")
    parent.chmod(0o777)
    monkeypatch.setattr(trust, "private_group", lambda gid: True)
    assert not rmguard._safe_python_path_env(zones, None, "python3")
