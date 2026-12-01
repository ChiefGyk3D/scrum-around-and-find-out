# SPDX-License-Identifier: Apache-2.0
"""The merge credential is only given to a trusted system executable."""

import os
from pathlib import Path
from unittest.mock import patch

import pytest

from safo import credentials, trust


def executable(directory: Path, mode: int = 0o755) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "gh"
    path.write_text("#!/bin/sh\nexit 0\n")
    path.chmod(mode)
    return path


def test_ignores_caller_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    attacker = executable(tmp_path / "attacker")
    good = executable(tmp_path / "system")
    monkeypatch.setenv("PATH", str(attacker.parent))
    monkeypatch.setattr(trust, "SYSTEM_EXECUTABLE_DIRS", (str(good.parent),))
    assert trust.trusted_executable("gh") == str(good)


@pytest.mark.parametrize("mode", [0o775, 0o757])
def test_writable_file_skipped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: int) -> None:
    bad = executable(tmp_path / "bad", mode)
    good = executable(tmp_path / "good")
    monkeypatch.setattr(trust, "SYSTEM_EXECUTABLE_DIRS", (str(bad.parent), str(good.parent)))
    assert trust.trusted_executable("gh") == str(good)


def test_writable_directory_skipped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bad = executable(tmp_path / "bad")
    bad.parent.chmod(0o775)
    good = executable(tmp_path / "good")
    monkeypatch.setattr(trust, "SYSTEM_EXECUTABLE_DIRS", (str(bad.parent), str(good.parent)))
    assert trust.trusted_executable("gh") == str(good)


def test_foreign_owner_skipped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bad = executable(tmp_path / "bad")
    monkeypatch.setattr(trust, "SYSTEM_EXECUTABLE_DIRS", (str(bad.parent),))
    judge = trust._judge

    def foreign_owner(info: os.stat_result, *, allow_root: bool = False) -> None:
        values = list(info)
        values[4] = 123456789
        judge(os.stat_result(values), allow_root=allow_root)

    monkeypatch.setattr(trust, "_judge", foreign_owner)
    assert trust.trusted_executable("gh") is None


def test_symlink_to_writable_directory_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = executable(tmp_path / "writable")
    target.parent.chmod(0o777)
    system = tmp_path / "system"
    system.mkdir()
    (system / "gh").symlink_to(target)
    monkeypatch.setattr(trust, "SYSTEM_EXECUTABLE_DIRS", (str(system),))
    assert trust.trusted_executable("gh") is None


def test_explicit_gh_never_searches_path(tmp_path: Path) -> None:
    gh = executable(tmp_path / "system")
    with patch.object(credentials, "find_gh", side_effect=AssertionError("PATH searched")):
        assert credentials.from_gh({"PATH": "/hostile"}, executable=str(gh)) is None
