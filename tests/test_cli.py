# SPDX-License-Identifier: Apache-2.0
"""The command line: argument handling and error reporting."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from cliutil import BOARD, run_cli
from fakegh import FakeGitHub
from safo.cli import main
from safo.graphql import Client
from safo.modes import load_all
from world import DATA, build_world


def test_every_registered_mode_is_in_the_help(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["--help"])
    text = capsys.readouterr().out
    assert load_all()
    for mode in load_all():
        assert mode in text


def test_a_bad_board_is_exit_2_with_the_key_named() -> None:
    code, _, err = run_cli("--board", str(DATA / "missing.yaml"), "audit")
    assert code == 2 and err.startswith("error: ") and "cannot read the board file" in err


def test_missing_default_board_explains_lookup_without_home_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    home = tmp_path / "home"
    code, _, err = run_cli("audit", env={"HOME": str(home)})
    assert code == 2
    assert "board.yaml: cannot read the board file (No such file or directory)" in err
    assert "looked for --board, then $SAFO_BOARD, then $SAFO_PROJECT_URL, then ./board.yaml" in err
    assert "--board <" not in err and str(home) not in err


def test_missing_default_board_suggests_existing_home_board(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    home = tmp_path / "home"
    board = home / ".config" / "safo" / "board.yaml"
    board.parent.mkdir(parents=True)
    board.write_text("placeholder")
    code, _, err = run_cli("audit", env={"HOME": str(home)})
    assert code == 2
    assert f"to use it: --board {board}" in err


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read files without permissions")
def test_unreadable_default_board_suggests_existing_home_board(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    default_board = tmp_path / "board.yaml"
    default_board.write_text("placeholder")
    default_board.chmod(0o000)
    home_board = tmp_path / "home" / ".config" / "safo" / "board.yaml"
    home_board.parent.mkdir(parents=True)
    home_board.write_text("placeholder")
    code, _, err = run_cli("audit", env={"HOME": str(tmp_path / "home")})
    assert code == 2
    assert "looked for --board, then $SAFO_BOARD, then $SAFO_PROJECT_URL, then ./board.yaml" in err
    assert f"to use it: --board {home_board}" in err


def test_default_board_directory_explains_lookup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "board.yaml").mkdir()
    code, _, err = run_cli("audit", env={"HOME": str(tmp_path / "home")})
    assert code == 2
    assert "looked for --board, then $SAFO_BOARD, then $SAFO_PROJECT_URL, then ./board.yaml" in err


def test_missing_explicit_board_message_is_unchanged(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    board = tmp_path / "missing.yaml"
    code, _, err = run_cli("--board", str(board), "audit", env={"HOME": str(tmp_path / "home")})
    assert code == 2
    assert err == f"error: {board}: cannot read the board file (No such file or directory)\n"


def test_readable_default_board_loads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "board.yaml").write_text((DATA / "board.yaml").read_text())
    code, _, err = run_cli("audit", env={"HOME": str(tmp_path / "home")})
    assert code == 2 and "set SAFO_TOKEN" in err


def test_invalid_default_board_keeps_validation_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "board.yaml").write_text((DATA / "board.yaml").read_text().replace("version: 1", "version: 2"))
    home = tmp_path / "home"
    board = home / ".config" / "safo" / "board.yaml"
    board.parent.mkdir(parents=True)
    board.write_text("placeholder")
    code, _, err = run_cli("audit", env={"HOME": str(home)})
    assert code == 2
    assert err == "error: board.yaml: version: only version 1 is supported\n"
    assert "looked for" not in err and "--board" not in err


def test_under_github_actions_the_error_is_an_annotation() -> None:
    code, _, err = run_cli("--board", str(DATA / "missing.yaml"), "audit", env={"GITHUB_ACTIONS": "true"})
    assert code == 2 and err.startswith("::error title=safo::")


def test_no_token_is_exit_2_and_says_what_to_set() -> None:
    code, _, err = run_cli("--board", BOARD, "audit")
    assert code == 2 and "set SAFO_TOKEN" in err


def test_a_refused_token_is_exit_2_and_never_prints_the_token(fake: FakeGitHub, sleeps: list[float]) -> None:
    build_world(fake)
    bad = Client("wrong-token-sentinel", fake.url, sleep=sleeps.append)
    code, out, err = run_cli("--board", BOARD, "audit", client=bad)
    assert code == 2 and err.startswith("error: ")
    assert "wrong-token-sentinel" not in out + err and "Traceback" not in err


def test_a_failed_items_listing_is_exit_2_not_clean(fake: FakeGitHub, client: Client) -> None:
    from fakegh.core import Fault

    build_world(fake)
    fake.faults.append(Fault(status=500, op="ProjectItems", times=50))
    code, out, err = run_cli("--board", BOARD, "audit", client=client)
    assert code == 2 and err.startswith("error: ")
    assert "Traceback" not in err and "clean" not in out
