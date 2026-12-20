# SPDX-License-Identifier: Apache-2.0
"""`safo ratebudget` and `safo card` are subcommands that wrap the standalone entry points (#357 follow-up)."""

from __future__ import annotations

from pathlib import Path

import pytest

from localcli import cli, tool
from safo import boardmap, card_cli, ratebudget_cli
from safo.errors import ConfigError
from safo.modes import load_all
from safo.modes.hooks import TOP_LEVEL_COMMANDS

CARD = ("example/repo#5", "Epic=Guard", "--item-id", "123", "--dry-run")


def test_both_names_are_registered_and_in_the_guards_static_list() -> None:
    assert {"ratebudget", "card"} <= set(load_all())
    assert {"ratebudget", "card"} <= set(TOP_LEVEL_COMMANDS)


def test_safo_ratebudget_prints_what_safo_ratebudget_prints(tmp_path: Path) -> None:
    # two homes: the unknown-account note is said once per home, so the second call in one home would be shorter
    via = cli("ratebudget", home=tmp_path / "a")
    assert via == tool(ratebudget_cli.main, home=tmp_path / "b") and via[1].startswith("ratebudget:")


def test_safo_ratebudget_takes_the_same_options(tmp_path: Path) -> None:
    code, out, _ = cli("ratebudget", "--by-caller", "--json", home=tmp_path)
    assert code == 0 and out.startswith("{")


def test_safo_card_dry_run_prints_the_request_and_sends_nothing(tmp_path: Path) -> None:
    via = cli("card", *CARD, home=tmp_path / "a")
    alone = tool(card_cli.main, *CARD, home=tmp_path / "b")
    assert via[0] == alone[0] == 0, (via, alone)
    assert "PATCH" in via[1] and via[1] == alone[1]


def test_safo_card_without_an_issue_is_a_usage_error(tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as stop:
        cli("card", home=tmp_path)
    assert stop.value.code == 2


def card_board(tmp_path: Path, number: int, owner_type: str = "user") -> Path:
    source = Path(__file__).parent / "data" / "board.yaml"
    text = source.read_text().replace(
        "owner: acme\n  owner_type: organization\n  number: 1",
        f"owner: ChiefGyk3D\n  owner_type: {owner_type}\n  number: {number}",
    )
    path = tmp_path / "chosen.yaml"
    path.write_text(text)
    return path


@pytest.mark.parametrize("dry", [True, False])
def test_card_refuses_mismatched_project_before_changes_or_transport(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, dry: bool
) -> None:
    monkeypatch.chdir(tmp_path)
    board_file = card_board(tmp_path, 13)
    home = tmp_path / "home"
    map_path = boardmap.map_path({"HOME": str(home)})
    boardmap.save(boardmap.default_map(), map_path)
    before = map_path.read_bytes()
    calls: list[tuple[object, ...]] = []

    def transport(*args: object) -> boardmap.Reply:
        calls.append(args)
        return boardmap.Reply(True, b"{}")

    monkeypatch.setattr(boardmap, "gh_transport", lambda *a, **k: transport)
    options = ("--dry-run",) if dry else ()
    code, out, err = cli(
        "--board",
        str(board_file),
        "card",
        "--item-id",
        "99",
        "--option",
        "Kind:Task=12345678",
        *options,
        "example/repo#1",
        "Kind=Task",
        home=home,
    )
    assert code == ConfigError.exit_code
    assert (
        "the board file names project users/ChiefGyk3D/projectsV2/13 but the card map is for "
        "users/ChiefGyk3D/projectsV2/3; run safo card with a map for that project (this card edit was not sent)" in err
    )
    assert "PATCH" not in out
    assert calls == []
    assert map_path.read_bytes() == before


@pytest.mark.parametrize("dry", [True, False])
def test_card_refuses_board_without_project_number_before_changes_or_transport(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, dry: bool
) -> None:
    monkeypatch.chdir(tmp_path)
    board_file = card_board(tmp_path, 13)
    board_file.write_text(board_file.read_text().replace("  number: 13\n", ""))
    home = tmp_path / "home"
    map_path = boardmap.map_path({"HOME": str(home)})
    boardmap.save(boardmap.default_map(), map_path)
    before = map_path.read_bytes()
    calls: list[tuple[object, ...]] = []

    def transport(*args: object) -> boardmap.Reply:
        calls.append(args)
        return boardmap.Reply(True, b"{}")

    monkeypatch.setattr(boardmap, "gh_transport", lambda *a, **k: transport)
    options = ("--dry-run",) if dry else ()
    code, out, err = cli(
        "--board",
        str(board_file),
        "card",
        "--item-id",
        "99",
        "--option",
        "Kind:Task=12345678",
        *options,
        "example/repo#1",
        "Kind=Task",
        home=home,
    )
    assert code == ConfigError.exit_code
    assert (
        "project.number is not set; run `safo bootstrap` to create the project, then write its number in board.yaml"
        in err
    )
    assert "PATCH" not in out
    assert calls == []
    assert map_path.read_bytes() == before


def test_card_matching_board_and_no_board_preserve_output(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    board_file = card_board(tmp_path, 3)
    plain = cli("card", *CARD, home=tmp_path / "plain")
    matching = cli("--board", str(board_file), "card", *CARD, home=tmp_path / "matching")
    assert plain == matching
    assert plain[0] == 0 and "PATCH users/ChiefGyk3D/projectsV2/3/items/123" in plain[1]


@pytest.mark.parametrize("source", ["environment", "default"])
def test_card_resolves_other_board_sources(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, source: str) -> None:
    monkeypatch.chdir(tmp_path)
    board_file = card_board(tmp_path, 13, "organization")
    env = {"SAFO_BOARD": str(board_file)} if source == "environment" else {}
    if source == "default":
        board_file.rename(tmp_path / "board.yaml")
    code, out, err = cli("card", *CARD, home=tmp_path / "home", extra_env=env)
    assert code == ConfigError.exit_code
    assert "orgs/ChiefGyk3D/projectsV2/13" in err
    assert "PATCH" not in out


def test_card_refuses_graphql_node_id_with_database_id_hint(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[object] = []
    monkeypatch.setattr(boardmap, "gh_transport", lambda *a, **k: calls.append(a))
    with pytest.raises(SystemExit) as stop:
        cli("card", "example/repo#5", "Kind=Task", "--item-id", "PVTI_example", home=tmp_path)
    assert stop.value.code == 2
    assert "projectItems node, not its GraphQL node id" in capsys.readouterr().err
    assert calls == []
