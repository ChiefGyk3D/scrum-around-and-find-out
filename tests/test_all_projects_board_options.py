# SPDX-License-Identifier: Apache-2.0
"""The All Projects board names the live Kind and Effort options (#792).

Kind is Bug, Epic, Spike, Story, Task; Effort is the single select S, M, L, XL.
"""

from __future__ import annotations

from pathlib import Path

from safo.schema import Board, load_board

ROOT = Path(__file__).parent.parent
BOARD = ROOT / "boards" / "all-projects.board.yaml"
KIND = {"Bug", "Epic", "Spike", "Story", "Task"}
EFFORT = ["S", "M", "L", "XL"]


def options(board: Board, name: str) -> tuple[str, list[str]]:
    found = [f for f in board.fields if f.name == name]
    assert len(found) == 1, f"{name} must be defined exactly once"
    return found[0].type, [o.name for o in found[0].options]


def test_kind_options_match_the_live_board() -> None:
    kind, names = options(load_board(BOARD), "Kind")
    assert kind == "single_select"
    assert set(names) == KIND and len(names) == len(KIND)


def test_effort_is_a_single_select_of_t_shirt_sizes() -> None:
    kind, names = options(load_board(BOARD), "Effort")
    assert kind == "single_select"
    assert names == EFFORT


def test_the_guard_bites_on_the_old_lists(tmp_path: Path) -> None:
    old = tmp_path / "old.yaml"
    old.write_text(BOARD.read_text().replace('name: "Spike"', 'name: "Feature"', 1))
    assert set(options(load_board(old), "Kind")[1]) != KIND
