# SPDX-License-Identifier: Apache-2.0
"""`safo card add`: put an existing issue on the board and set Kind, Epic, Effort and Status (#925).

The transport is a fake board that keeps state; nothing here reaches the network or the live board.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from localcli import cli, tool
from safo import boardmap as bm
from safo import card_cli
from safo.errors import ConfigError

OWNER_PROJECT = "users/ChiefGyk3D/projectsV2/11"
KEY = "ChiefGyk3D/scrum-around-and-find-out#925"
BODY = "Epic: #654\nKind: Task\nEffort: M\n\nProblem: x\nEpic: #1\n"


def _opts(*names: str) -> list[dict[str, Any]]:
    return [{"id": f"{i:08x}", "name": {"raw": n}} for i, n in enumerate(names, start=0xA0)]


FIELDS = [
    {"id": 11, "name": "Status", "data_type": "single_select", "options": _opts("Next", "Done")},
    {"id": 12, "name": "Kind", "data_type": "single_select", "options": _opts("Task", "Bug")},
    {"id": 13, "name": "Effort", "data_type": "single_select", "options": _opts("S", "M", "L")},
    {"id": 14, "name": "Epic", "data_type": "text"},
    {"id": 15, "name": "Area", "data_type": "single_select", "options": _opts("Anything")},
]


class FakeBoard:
    """A stateful REST fake: holds items and the value of each field per item."""

    def __init__(self, project: str, body: str = BODY, fail_patch: bool = False) -> None:
        self.project, self.body, self.fail_patch = project, body, fail_patch
        self.calls: list[tuple[str, str, str | None]] = []
        self.items: dict[int, dict[int, Any]] = {}

    def __call__(self, method: str, path: str, body: str | None) -> bm.Reply:
        self.calls.append((method, path, body))
        if method == "GET" and path.startswith("repos/"):
            return bm.Reply(True, json.dumps({"title": "t", "body": self.body}).encode())
        if method == "GET" and path.startswith(f"{self.project}/fields"):
            return bm.Reply(True, json.dumps(FIELDS).encode())
        if method == "POST" and path == f"{self.project}/items":
            assert body is not None and json.loads(body)["number"] == 925
            self.items[777] = {}
            return bm.Reply(True, b'{"id": 777}')
        if method == "PATCH" and path.startswith(f"{self.project}/items/"):
            if self.fail_patch:
                return bm.Reply(False, b"", "boom")
            assert body is not None
            item = self.items[int(path.rsplit("/", 1)[1])]
            for entry in json.loads(body)["fields"]:
                item[entry["id"]] = entry["value"]
            return bm.Reply(True, b"{}")
        return bm.Reply(False, b"", "unexpected call")


def board_file(tmp_path: Path, number: int) -> Path:
    path = tmp_path / "board.yaml"
    source = Path(__file__).parent / "data" / "board.yaml"
    path.write_text(
        source.read_text().replace(
            "owner: acme\n  owner_type: organization\n  number: 1",
            f"owner: ChiefGyk3D\n  owner_type: user\n  number: {number}",
        )
    )
    return path


def run_add(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake: FakeBoard, *args: str, number: int = 11
) -> tuple[int, str, str]:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(bm, "gh_transport", lambda *a, **k: fake)
    return cli("--board", str(board_file(tmp_path, number)), "card", "add", KEY, *args, home=tmp_path / "home")


STATE = "home/.local/state/safo/ratebudget"


def test_add_sets_the_fields_from_the_issue_header_and_reads_them_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = FakeBoard(OWNER_PROJECT)
    code, _out, err = run_add(tmp_path, monkeypatch, fake, "--status", "Next")
    assert code == 0, err
    # read back: the fake board holds what the board would hold
    assert fake.items[777] == {
        11: f"{0xA0:08x}",  # Status Next
        12: f"{0xA0:08x}",  # Kind Task
        13: f"{0xA1:08x}",  # Effort M
        14: "ChiefGyk3D/scrum-around-and-find-out#654",  # Epic from "Epic: #654", first header paragraph only
    }
    # one issue read, one field-list read, one add, one patch: never an items listing
    assert [(m, p.split("?")[0]) for m, p, _ in fake.calls] == [
        ("GET", "repos/ChiefGyk3D/scrum-around-and-find-out/issues/925"),
        ("GET", f"{OWNER_PROJECT}/fields"),
        ("POST", f"{OWNER_PROJECT}/items"),
        ("PATCH", f"{OWNER_PROJECT}/items/777"),
    ]


def test_flags_beat_the_header_and_the_map_is_per_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeBoard(OWNER_PROJECT)
    code, _, err = run_add(tmp_path, monkeypatch, fake, "--effort", "L", "--kind", "Bug", "--epic", "o/r#7")
    assert code == 0, err
    assert fake.items[777] == {12: f"{0xA1:08x}", 13: f"{0xA2:08x}", 14: "o/r#7"}
    state = tmp_path / STATE
    assert bm.load(state / "boardmap-users-ChiefGyk3D-projectsV2-11.json").items[KEY] == 777
    assert not (state / "boardmap.json").exists()  # project 3's map was not touched


def test_a_second_run_with_the_card_mapped_does_not_add_again(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeBoard(OWNER_PROJECT)
    assert run_add(tmp_path, monkeypatch, fake, "--kind", "Task", "--epic", "o/r#7", "--effort", "S")[0] == 0
    fake.calls.clear()
    assert run_add(tmp_path, monkeypatch, fake, "--kind", "Bug", "--epic", "o/r#7", "--effort", "S")[0] == 0
    assert [m for m, _, _ in fake.calls] == ["PATCH"]


def test_dry_run_sends_nothing_and_prints_both_requests(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeBoard(OWNER_PROJECT)
    code, out, err = run_add(tmp_path, monkeypatch, fake, "--kind", "Task", "--epic", "o/r#7", "--dry-run")
    assert code == 0, err
    assert fake.calls == []
    assert f"POST {OWNER_PROJECT}/items" in out
    assert '"number":925' in out
    assert "Kind=Task" in out and "Epic=o/r#7" in out
    state = tmp_path / STATE
    assert not state.exists() or not list(state.glob("boardmap*.json"))


def test_a_refused_patch_leaves_the_card_mapped_so_a_rerun_only_patches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = FakeBoard(OWNER_PROJECT, fail_patch=True)
    code, _, err = run_add(tmp_path, monkeypatch, fake, "--kind", "Task")
    assert code != 0 and "refused" in err
    assert bm.load(tmp_path / STATE / "boardmap-users-ChiefGyk3D-projectsV2-11.json").items[KEY] == 777


def test_an_unknown_option_is_a_clear_usage_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeBoard(OWNER_PROJECT)
    with pytest.raises(SystemExit) as stop:
        run_add(tmp_path, monkeypatch, fake, "--colour", "red")
    assert stop.value.code == 2
    assert fake.calls == []


def test_a_kind_the_board_does_not_have_is_refused_before_anything_is_added(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = FakeBoard(OWNER_PROJECT)
    code, _, err = run_add(tmp_path, monkeypatch, fake, "--kind", "Nonsense")
    assert code == ConfigError.exit_code
    assert "Kind" in err
    assert not [c for c in fake.calls if c[0] == "POST"]  # nothing was added to the board


def test_without_a_header_or_flag_the_card_is_added_and_the_gap_is_said(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = FakeBoard(OWNER_PROJECT, body="no header here\n")
    code, out, err = run_add(tmp_path, monkeypatch, fake)
    assert code == 0, err
    assert "no Kind" in out and "no Epic" in out and "no Effort" in out
    assert [m for m, _, _ in fake.calls] == ["GET", "GET", "POST"]


@pytest.mark.parametrize(
    ("body", "want"),
    [
        ("Epic: #654\nKind: Task\nEffort: M\n\nrest", {"Epic": "o/r#654", "Kind": "Task", "Effort": "M"}),
        ("Epic: a/b#9\n", {"Epic": "a/b#9"}),
        ("Epic: soon\nKind: Task", {"Kind": "Task"}),  # an Epic that is not #N or owner/repo#N is ignored
        ("Problem: x\n\nKind: Bug", {}),  # below the first blank line is prose, not a header
        ("Kind: Task\nKind: Bug", {"Kind": "Task"}),
    ],
)
def test_issue_headers(body: str, want: dict[str, str]) -> None:
    assert card_cli.issue_headers(body, "o", "r") == want


def test_map_path_is_per_project() -> None:
    env = {"HOME": "/nonexistent"}
    assert bm.map_path(env).name == "boardmap.json"
    assert bm.map_path(env, bm.DEFAULT_PROJECT).name == "boardmap.json"
    assert bm.map_path(env, OWNER_PROJECT).name == "boardmap-users-ChiefGyk3D-projectsV2-11.json"
    with pytest.raises(ConfigError):
        bm.map_path(env, "../../x")


def test_the_old_edit_path_still_refuses_a_project_with_no_map(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(bm, "gh_transport", lambda *a, **k: FakeBoard(OWNER_PROJECT))
    code, _, err = cli(
        "--board", str(board_file(tmp_path, 11)), "card", KEY, "Kind=Task", "--item-id", "5", home=tmp_path / "h"
    )
    assert code == ConfigError.exit_code and "the card map is for" in err


def test_standalone_script_takes_add_too(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    code, out, _ = tool(card_cli.main, "add", KEY, "--kind", "Task", "--dry-run", home=tmp_path)
    assert code == 0 and f"POST {bm.DEFAULT_PROJECT}/items" in out
