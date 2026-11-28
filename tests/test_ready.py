# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import json
from pathlib import Path

from safo import boardmap, ready


def test_local_adapter_orders_and_excludes(tmp_path: Path) -> None:
    source = tmp_path / "ready.json"
    source.write_text(
        json.dumps(
            {
                "workers": 2,
                "items": [
                    {"id": "o/r#9", "number": 9, "title": "nine", "status": "Next", "priority": "P2"},
                    {"id": "o/r#2", "number": 2, "title": "two", "status": "Next", "priority": "P1"},
                    {"id": "o/r#3", "number": 3, "title": "blocked", "status": "Blocked", "priority": "P0"},
                    {"id": "o/r#4", "number": 4, "title": "assigned", "status": "Next", "agent_running": True},
                    {"id": "o/r#5", "number": 5, "title": "dependency", "status": "Next", "body": "Blocked by #1"},
                ],
            }
        )
    )
    blocked = tmp_path / "blocked"
    blocked.write_text("# comment\no/r#9\n")
    result = ready.collect(ready.LocalFileAdapter(source), {"Next"}, blocked)
    assert [item.ident for item in result.items] == ["o/r#2"]
    assert result.workers == 2
    assert result.state_hash == ready.state_hash(["o/r#2"], 2)


def test_transport_never_uses_graphql() -> None:
    calls: list[str] = []

    def transport(method: str, path: str, body: str | None) -> boardmap.Reply:
        calls.append(path)
        assert "graphql" not in path.lower()
        if path.startswith("repos/"):
            return boardmap.Reply(True, b'{"title":"one","body":""}')
        return boardmap.Reply(
            True,
            b'{"fields":[{"name":"Status","value":"Next"},{"name":"Priority","value":"P1"},'
            b'{"name":"Agent","value":null}]}',
        )

    board = boardmap.BoardMap(
        "users/o/projectsV2/1",
        {name: boardmap.Field(number) for number, name in enumerate(("Status", "Priority", "Agent"), 1)},
        {"o/r#1": 9},
    )
    data = ready.ProjectBoardAdapter(board, transport).read()
    assert data["items"][0]["id"] == "o/r#1"
    assert all("graphql" not in path.lower() for path in calls)
