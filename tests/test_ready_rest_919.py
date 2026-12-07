# SPDX-License-Identifier: Apache-2.0
import json
from typing import Any

from safo import boardmap, ready


def card(number: int) -> dict[str, Any]:
    return {
        "content_type": "Issue",
        "archived_at": None,
        "content": {"number": number, "title": f"issue {number}", "body": "body", "repository": {"full_name": "o/r"}},
        "fields": [{"id": 1, "value": "Next"}, {"id": 2, "value": "P1"}, {"id": 3, "value": None}],
    }


def adapter(transport: boardmap.Transport) -> ready.ProjectBoardAdapter:
    fields = {name: boardmap.Field(n) for n, name in enumerate(("Status", "Priority", "Agent"), 1)}
    return ready.ProjectBoardAdapter(
        boardmap.BoardMap("users/o/projectsV2/1", fields, {f"o/r#{n}": n for n in range(1, 701)}), transport
    )


def test_large_board_filtered_listing() -> None:
    calls: list[str] = []

    def transport(method: str, path: str, body: str | None) -> boardmap.Reply:
        calls.append(path)
        assert method == "GET" and body is None and path.startswith("users/o/projectsV2/1/items?")
        rows = [] if "In%20progress" in path else [card(n) for n in range(1, 4)]
        return boardmap.Reply(True, json.dumps(rows).encode())

    result = adapter(transport).read()
    assert [x["id"] for x in result["items"]] == ["o/r#1", "o/r#2", "o/r#3"]
    assert len(calls) == 2 and not result["unreadable"] and not result["truncated"]


def test_invalid_body_is_unreadable() -> None:
    row = card(1)
    row["content"]["body"] = {"unexpected": "value"}

    def transport(method: str, path: str, body: str | None) -> boardmap.Reply:
        return boardmap.Reply(True, json.dumps([] if "In%20progress" in path else [row]).encode())

    assert adapter(transport).read()["unreadable"] == 1
