# SPDX-License-Identifier: Apache-2.0
import json
from typing import Any

import pytest

from safo import boardmap, ready
from safo.errors import ConfigError


def card(number: int) -> dict[str, Any]:
    return {
        "content_type": "Issue",
        "archived_at": None,
        "content": {"number": number, "title": f"issue {number}", "body": "body", "repository": {"full_name": "o/r"}},
        "fields": [{"id": 1, "value": "Next"}, {"id": 2, "value": "P1"}, {"id": 3, "value": None}],
    }


def adapter(transport: boardmap.Transport, statuses: tuple[str, ...] = ("Next",)) -> ready.ProjectBoardAdapter:
    fields = {name: boardmap.Field(n) for n, name in enumerate(("Status", "Priority", "Agent"), 1)}
    return ready.ProjectBoardAdapter(
        boardmap.BoardMap("users/o/projectsV2/1", fields, {f"o/r#{n}": n for n in range(1, 701)}),
        transport,
        statuses=statuses,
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


def test_filtered_agents_and_bounded_pages() -> None:
    calls: list[str] = []

    def transport(method: str, path: str, body: str | None) -> boardmap.Reply:
        calls.append(path)
        assert "per_page=25" in path
        if "In%20progress" in path:
            assert "has%3Aagent" in path
            rows = [card(n) for n in range(10, 14)]
            for row in rows:
                row["fields"][0]["value"] = "In progress"
                row["fields"][2]["value"] = "same-agent"
                row["content"]["body"] = "x" * 10000
            rows[-1]["fields"][2]["value"] = ""
        else:
            rows = [card(1)]
        return boardmap.Reply(True, json.dumps(rows).encode())

    result = adapter(transport).read()
    assert result["workers"] == 1 and result["items"][0]["id"] == "o/r#1"
    assert len(calls) <= 12 and not result["unreadable"]


def test_oversize_page_reason() -> None:
    def transport(method: str, path: str, body: str | None) -> boardmap.Reply:
        return boardmap.Reply(True, b" " * (1048576 + 1))

    result = adapter(transport).read()
    assert result["truncated"] and result["reason"] == "too-large"


def test_configured_statuses_listed() -> None:
    calls: list[str] = []

    def transport(method: str, path: str, body: str | None) -> boardmap.Reply:
        calls.append(path)
        if "has%3Aagent" in path:
            rows: list[dict[str, Any]] = []
        else:
            status = "Backlog" if "Backlog" in path else "Next"
            row = card(2 if status == "Backlog" else 1)
            row["fields"][0]["value"] = status
            rows = [row]
        return boardmap.Reply(True, json.dumps(rows).encode())

    result = ready.collect(adapter(transport, ("Next", "Backlog")), {"Next", "Backlog"})
    assert {x.ident for x in result.items} == {"o/r#1", "o/r#2"}
    assert len(calls) == 3


@pytest.mark.parametrize("status", ['Next" has:agent', "Next --bad", "Next:bad"])
def test_invalid_status_rejected(status: str) -> None:
    with pytest.raises(ConfigError):
        adapter(lambda *_: boardmap.Reply(True, b"[]"), (status,))


def test_too_many_statuses_rejected() -> None:
    with pytest.raises(ConfigError):
        adapter(lambda *_: boardmap.Reply(True, b"[]"), tuple(f"S{n}" for n in range(12)))


def test_pull_request_and_draft() -> None:
    pr, draft = card(1), card(2)
    pr["content_type"] = "PullRequest"
    draft["content_type"] = "DraftIssue"

    def transport(method: str, path: str, body: str | None) -> boardmap.Reply:
        return boardmap.Reply(True, json.dumps([] if "has%3Aagent" in path else [pr, draft]).encode())

    result = adapter(transport).read()
    assert [x["id"] for x in result["items"]] == ["o/r#1"]
    assert result["unreadable"] == 1


def test_distinct_running_agents() -> None:
    rows = [card(n) for n in range(1, 4)]
    for row, agent in zip(rows, ("alpha", "alpha", "beta"), strict=True):
        row["fields"][0]["value"] = "In progress"
        row["fields"][2]["value"] = agent

    def transport(method: str, path: str, body: str | None) -> boardmap.Reply:
        return boardmap.Reply(True, json.dumps(rows if "has%3Aagent" in path else []).encode())

    assert adapter(transport).read()["workers"] == 2


def test_call_cap_across_statuses() -> None:
    calls: list[str] = []

    def transport(method: str, path: str, body: str | None) -> boardmap.Reply:
        calls.append(path)
        next_url = f"https://api.github.com/users/o/projectsV2/1/items?page={len(calls)}"
        return boardmap.Reply(True, b"[]", headers={"Link": f'<{next_url}>; rel="next"'})

    result = adapter(transport, ("Next", "Backlog", "Planned")).read()
    assert len(calls) == 12 and result["truncated"]
