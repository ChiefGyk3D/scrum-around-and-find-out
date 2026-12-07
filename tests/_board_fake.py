# SPDX-License-Identifier: Apache-2.0
"""Filtered project item transport for board-reader tests."""

import json
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

from safo import boardmap


class BoardFake:
    def __init__(
        self,
        board: boardmap.BoardMap,
        cards: list[dict[str, Any]],
        *,
        failure: str = "",
        slow: Callable[[], None] | None = None,
    ) -> None:
        self.board = board
        self.cards = cards
        self.failure = failure
        self.slow = slow
        self.calls: list[str] = []

    def __call__(self, method: str, path: str, body: str | None) -> boardmap.Reply:
        assert method == "GET" and body is None
        parsed = urlsplit(path)
        assert parsed.path == f"{self.board.project}/items"
        query = parse_qs(parsed.query)
        search = query["q"][0]
        status = search.removeprefix("status:").removesuffix(" has:agent").strip('"')
        assert status in ("Next", "In progress")
        page = int(query.get("page", ["1"])[0])
        size = int(query["per_page"][0])
        self.calls.append(path)
        if self.slow:
            self.slow()
        if self.failure == "non-200":
            return boardmap.Reply(False, b"")
        if self.failure == "malformed":
            return boardmap.Reply(True, b"{}")
        selected = [card for card in self.cards if card.get("status", "Next") == status]
        if "has:agent" in search:
            selected = [card for card in selected if card.get("agent")]
        rows = []
        for card in selected[(page - 1) * size : page * size]:
            number = card["number"]
            fields = [
                {"id": self.board.fields[name].id, "value": card.get(name.lower(), default)}
                for name, default in (("Status", "Next"), ("Priority", ""), ("Agent", ""))
            ]
            rows.append(
                {
                    "id": number,
                    "content_type": "DraftIssue" if card.get("non_issue") else "Issue",
                    "archived_at": "archived" if card.get("archived") else None,
                    "content": {
                        "number": number,
                        "title": card.get("title", "ok"),
                        "body": card.get("body", ""),
                        "repository": {"full_name": card.get("repository", "o/r")},
                    },
                    "fields": fields,
                }
            )
            if card.get("bad"):
                rows[-1]["content"] = None
        headers = {}
        if page * size < len(selected):
            query["page"] = [str(page + 1)]
            url = f"https://api.github.com/{parsed.path}?{urlencode(query, doseq=True)}"
            headers = {"link": f'<{url}>; rel="next"'}
        return boardmap.Reply(True, json.dumps(rows).encode(), headers=headers)
