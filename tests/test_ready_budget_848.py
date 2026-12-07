# SPDX-License-Identifier: Apache-2.0
import threading
from typing import Any

from safo import boardmap, cards, ready


def make_adapter(count: int = 1, *, fields: bool = True) -> ready.ProjectBoardAdapter:
    mapped = {name: boardmap.Field(n) for n, name in enumerate(("Status", "Priority", "Agent"), 1)} if fields else {}
    board = boardmap.BoardMap("users/o/projectsV2/1", mapped, {f"o/r#{n}": n for n in range(1, count + 1)})
    return ready.ProjectBoardAdapter(board, lambda *args: boardmap.Reply(True, b"{}"), budget_seconds=1)


def test_discovery_consumes_budget(monkeypatch: Any) -> None:
    now = [0.0]
    instance = make_adapter(fields=False)
    main_thread = threading.current_thread()
    instance.clock = lambda: 0.0 if threading.current_thread() is main_thread else now[0]
    calls: list[str] = []

    def discover(*args: Any) -> None:
        calls.append("discovery")
        now[0] = 1.0

    monkeypatch.setattr(cards, "learn_fields", discover)
    result = instance.read()
    assert calls == ["discovery"] and result["truncated"] and result["items"] == []
    assert result["unreadable"] == 1


def test_calls_stop_after_budget(monkeypatch: Any) -> None:
    now = [0.0]
    instance = make_adapter(2)
    instance.clock = lambda: now[0]
    calls: list[str] = []

    def values(*args: Any) -> dict[str, str]:
        calls.append("values")
        return {"Status": "Next", "Agent": "", "Priority": ""}

    def issue(*args: Any) -> dict[str, str]:
        calls.append("issue")
        now[0] = 1.0
        return {"title": "one"}

    monkeypatch.setattr(cards, "current_values", values)
    monkeypatch.setattr(cards, "_get", issue)
    result = instance.read()
    assert calls == ["values", "issue"] and result["truncated"]
    assert len(result["items"]) == 1


def test_blocked_transport_returns_snapshot() -> None:
    entered, release, finished = threading.Event(), threading.Event(), threading.Event()
    instance = make_adapter()
    main_thread = threading.current_thread()
    main_calls = [0]

    def clock() -> float:
        if threading.current_thread() is not main_thread:
            return 0.0
        main_calls[0] += 1
        if main_calls[0] > 1:
            assert entered.wait(5)
            return 1.0
        return 0.0

    instance.clock = clock

    def transport(method: str, path: str, body: str | None) -> boardmap.Reply:
        entered.set()
        release.wait()
        finished.set()
        return boardmap.Reply(True, b"{}")

    instance.transport = transport
    try:
        result = instance.read()
        assert entered.is_set() and result["truncated"] and result["unreadable"] == 1
        assert result["items"] == []
    finally:
        release.set()
    assert finished.wait(5)
    assert result["items"] == []


def test_discovery_exception_is_truncated(monkeypatch: Any) -> None:
    instance = make_adapter(fields=False)

    def fail(*args: Any) -> None:
        raise TimeoutError

    monkeypatch.setattr(cards, "learn_fields", fail)
    result = instance.read()
    assert result["truncated"] and result["unreadable"] == 1


def test_transport_timeout_is_truncated() -> None:
    instance = make_adapter()

    def fail(method: str, path: str, body: str | None) -> boardmap.Reply:
        raise TimeoutError

    instance.transport = fail
    result = instance.read()
    assert result["truncated"] and result["unreadable"] == 1


def test_generous_budget_reads_all(monkeypatch: Any) -> None:
    instance = make_adapter(2)
    monkeypatch.setattr(cards, "current_values", lambda *args: {"Status": "Next", "Agent": "", "Priority": "P1"})
    monkeypatch.setattr(cards, "_get", lambda *args: {"title": "ok"})
    result = instance.read()
    assert [item["id"] for item in result["items"]] == ["o/r#1", "o/r#2"]
    assert result["unreadable"] == 0 and not result["truncated"]


def test_blocked_discovery_is_isolated_and_single_thread(monkeypatch: Any) -> None:
    entered, release, finished = threading.Event(), threading.Event(), threading.Event()
    instance = make_adapter(fields=False)
    ticks = iter([0.0, 1.0, 1.0])
    instance.clock = lambda: next(ticks, 1.0)
    original_fields = instance.board.fields.copy()

    def discover(board: boardmap.BoardMap, *args: Any) -> None:
        entered.set()
        release.wait()
        board.fields["Status"] = boardmap.Field(99)
        finished.set()

    monkeypatch.setattr(cards, "learn_fields", discover)
    try:
        first = instance.read()
        assert entered.wait(5)
        thread = instance._thread
        second = instance.read()
        assert instance._thread is thread
        assert second["truncated"] and second["unreadable"] == 1 and second["note"]
        assert first["truncated"] and first["unreadable"] == 1
    finally:
        release.set()
    assert finished.wait(5)
    assert thread is not None
    thread.join(5)
    assert not thread.is_alive()
    assert instance.board.fields == original_fields and first["items"] == []


def test_large_board_uses_bounded_pages_not_per_card_reads() -> None:
    import json

    instance = make_adapter(680)
    calls: list[str] = []

    def transport(method: str, path: str, body: str | None) -> boardmap.Reply:
        calls.append(path)
        assert "/items?" in path and method == "GET" and body is None
        page = len(calls)
        rows = [
            {
                "id": n,
                "content_type": "Issue",
                "content": {
                    "number": n,
                    "repository_url": "https://api.github.com/repos/o/r",
                    "title": f"issue {n}",
                    "body": "",
                    "state": "open",
                },
                "fields": [
                    {"name": "Status", "value": "Next"},
                    {"name": "Priority", "value": "P1"},
                    {"name": "Agent", "value": None},
                ],
            }
            for n in range((page - 1) * 100 + 1, min(page * 100, 680) + 1)
        ]
        headers = {"link": f'<https://api.github.com/items?after={page}>; rel="next"'} if page < 7 else {}
        return boardmap.Reply(True, json.dumps(rows).encode(), headers=headers)

    instance.transport = transport
    result = instance.read()
    assert not result["truncated"] and result["unreadable"] == 0
    assert len(result["items"]) == 680 and len(calls) == 7
