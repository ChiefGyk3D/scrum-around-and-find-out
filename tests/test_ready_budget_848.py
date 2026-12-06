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
    instance.clock = lambda: now[0]
    calls: list[str] = []

    def discover(*args: Any) -> None:
        calls.append("discovery")
        now[0] = 1.0

    monkeypatch.setattr(cards, "learn_fields", discover)
    result = instance.read()
    assert calls == ["discovery"] and result["truncated"] and result["items"] == []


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
    instance.budget_seconds = 0.01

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
    assert finished.wait(1)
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
