# SPDX-License-Identifier: Apache-2.0
import io
import json
import random
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

import pytest

from _board_fake import BoardFake
from safo import boardmap, cards, idlecheck, ready
from safo.errors import ConfigError

HOSTILE = "hostile-secret\x1b[31m"


def adapter(kinds: list[str], clock: Callable[[], float] = lambda: 0) -> ready.ProjectBoardAdapter:
    board = boardmap.BoardMap(
        "users/o/projectsV2/1",
        {name: boardmap.Field(n) for n, name in enumerate(("Status", "Priority", "Agent"), 1)},
        {f"o/r#{n}": n for n in range(1, len(kinds) + 1)},
    )

    transport = BoardFake(board, [{"number": n, "bad": kind != "good"} for n, kind in enumerate(kinds, 1)])
    return ready.ProjectBoardAdapter(board, transport, clock=clock)


def test_bad_card_and_ordering() -> None:
    for kinds in (["bad"] + ["good"] * 9, ["good"] * 9 + ["bad"]):
        result = ready.collect(adapter(kinds), {"Next"})
        assert len(result.items) == 9 and result.unreadable == 1
    assert ready.collect(adapter(["bad"] * 3), {"Next"}).items == ()
    assert ready.collect(adapter(["bad"] * 3), {"Next"}).unreadable == 3
    assert ready.collect(adapter(["malformed", "list", "good"]), {"Next"}).unreadable == 2


def test_random_oracle() -> None:
    rng = random.Random(848)  # noqa: S311 -- deterministic test data
    for _ in range(300):
        kinds = [rng.choice(["good", "bad", "malformed"]) for _ in range(rng.randrange(20))]
        expected = []
        bad = 0
        for n, kind in enumerate(kinds, 1):
            if kind == "good":
                expected.append(f"o/r#{n}")
            else:
                bad += 1
        result = ready.collect(adapter(kinds), {"Next"})
        assert [i.ident for i in result.items] == expected
        assert result.unreadable == bad


def test_budget() -> None:
    now = [0.0]
    instance = adapter(["good", "good"], lambda: now[0])
    original = instance.transport

    def transport(method: str, path: str, body: str | None) -> boardmap.Reply:
        result = original(method, path, body)
        if "items?" in path:
            now[0] = 6.0
        return result

    instance.transport = transport
    result = ready.collect(instance, {"Next"})
    assert len(result.items) == 2 and result.truncated


def setup_board(
    monkeypatch: pytest.MonkeyPatch, kinds: list[str], workers: int = 0, clock: Callable[[], float] | None = None
) -> None:
    instance = adapter(kinds, clock or (lambda: 0))
    monkeypatch.setattr(boardmap, "load", lambda path: instance.board)
    monkeypatch.setattr(boardmap, "gh_transport", lambda *a, **kw: instance.transport)
    monkeypatch.setattr("safo.credentials.find_gh", lambda *a, **kw: "gh")
    monkeypatch.setattr(ready, "ProjectBoardAdapter", lambda *a, **kw: instance)
    monkeypatch.setattr(idlecheck, "count_subagents", lambda *a: ["worker"] * workers)
    monkeypatch.setattr(idlecheck, "count_processes", lambda *a: [])
    monkeypatch.setattr(idlecheck, "owner_message_answered", lambda *a: True)


@pytest.mark.parametrize("mode", ["block", "warn"])
def test_decision_and_log(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, mode: str) -> None:
    setup_board(monkeypatch, ["bad"] + ["good"] * 9)
    env = {"HOME": str(tmp_path), "SAFO_IDLE_LOG": str(tmp_path / "log"), "SAFO_IDLE_MODE": mode}
    out = io.StringIO()
    assert idlecheck.main_with(io.StringIO("{}"), out, env, runner=cast(idlecheck.Runner, lambda *a, **k: None)) == 0
    result = json.loads(out.getvalue())
    assert "decision" not in result
    assert "ready: 1 cards could not be read" in str(result)
    row = json.loads((tmp_path / "log").read_text())
    assert row["degraded"] == ["ready"] and row["decision"] == "degraded"
    assert HOSTILE not in out.getvalue() + (tmp_path / "log").read_text()


def test_workers(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    env = {"HOME": str(tmp_path), "SAFO_IDLE_LOG": str(tmp_path / "log"), "SAFO_IDLE_MODE": "block"}
    setup_board(monkeypatch, ["good"], 6)
    monkeypatch.setattr(idlecheck, "count_processes", lambda *a: ["process"] * 6)
    monkeypatch.setattr(idlecheck, "count_subagents", lambda *a: [])
    assert idlecheck.decide({}, env, cast(idlecheck.Runner, None), 10000)[1] == "allow"
    monkeypatch.setattr(idlecheck, "count_subagents", lambda *a: ["worker"] * 6)
    answer, decision, _ = idlecheck.decide({}, env, cast(idlecheck.Runner, None), 10000)
    assert decision == "degraded" and "DEGRADED" in str(answer)
    monkeypatch.setattr(idlecheck, "count_processes", lambda *a: [])
    monkeypatch.setattr(idlecheck, "count_subagents", lambda *a: [])
    assert idlecheck.decide({}, env, cast(idlecheck.Runner, None), 10000)[1] == "block"

    def fail(*args: Any) -> None:
        raise idlecheck.Degraded("agents: unreadable")

    monkeypatch.setattr(idlecheck, "count_subagents", fail)
    monkeypatch.setattr(idlecheck, "count_processes", fail)
    assert idlecheck.decide({}, env, cast(idlecheck.Runner, None), 10000)[1] == "degraded"


def test_budget_note(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    now = [0.0]
    instance = adapter(["good", "good"], clock=lambda: now[0])
    setup_board(monkeypatch, ["good", "good"], clock=lambda: now[0])
    monkeypatch.setattr(ready, "ProjectBoardAdapter", lambda *a, **kw: instance)
    board_fields = instance.board.fields.copy()
    instance.board.fields.clear()

    def discover(*args: Any) -> None:
        instance.board.fields.update(board_fields)
        now[0] = 6.0

    monkeypatch.setattr(cards, "learn_fields", discover)
    env = {"HOME": str(tmp_path), "SAFO_IDLE_LOG": str(tmp_path / "log")}
    answer, _, fields = idlecheck.decide({}, env, cast(idlecheck.Runner, None), 10000)
    assert "ready: the card read stopped at its time budget" in str(answer)
    assert fields["degraded"] == ["ready"]
    assert fields["ready"] == 0


def test_all_bad_decision(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    setup_board(monkeypatch, ["bad"] * 3)
    env = {"HOME": str(tmp_path), "SAFO_IDLE_LOG": str(tmp_path / "log"), "SAFO_IDLE_MODE": "block"}
    answer, decision, fields = idlecheck.decide({}, env, cast(idlecheck.Runner, None), 10000)
    assert decision == "degraded" and "3 cards could not be read" in str(answer)
    assert fields["ready"] == 0 and fields["degraded"] == ["ready"]


@pytest.mark.parametrize("extra", [{"unreadable": True}, {"unreadable": -1}, {"truncated": 1}])
def test_invalid_read_metadata(extra: dict[str, Any]) -> None:
    class Fake:
        def read(self) -> dict[str, Any]:
            return {"items": [], **extra}

    with pytest.raises(ConfigError):
        ready.collect(Fake(), {"Next"})


def test_map_insertion_order_does_not_change_items() -> None:
    first = adapter(["good", "bad", "good"])
    second = adapter(["good", "bad", "good"])
    second.board.items = dict(reversed(list(second.board.items.items())))
    assert ready.collect(first, {"Next"}).items == ready.collect(second, {"Next"}).items


def test_reject_oversized_budget() -> None:
    instance = adapter([])
    with pytest.raises(ConfigError):
        ready.ProjectBoardAdapter(instance.board, instance.transport, budget_seconds=20)


def test_registry_deadline_in_stdout_and_log(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    setup_board(monkeypatch, ["good"])
    now = [0.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])

    def slow(*args: Any) -> list[str]:
        now[0] = 8.0
        return []

    monkeypatch.setattr(idlecheck, "count_subagents", slow)
    env = {"HOME": str(tmp_path), "SAFO_IDLE_LOG": str(tmp_path / "log")}
    out = io.StringIO()
    assert idlecheck.main_with(io.StringIO("{}"), out, env) == 0
    note = "workers: the worker count could not be read in time"
    assert note in out.getvalue()
    assert not (tmp_path / "log").exists()
    assert "DEGRADED: log unavailable" in out.getvalue()


def test_config_deadline_in_stdout_and_log(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    now = [0.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])

    def slow(env: Any) -> dict[str, Any]:
        now[0] = 8.0
        return {}

    monkeypatch.setattr(idlecheck, "load_config", slow)
    env = {"HOME": str(tmp_path), "SAFO_IDLE_LOG": str(tmp_path / "log")}
    out = io.StringIO()
    idlecheck.main_with(io.StringIO("{}"), out, env)
    note = "config: the configuration could not be read in time"
    assert note in out.getvalue()
    assert not (tmp_path / "log").exists()
    assert "DEGRADED: log unavailable" in out.getvalue()


def test_queue_deadline_in_stdout_and_log(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    now = [0.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])

    def slow(*args: Any) -> list[str]:
        now[0] = 8.0
        return []

    monkeypatch.setattr(idlecheck, "count_subagents", slow)
    env = {"HOME": str(tmp_path), "SAFO_IDLE_LOG": str(tmp_path / "log"), "SAFO_IDLE_QUEUE": "queue"}
    out = io.StringIO()
    idlecheck.main_with(io.StringIO("{}"), out, env)
    note = "workers: the worker count could not be read in time"
    assert note in out.getvalue()
    assert not (tmp_path / "log").exists()
    assert "DEGRADED: log unavailable" in out.getvalue()


def test_policy_deadline_reserves_output(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import fcntl

    lock = (tmp_path / "idle-policy.lock").open("w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        monkeypatch.setattr(time, "monotonic", lambda: 7.9)
        result = ready.Result((ready.Item("o/r#1", 1, "", ""),), 0, "hash")
        answer, blocked = idlecheck.apply_policy(result, {"mode": "block"}, tmp_path, 10000, True, 8.0)
        assert not blocked
        assert "DEGRADED: policy deadline reached" in answer["systemMessage"]
    finally:
        lock.close()


def test_policy_lock_wait_is_capped(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    waits: list[float] = []
    monkeypatch.setattr(time, "monotonic", lambda: 7.2)
    monkeypatch.setattr(idlecheck, "locked", lambda directory, wait: waits.append(wait))
    result = ready.Result((ready.Item("o/r#1", 1, "", ""),), 0, "hash")
    answer, blocked = idlecheck.apply_policy(result, {"mode": "block"}, tmp_path, 10000, True, 8.0)
    assert waits == pytest.approx([0.3])
    assert not blocked and "DEGRADED" in answer["systemMessage"]


def test_idle_passes_configured_statuses(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    setup_board(monkeypatch, [])
    captured: list[tuple[str, ...]] = []
    instance = adapter([])

    def make_adapter(*args: Any, **kwargs: Any) -> ready.ProjectBoardAdapter:
        captured.append(kwargs["statuses"])
        return instance

    monkeypatch.setattr(ready, "ProjectBoardAdapter", make_adapter)
    env = {
        "HOME": str(tmp_path),
        "SAFO_IDLE_LOG": str(tmp_path / "log"),
        "SAFO_IDLE_MODE": "block",
        "SAFO_READY_STATUSES": "Next,Backlog",
    }
    idlecheck.main_with(io.StringIO("{}"), io.StringIO(), env, runner=cast(idlecheck.Runner, lambda *a, **k: None))
    assert captured == [("Backlog", "Next")]
