# SPDX-License-Identifier: Apache-2.0
import io
import json
import random

import pytest

from safo import boardmap, idlecheck, ready

HOSTILE = "hostile-secret\x1b[31m"


def adapter(kinds, clock=lambda: 0):
    board = boardmap.BoardMap(
        "users/o/projectsV2/1",
        {name: boardmap.Field(n) for n, name in enumerate(("Status", "Priority", "Agent"), 1)},
        {f"o/r#{n}": n for n in range(1, len(kinds) + 1)},
    )

    def transport(method, path, body):
        if path.startswith("repos/"):
            n = int(path.rsplit("/", 1)[-1])
            return boardmap.Reply(True, b"[]" if kinds[n - 1] == "list" else b'{"title":"ok"}')
        n = int(path.split("/items/")[1].split("?")[0])
        if kinds[n - 1] == "bad":
            return boardmap.Reply(False, b"", error=HOSTILE)
        if kinds[n - 1] == "malformed":
            return boardmap.Reply(True, b"{}")
        return boardmap.Reply(True, b'{"fields":[{"name":"Status","value":"Next"}]}')

    return ready.ProjectBoardAdapter(board, transport, clock=clock)


def test_bad_card_and_ordering():
    for kinds in (["bad"] + ["good"] * 9, ["good"] * 9 + ["bad"]):
        result = ready.collect(adapter(kinds), {"Next"})
        assert len(result.items) == 9 and result.unreadable == 1
    assert ready.collect(adapter(["bad"] * 3), {"Next"}).items == ()
    assert ready.collect(adapter(["bad"] * 3), {"Next"}).unreadable == 3
    assert ready.collect(adapter(["malformed", "list", "good"]), {"Next"}).unreadable == 2


def test_random_oracle():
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


def test_budget():
    ticks = iter([0, 0, 6])
    result = ready.collect(adapter(["good", "good"], lambda: next(ticks)), {"Next"})
    assert len(result.items) == 1 and result.truncated


def setup_board(monkeypatch, kinds, workers=0, clock=None):
    instance = adapter(kinds, clock or (lambda: 0))
    monkeypatch.setattr(boardmap, "load", lambda path: instance.board)
    monkeypatch.setattr(boardmap, "gh_transport", lambda *a, **kw: instance.transport)
    monkeypatch.setattr("safo.credentials.find_gh", lambda *a, **kw: "gh")
    monkeypatch.setattr(ready, "ProjectBoardAdapter", lambda *a: instance)
    monkeypatch.setattr(idlecheck, "count_subagents", lambda *a: ["worker"] * workers)
    monkeypatch.setattr(idlecheck, "count_processes", lambda *a: [])
    monkeypatch.setattr(idlecheck, "owner_message_answered", lambda *a: True)


@pytest.mark.parametrize("mode", ["block", "warn"])
def test_decision_and_log(monkeypatch, tmp_path, mode):
    setup_board(monkeypatch, ["bad"] + ["good"] * 9)
    env = {"HOME": str(tmp_path), "SAFO_IDLE_LOG": str(tmp_path / "log"), "SAFO_IDLE_MODE": mode}
    out = io.StringIO()
    assert idlecheck.main_with(io.StringIO("{}"), out, env, runner=lambda *a, **k: None) == 0
    result = json.loads(out.getvalue())
    assert ("decision" in result) == (mode == "block")
    assert "ready: 1 cards could not be read" in str(result)
    row = json.loads((tmp_path / "log").read_text())
    assert row["degraded"] == ["ready"] and row["decision"] == mode
    assert HOSTILE not in out.getvalue() + (tmp_path / "log").read_text()


def test_workers(monkeypatch, tmp_path):
    env = {"HOME": str(tmp_path), "SAFO_IDLE_LOG": str(tmp_path / "log"), "SAFO_IDLE_MODE": "block"}
    setup_board(monkeypatch, ["good"], 6)
    assert idlecheck.decide({}, env, None, 10000)[1] == "allow"
    monkeypatch.setattr(idlecheck, "count_subagents", lambda *a: [])
    assert idlecheck.decide({}, env, None, 10000)[1] == "block"

    def fail(*args):
        raise idlecheck.Degraded("agents: unreadable")

    monkeypatch.setattr(idlecheck, "count_subagents", fail)
    monkeypatch.setattr(idlecheck, "count_processes", fail)
    assert idlecheck.decide({}, env, None, 10000)[1] == "degraded"


def test_budget_note(monkeypatch, tmp_path):
    ticks = iter([0, 0, 6])
    setup_board(monkeypatch, ["good", "good"], clock=lambda: next(ticks))
    env = {"HOME": str(tmp_path), "SAFO_IDLE_LOG": str(tmp_path / "log")}
    answer, _, fields = idlecheck.decide({}, env, None, 10000)
    assert "ready: the card read stopped at its time budget" in str(answer)
    assert fields["degraded"] == ["ready"]


def test_all_bad_decision(monkeypatch, tmp_path):
    setup_board(monkeypatch, ["bad"] * 3)
    env = {"HOME": str(tmp_path), "SAFO_IDLE_LOG": str(tmp_path / "log"), "SAFO_IDLE_MODE": "block"}
    answer, decision, fields = idlecheck.decide({}, env, None, 10000)
    assert decision == "degraded" and "3 cards could not be read" in str(answer)
    assert fields["ready"] == 0 and fields["degraded"] == ["ready"]


@pytest.mark.parametrize("extra", [{"unreadable": True}, {"unreadable": -1}, {"truncated": 1}])
def test_invalid_read_metadata(extra):
    class Fake:
        def read(self):
            return {"items": [], **extra}

    with pytest.raises(ready.ConfigError):
        ready.collect(Fake(), {"Next"})


def test_map_insertion_order_does_not_change_items():
    first = adapter(["good", "bad", "good"])
    second = adapter(["good", "bad", "good"])
    second.board.items = dict(reversed(list(second.board.items.items())))
    assert ready.collect(first, {"Next"}).items == ready.collect(second, {"Next"}).items


def test_reject_oversized_budget():
    instance = adapter([])
    with pytest.raises(ready.ConfigError):
        ready.ProjectBoardAdapter(instance.board, instance.transport, budget_seconds=20)


def test_registry_deadline_in_stdout_and_log(monkeypatch, tmp_path):
    setup_board(monkeypatch, ["good"])
    now = [0.0]
    monkeypatch.setattr(idlecheck.time, "monotonic", lambda: now[0])

    def slow(*args):
        now[0] = 8.0
        return []

    monkeypatch.setattr(idlecheck, "count_subagents", slow)
    env = {"HOME": str(tmp_path), "SAFO_IDLE_LOG": str(tmp_path / "log")}
    out = io.StringIO()
    assert idlecheck.main_with(io.StringIO("{}"), out, env) == 0
    note = "workers: the worker count could not be read in time"
    assert note in out.getvalue()
    assert note in json.loads((tmp_path / "log").read_text())["degraded_notes"]


def test_config_deadline_in_stdout_and_log(monkeypatch, tmp_path):
    now = [0.0]
    monkeypatch.setattr(idlecheck.time, "monotonic", lambda: now[0])

    def slow(env):
        now[0] = 8.0
        return {}

    monkeypatch.setattr(idlecheck, "load_config", slow)
    env = {"HOME": str(tmp_path), "SAFO_IDLE_LOG": str(tmp_path / "log")}
    out = io.StringIO()
    idlecheck.main_with(io.StringIO("{}"), out, env)
    note = "config: the configuration could not be read in time"
    assert note in out.getvalue()
    assert note in json.loads((tmp_path / "log").read_text())["degraded_notes"]


def test_queue_deadline_in_stdout_and_log(monkeypatch, tmp_path):
    now = [0.0]
    monkeypatch.setattr(idlecheck.time, "monotonic", lambda: now[0])

    def slow(*args):
        now[0] = 8.0
        return []

    monkeypatch.setattr(idlecheck, "count_subagents", slow)
    env = {"HOME": str(tmp_path), "SAFO_IDLE_LOG": str(tmp_path / "log"), "SAFO_IDLE_QUEUE": "queue"}
    out = io.StringIO()
    idlecheck.main_with(io.StringIO("{}"), out, env)
    note = "workers: the worker count could not be read in time"
    assert note in out.getvalue()
    assert note in json.loads((tmp_path / "log").read_text())["degraded_notes"]
