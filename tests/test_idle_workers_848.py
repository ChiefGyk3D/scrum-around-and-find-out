# SPDX-License-Identifier: Apache-2.0
"""Worker identity and capacity accounting for issue 848."""

from pathlib import Path

import pytest

from safo.idlecheck import WorkerText, apply_policy, reconcile_workers
from safo.ready import Item, Result


def alive(pid: int, signal: int) -> None:
    assert pid > 0 and signal == 0


def dead(pid: int, signal: int) -> None:
    raise ProcessLookupError


def denied(pid: int, signal: int) -> None:
    raise PermissionError


def test_duplicate() -> None:
    workers, notes = reconcile_workers([WorkerText("agent", 12)], [WorkerText("process", 12)], alive)
    assert len(workers) == 1 and not notes


def test_dead() -> None:
    workers, notes = reconcile_workers([WorkerText("agent", 12)], [], dead)
    assert not workers and not notes


def test_permission() -> None:
    workers, notes = reconcile_workers([WorkerText("agent", 12)], [], denied)
    assert len(workers) == 1 and not notes


def test_ambiguous() -> None:
    workers, notes = reconcile_workers([WorkerText("agent", registry_id="abc")], [], alive)
    assert not workers and notes and notes[0].startswith("observation:")


def test_registry() -> None:
    workers, notes = reconcile_workers([WorkerText("agent", 12)], [], alive)
    assert len(workers) == 1 and not notes


def test_process() -> None:
    workers, notes = reconcile_workers([], [WorkerText("process", 12)], alive)
    assert len(workers) == 1 and not notes


@pytest.mark.parametrize(
    ("agents", "expected"),
    [
        ([WorkerText("a", 12), WorkerText("b", 13)], True),
        ([WorkerText("a", 12), WorkerText("b", registry_id="xyz")], False),
    ],
)
def test_cap(agents: list[str], expected: bool) -> None:
    workers, _ = reconcile_workers(agents, [], alive)
    assert (len(workers) >= 2) is expected


def test_decision(tmp_path: Path) -> None:
    workers, _ = reconcile_workers([WorkerText("agent", 12)], [WorkerText("process", 12)], alive)
    result = Result((Item("work", 1, "work", ""),), len(workers), "")
    answer, blocked = apply_policy(result, {"cap": 2, "mode": "block"}, tmp_path, 1000.0, True)
    assert blocked and answer
