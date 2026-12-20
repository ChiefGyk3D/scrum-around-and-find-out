# SPDX-License-Identifier: Apache-2.0
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import IO, Any, cast

import pytest

from fd_assertions import descriptor_targets, descriptors_settle
from safo import idlecheck
from safo.ready import Item, Result
from test_idle_ready_848 import setup_board


@pytest.mark.parametrize("source", ["board", "queue"])
@pytest.mark.parametrize("kind", ["fifo", "symlink"])
def test_transcript_unsafe_process(tmp_path: Path, source: str, kind: str) -> None:
    path = tmp_path / "transcript"
    if kind == "fifo":
        os.mkfifo(path)
    else:
        victim = tmp_path / "victim"
        victim.write_text('{"type":"assistant"}\n')
        path.symlink_to(victim)
    script = """import io, json, sys, time
from safo import idlecheck, ready
root, path, source = sys.argv[1:]
ready.collect = lambda *a: ready.Result((), 0, 'hash')
idlecheck.scan_queue_sources = lambda *a: ready.QueueScan(0, (), ())
env = {'HOME': root, 'SAFO_IDLE_LOG': root + '/log', 'SAFO_IDLE_MODE': 'block'}
if source == 'board': env['SAFO_READY_FILE'] = root + '/ready'
else: env['SAFO_IDLE_QUEUE'] = '1'
event = json.dumps({'transcript_path': path})
sys.exit(idlecheck.main_with(io.StringIO(event), sys.stdout, env, deadline=time.monotonic()+1))
"""
    started = time.monotonic()
    result = subprocess.run(  # noqa: S603 -- fixed interpreter and test-owned inputs
        [sys.executable, "-c", script, str(tmp_path), str(path), source], capture_output=True, timeout=3, check=False
    )
    assert time.monotonic() - started < 2.5
    assert result.returncode == 0, result.stderr
    output = json.loads(result.stdout)
    assert output.get("decision") != "block"
    assert "DEGRADED" in output["systemMessage"]


@pytest.mark.parametrize(
    ("owner_row", "answered"),
    [(b'{"type":"user","message":{"content":"hi"}}\n', True), (b"", False)],
    ids=["owner-then-assistant", "assistant-only"],
)
def test_transcript_huge_tail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, owner_row: bytes, answered: bool
) -> None:
    path = tmp_path / "transcript"
    path.write_bytes(b"x" * (idlecheck.INPUT_CAP * 2) + b"\n" + owner_row + b'{"type":"assistant"}\n')
    original = os.fdopen
    sizes: list[int] = []

    class Reader:
        def __init__(self, fd: int, mode: str) -> None:
            self.file = cast(IO[str], original(fd, mode))

        def __enter__(self) -> "Reader":
            return self

        def __exit__(self, *args: object) -> None:
            self.file.close()

        def fileno(self) -> int:
            return self.file.fileno()

        def seek(self, *args: Any) -> int:
            return self.file.seek(*args)

        def read(self, size: int) -> str:
            sizes.append(size)
            return self.file.read(size)

    monkeypatch.setattr(os, "fdopen", Reader)
    assert idlecheck.owner_message_answered({"transcript_path": str(path)}) is answered
    assert sizes == [idlecheck.INPUT_CAP + 1]


def test_timed_out_policy_does_not_publish_or_leak(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    entered, release, exited = threading.Event(), threading.Event(), threading.Event()
    original = idlecheck.write_private

    def stall(path: Path, data: object, cancel: threading.Event | None = None) -> None:
        entered.set()
        try:
            assert release.wait(5)
            original(path, data, cancel)
        finally:
            exited.set()

    monkeypatch.setattr(idlecheck, "write_private", stall)
    result = Result((Item("o/r#1", 1, "title", "P1"),), 0, "hash")
    before = descriptor_targets()
    try:
        decision, blocked = idlecheck.apply_policy(
            result, {"mode": "block"}, tmp_path, time.time(), True, time.monotonic() + 0.7
        )
        assert entered.is_set() and not blocked and decision.get("decision") != "block"
    finally:
        release.set()
    assert exited.wait(5)
    guard = idlecheck.locked(tmp_path, 1)
    assert guard is not None
    os.close(guard)
    assert not (tmp_path / "idle-policy.json").exists()
    assert descriptors_settle(before, tmp_path)


def test_repeated_timed_out_policy_releases_workers(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    original = idlecheck.write_private
    result = Result((Item("o/r#1", 1, "title", "P1"),), 0, "hash")
    before = set(threading.enumerate())
    for _ in range(10):
        entered, release, exited = threading.Event(), threading.Event(), threading.Event()

        def stall(path: Path, data: object, cancel: threading.Event | None = None) -> None:
            entered.set()  # noqa: B023
            try:
                assert release.wait(5)  # noqa: B023
                original(path, data, cancel)
            finally:
                exited.set()  # noqa: B023

        monkeypatch.setattr(idlecheck, "write_private", stall)
        try:
            _, blocked = idlecheck.apply_policy(
                result, {"mode": "block"}, tmp_path, time.time(), True, time.monotonic() + 0.55
            )
            assert entered.is_set() and not blocked
        finally:
            release.set()
        assert exited.wait(5)
        guard = idlecheck.locked(tmp_path, 1)
        assert guard is not None
        os.close(guard)
    until = time.monotonic() + 2
    while set(threading.enumerate()) - before and time.monotonic() < until:
        time.sleep(0.01)
    assert not (set(threading.enumerate()) - before)
    assert not (tmp_path / "idle-policy.json").exists()


@pytest.mark.parametrize("failure", ["second_queue", "pr_failed", "pr_timeout", "queue_failed", "none"])
def test_incomplete_queue_scan_never_blocks(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, failure: str) -> None:
    queue = tmp_path / "queue"
    queue.write_text("READY: work\n")
    paths = [str(queue)]
    if failure in ("second_queue", "queue_failed"):
        paths.append(str(tmp_path / "missing"))
    monkeypatch.setattr(idlecheck, "count_subagents", lambda *a: [])
    monkeypatch.setattr(idlecheck, "count_processes", lambda *a: [])
    monkeypatch.setattr(idlecheck, "owner_message_answered", lambda *a: True)
    pr = {"number": 1, "mergeable": "CONFLICTING", "author": {"login": "a"}}

    def fetch(*args: object) -> object:
        if failure == "pr_timeout":
            raise TimeoutError
        if failure == "pr_failed":
            return [], ["prs: gh pr list failed or timed out"]
        return [("a/b", pr)] if failure == "queue_failed" else [], []

    monkeypatch.setattr(idlecheck, "fetch_prs", fetch)
    env = {"HOME": str(tmp_path), "SAFO_IDLE_LOG": str(tmp_path / "log"), "SAFO_IDLE_QUEUE": str(queue)}
    cfg = {"mode": "block", "queue_paths": paths, "repos": ["a/b"], "cache_seconds": 0, "trusted_authors": ["a"]}
    message, decision, _ = idlecheck.decide_queue(
        {}, env, cast(idlecheck.Runner, lambda *a, **k: None), time.time(), cfg
    )
    if failure == "none":
        assert decision == "block" and message.get("decision") == "block"
    else:
        assert decision == "degraded" and "DEGRADED" in message.get("systemMessage", "")
        assert message.get("decision") != "block"


def test_incomplete_board_observation_never_blocks(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    setup_board(monkeypatch, ["good"])
    monkeypatch.setattr(
        idlecheck, "reconcile_workers", lambda *a: ([], ["observation: worker liveness could not be checked"])
    )
    env = {"HOME": str(tmp_path), "SAFO_IDLE_LOG": str(tmp_path / "log"), "SAFO_IDLE_MODE": "block"}
    message, decision, _ = idlecheck.decide({}, env, cast(idlecheck.Runner, lambda *a, **k: None), time.time())
    assert decision == "degraded" and "DEGRADED" in message.get("systemMessage", "")
    assert message.get("decision") != "block"


def test_emitted_note_kinds_are_classified() -> None:
    import re

    source = Path(idlecheck.__file__).read_text()
    # Literal note prefixes, including Degraded exceptions and PR worker results.
    emitted = set(re.findall(r'["\']([a-z_]+): ', source))
    assert emitted == idlecheck.INCOMPLETE_NOTE_KINDS | idlecheck.INFORMATIONAL_NOTE_KINDS
    assert not idlecheck.INCOMPLETE_NOTE_KINDS & idlecheck.INFORMATIONAL_NOTE_KINDS
    assert idlecheck.incomplete_notes(["new-kind: unclassified"])


def test_late_replace_ignores_future_decision(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    entered, release, finished = threading.Event(), threading.Event(), threading.Event()
    original = os.replace

    def stalled(*args: object, **kwargs: object) -> None:
        entered.set()
        try:
            assert release.wait(5)
            original(*args, **kwargs)  # type: ignore[arg-type]
        finally:
            finished.set()

    monkeypatch.setattr(os, "replace", stalled)
    result = Result((Item("o/r#1", 1, "title", "P1"),), 0, "hash")
    try:
        decision, blocked = idlecheck.apply_policy(
            result, {"mode": "block"}, tmp_path, 1000, True, time.monotonic() + 0.7
        )
        assert entered.is_set() and not blocked and decision.get("decision") != "block"
    finally:
        release.set()
    assert finished.wait(5)
    monkeypatch.setattr(os, "replace", original)
    guard = idlecheck.locked(tmp_path, 1)
    assert guard is not None
    os.close(guard)
    assert json.loads((tmp_path / "idle-policy.json").read_text())["decision_time"] == 1000
    earlier, blocked = idlecheck.apply_policy(result, {"mode": "block"}, tmp_path, 999, True)
    assert blocked and "future" in earlier["reason"].lower()
    # Restore the late record to test its original, non-sliding debounce window.
    (tmp_path / "idle-policy.json").write_text(
        json.dumps({"decision_time": 1000, "last_hash": "hash", "last_block": 1000, "blocks": [1000]})
    )
    inside, blocked = idlecheck.apply_policy(result, {"mode": "block"}, tmp_path, 1100, True)
    assert not blocked and inside.get("decision") != "block"
    later, blocked = idlecheck.apply_policy(result, {"mode": "block"}, tmp_path, 1400, True)
    assert blocked and later.get("decision") == "block"


@pytest.mark.parametrize(("file_workers", "confirmed", "blocked"), [(0, 1, False), (9, 0, True)])
def test_local_ready_workers_are_reconciled(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, file_workers: int, confirmed: int, blocked: bool
) -> None:
    source = tmp_path / "ready.json"
    source.write_text(
        json.dumps(
            {"workers": file_workers, "items": [{"id": "o/r#1", "number": 1, "title": "title", "status": "Next"}]}
        )
    )
    monkeypatch.setattr(idlecheck, "count_subagents", lambda *a: [])
    monkeypatch.setattr(idlecheck, "count_processes", lambda *a: [])
    monkeypatch.setattr(idlecheck, "reconcile_workers", lambda *a: (["worker"] * confirmed, []))
    monkeypatch.setattr(idlecheck, "owner_message_answered", lambda *a: True)
    env = {
        "HOME": str(tmp_path),
        "SAFO_IDLE_LOG": str(tmp_path / "log"),
        "SAFO_IDLE_MODE": "block",
        "SAFO_IDLE_CAP": "1",
        "SAFO_READY_FILE": str(source),
    }
    _, decision, fields = idlecheck.decide({}, env, cast(idlecheck.Runner, None), time.time())
    assert (decision == "block") is blocked
    assert fields["running"] == confirmed
    assert "ignored" in str(fields)


@pytest.mark.parametrize("title", [None, 42, "", "x" * 301])
def test_malformed_board_title_degrades(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, title: object) -> None:
    from _board_fake import BoardFake
    from safo import ready
    from test_idle_ready_848 import adapter, setup_board

    instance = adapter(["good", "good"])
    instance.transport = BoardFake(instance.board, [{"number": 1, "title": title}, {"number": 2}])
    result = ready.collect(instance, {"Next"})
    assert result.unreadable == 1 and len(result.items) == 1
    setup_board(monkeypatch, ["good"])
    monkeypatch.setattr(ready, "ProjectBoardAdapter", lambda *args, **kwargs: instance)
    env = {"HOME": str(tmp_path), "SAFO_IDLE_LOG": str(tmp_path / "log"), "SAFO_IDLE_MODE": "block"}
    answer, decision, _ = idlecheck.decide({}, env, cast(idlecheck.Runner, None), 10000)
    assert decision == "degraded" and "DEGRADED" in str(answer)


def test_descriptor_comparison_detects_persistent_leak(tmp_path: Path) -> None:
    before = descriptor_targets()
    with (tmp_path / "leak").open("w"):
        assert not descriptors_settle(before, tmp_path)
