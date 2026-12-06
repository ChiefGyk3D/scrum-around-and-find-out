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

from safo import idlecheck
from safo.ready import Item, Result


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


def test_transcript_huge_tail(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "transcript"
    path.write_bytes(b"x" * (idlecheck.INPUT_CAP * 2) + b'\n{"type":"assistant"}\n')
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
    assert idlecheck.owner_message_answered({"transcript_path": str(path)})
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
    before = len(os.listdir("/proc/self/fd"))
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
    assert len(os.listdir("/proc/self/fd")) == before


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
