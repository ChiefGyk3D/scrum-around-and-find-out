# SPDX-License-Identifier: Apache-2.0
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from safo import idlecheck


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
        def __init__(self, fd: int, mode: str):
            self.file = original(fd, mode)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.file.close()

        def fileno(self):
            return self.file.fileno()

        def seek(self, *args):
            return self.file.seek(*args)

        def read(self, size):
            sizes.append(size)
            return self.file.read(size)

    monkeypatch.setattr(idlecheck.os, "fdopen", Reader)
    assert idlecheck.owner_message_answered({"transcript_path": str(path)})
    assert sizes == [idlecheck.INPUT_CAP + 1]
