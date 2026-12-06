# SPDX-License-Identifier: Apache-2.0
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest


@pytest.mark.parametrize("operation", ["state", "log"])
def test_stalled_persistence_exits_with_warning(tmp_path: Path, operation: str) -> None:
    script = """
import os, sys, threading
from pathlib import Path
from safo import idlecheck
from safo.ready import Item, Result
idlecheck.IDLE_READ_DEADLINE_SECONDS = 0.8
event = threading.Event()
if sys.argv[1] == "state":
    idlecheck.write_private = lambda *args: event.wait()
    result = Result((Item("owner/repo#1", 1, "", ""),), 0, "hash")
    def decide(payload, env, runner, now, deadline):
        out, blocked = idlecheck.apply_policy(result, {"mode": "block"}, Path(sys.argv[2]), now, True, deadline)
        return out, "block" if blocked else "warn", {}
    idlecheck.decide = decide
else:
    idlecheck._log_row = lambda *args: event.wait()
idlecheck.run()
"""
    env = {**os.environ, "SAFO_IDLE_LOG": str(tmp_path / "log")}
    started = time.monotonic()
    result = subprocess.run(  # noqa: S603 -- fixed interpreter and test script
        [sys.executable, "-c", script, operation, str(tmp_path)],
        input='{"stop_hook_active":true}' if operation == "log" else "{}",
        text=True,
        capture_output=True,
        timeout=3,
        env=env,
        check=False,
    )
    assert time.monotonic() - started < 2
    assert result.returncode == 0
    output = json.loads(result.stdout)
    assert "DEGRADED" in output["systemMessage"]
    assert output.get("decision") != "block"
