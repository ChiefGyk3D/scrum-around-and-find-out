# SPDX-License-Identifier: Apache-2.0
import io
import json
import os
import threading
import time
from pathlib import Path
from typing import Any, cast

import pytest

from safo import idlecheck
from test_idle_ready_848 import setup_board


@pytest.mark.parametrize("kind", ["fifo", "symlink"])
@pytest.mark.parametrize("target", ["state", "temp", "log", "log_degraded", "degraded", "lock"])
def test_unsafe_paths(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, kind: str, target: str) -> None:
    setup_board(monkeypatch, ["bad"] if target in ("degraded", "log_degraded") else ["good"])
    env = {"HOME": str(tmp_path), "SAFO_IDLE_LOG": str(tmp_path / "log"), "SAFO_IDLE_MODE": "block"}
    paths = {
        "state": tmp_path / "idle-policy.json",
        "temp": tmp_path / f"idle-policy.json.{os.getpid()}.tmp",
        "log": tmp_path / "log",
        "log_degraded": tmp_path / "log",
        "degraded": tmp_path / "idle-degraded.json",
        "lock": tmp_path / "idle-policy.lock",
    }
    path = paths[target]
    if kind == "fifo":
        os.mkfifo(path)
    else:
        if target == "degraded":
            (tmp_path / "victim").write_text(json.dumps({"ts": time.time()}))
        path.symlink_to(tmp_path / "victim")
    out = io.StringIO()
    result: list[int] = []
    thread = threading.Thread(
        target=lambda: result.append(idlecheck.main_with(io.StringIO("{}"), out, env, cast(idlecheck.Runner, None))),
        daemon=True,
    )
    thread.start()
    thread.join(5)
    assert not thread.is_alive()
    assert result == [0]
    assert "DEGRADED" in out.getvalue()
    assert json.loads(out.getvalue()).get("decision") != "block"
    if kind == "symlink" and target != "degraded":
        assert not (tmp_path / "victim").exists()


@pytest.mark.parametrize("kind", ["fifo", "symlink"])
def test_active_log(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, kind: str) -> None:
    path = tmp_path / "log"
    if kind == "fifo":
        os.mkfifo(path)
    else:
        path.symlink_to(tmp_path / "victim")
    out = io.StringIO()
    result: list[int] = []
    thread = threading.Thread(
        target=lambda: result.append(
            idlecheck.main_with(io.StringIO('{"stop_hook_active":true}'), out, {"SAFO_IDLE_LOG": str(path)})
        ),
        daemon=True,
    )
    thread.start()
    thread.join(5)
    assert not thread.is_alive() and result == [0]
    assert "DEGRADED" in out.getvalue()


def test_deadline_skips_io(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def forbidden(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("file operation after reserve")

    monkeypatch.setattr(idlecheck, "safe_open", forbidden)
    out = io.StringIO()
    assert (
        idlecheck.main_with(
            io.StringIO('{"stop_hook_active":true}'),
            out,
            {"SAFO_IDLE_LOG": str(tmp_path / "log")},
            deadline=time.monotonic(),
        )
        == 0
    )
    assert "DEGRADED" in out.getvalue()


def test_regular_files(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    setup_board(monkeypatch, ["good"])
    env = {"HOME": str(tmp_path), "SAFO_IDLE_LOG": str(tmp_path / "log"), "SAFO_IDLE_MODE": "block"}
    out = io.StringIO()
    assert idlecheck.main_with(io.StringIO("{}"), out, env, cast(idlecheck.Runner, None)) == 0
    assert json.loads(out.getvalue())["decision"] == "block"
    assert (tmp_path / "idle-policy.json").is_file() and (tmp_path / "log").is_file()
