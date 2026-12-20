# SPDX-License-Identifier: Apache-2.0
import contextlib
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


@pytest.mark.parametrize("mode", [0o777, 0o775, 0o700])
def test_directory_permissions_fail_open(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, mode: int) -> None:
    setup_board(monkeypatch, ["good"])
    directory = tmp_path / "state"
    directory.mkdir(mode=0o700)
    directory.chmod(mode)
    env = {"HOME": str(tmp_path), "SAFO_IDLE_LOG": str(directory / "log"), "SAFO_IDLE_MODE": "block"}
    out = io.StringIO()
    assert idlecheck.main_with(io.StringIO("{}"), out, env, cast(idlecheck.Runner, None)) == 0
    result = json.loads(out.getvalue())
    if mode == 0o700:
        assert result["decision"] == "block"
        assert (directory / "idle-policy.json").is_file() and (directory / "log").is_file()
    else:
        assert result.get("decision") != "block"
        assert "DEGRADED" in result["systemMessage"]
        assert not list(directory.iterdir())


def test_swapped_state_entry_is_not_published(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = tmp_path / "state"
    path.write_text("original")

    def swap(directory_fd: int, name: str) -> None:
        os.unlink(name, dir_fd=directory_fd)
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory_fd)
        os.write(fd, b"swapped")
        os.close(fd)

    monkeypatch.setattr(idlecheck, "before_publish", swap)
    with pytest.raises(OSError):
        idlecheck.write_private(path, {"safe": True})
    assert path.read_text() == "original"


def test_swapped_log_entry_is_not_rotated(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = tmp_path / "idle.log"
    path.write_text("original")
    monkeypatch.setattr(idlecheck, "LOG_CAP", 1)

    def swap(directory_fd: int, name: str) -> None:
        os.unlink(name, dir_fd=directory_fd)
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory_fd)
        os.write(fd, b"swapped")
        os.close(fd)

    monkeypatch.setattr(idlecheck, "before_publish", swap)
    assert not idlecheck.log_row({"SAFO_IDLE_LOG": str(path)}, {})
    assert not path.with_suffix(".log.1").exists()


def test_oversized_lock_and_existing_temp(tmp_path: Path) -> None:
    (tmp_path / "idle-policy.lock").write_bytes(b"x" * 65537)
    assert idlecheck.locked(tmp_path) is None
    temp = tmp_path / f"state.{os.getpid()}.tmp"
    temp.write_bytes(b"x" * (idlecheck.INPUT_CAP + 1))
    with pytest.raises(OSError):
        idlecheck.write_private(tmp_path / "state", {})
    assert temp.stat().st_size == idlecheck.INPUT_CAP + 1


def test_blocked_pr_runner_uses_daemon_workers() -> None:
    event = threading.Event()
    entered = threading.Event()

    def runner(*args: Any, **kwargs: Any) -> Any:
        entered.set()
        event.wait()

    try:
        started = time.monotonic()
        _, notes = idlecheck.fetch_prs(["a/b"], runner, ".", started + 0.2)
        assert entered.is_set() and notes
        assert time.monotonic() - started < 1
    finally:
        event.set()


def test_full_pipe_output_is_bounded() -> None:
    read_fd, write_fd = os.pipe()
    try:
        os.set_blocking(write_fd, False)
        with pytest.raises(BlockingIOError):
            while True:
                os.write(write_fd, b"x" * 4096)
        with os.fdopen(write_fd, "w") as stream:
            started = time.monotonic()
            idlecheck.bounded_output(stream, "notice\n", started + 0.2)
            assert time.monotonic() - started < 1
        write_fd = -1
    finally:
        os.close(read_fd)
        if write_fd >= 0:
            os.close(write_fd)


def test_hook_process_exits_with_blocked_runner(tmp_path: Path) -> None:
    import subprocess
    import sys

    script = """import io, threading, time
from safo import idlecheck
idlecheck.fetch_prs(['a/b'], lambda *a, **k: threading.Event().wait(), '.', time.monotonic() + 0.2)
"""
    started = time.monotonic()
    run = subprocess.run
    result = run([sys.executable, "-c", script], capture_output=True, timeout=5, check=False)
    assert result.returncode == 0
    assert time.monotonic() - started < 0.2 + 4


def test_hook_process_exits_with_full_output_pipe(tmp_path: Path) -> None:
    import subprocess
    import sys

    read_fd, write_fd = os.pipe()
    try:
        os.set_blocking(write_fd, False)
        with pytest.raises(BlockingIOError):
            while True:
                os.write(write_fd, b"x" * 4096)
        script = """import io, sys, time
from safo import idlecheck
idlecheck.main_with(io.StringIO('{\"stop_hook_active\":true}'), sys.stdout,
                    {'SAFO_IDLE_LOG':'/nonexistent/dir/log'}, deadline=time.monotonic()+0.2)
"""
        started = time.monotonic()
        popen = subprocess.Popen
        child = popen([sys.executable, "-c", script], stdout=write_fd, stderr=subprocess.PIPE)
        _, stderr = child.communicate(timeout=3)
        assert child.returncode == 0, stderr
        assert time.monotonic() - started < 2
    finally:
        os.close(read_fd)
        os.close(write_fd)


def test_real_runner_kills_sleeping_child(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import signal
    import subprocess
    import sys

    pidfile = tmp_path / "child.pid"
    runner = tmp_path / "gh"
    runner.write_text(
        f"#!{sys.executable}\n"
        "import pathlib, subprocess, sys\n"
        f"child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        f"pathlib.Path({str(pidfile)!r}).write_text(str(child.pid))\n"
        "child.wait()\n"
    )
    runner.chmod(0o700)
    monkeypatch.setenv("PATH", str(tmp_path))
    deadline_seconds = 1.0
    started = time.monotonic()
    pid = None
    try:
        assert idlecheck.fetch_one("a/b", subprocess.run, str(tmp_path), started + deadline_seconds) is None
        assert time.monotonic() - started < deadline_seconds + 1.5
        pid = int(pidfile.read_text())
        # A killed orphan can briefly remain a zombie until its new parent reaps it.
        until = time.monotonic() + 5.0
        while time.monotonic() < until:
            try:
                status = Path(f"/proc/{pid}/stat").read_text().split(") ", 1)[1][0]
            except FileNotFoundError:
                break
            if status == "Z":
                break
            time.sleep(0.01)
        else:
            pytest.fail("sleeping child survived process-group kill")
    finally:
        if pid is None and pidfile.exists():
            pid = int(pidfile.read_text())
        if pid is not None:
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)


def test_escaped_pipe_holder_does_not_hold_hook(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import signal
    import subprocess
    import sys

    pidfile = tmp_path / "escaped.pid"
    gh = tmp_path / "gh"
    helper = (
        "import os, pathlib, time; os.setsid(); "
        f"pathlib.Path({str(pidfile)!r}).write_text(str(os.getpid())); time.sleep(60)"
    )
    gh.write_text(
        f"#!{sys.executable}\nimport subprocess, sys\nsubprocess.Popen([sys.executable, '-c', {helper!r}]).wait()\n"
    )
    gh.chmod(0o700)
    monkeypatch.setenv("PATH", str(tmp_path))
    script = """import io, subprocess, sys, threading, time
from safo import idlecheck
end = time.monotonic() + 0.5
worker = threading.Thread(target=idlecheck.fetch_one, args=('a/b', subprocess.run, sys.argv[1], end), daemon=True)
worker.start()
worker.join(2)
if worker.is_alive():
    sys.exit(9)
sys.exit(idlecheck.main_with(io.StringIO('{\"stop_hook_active\":true}'), sys.stdout,
                              {'SAFO_IDLE_LOG': sys.argv[1] + '/log'}, deadline=time.monotonic()+0.5))
"""
    started = time.monotonic()
    try:
        run = subprocess.run
        result = run([sys.executable, "-c", script, str(tmp_path)], capture_output=True, timeout=4, check=False)
        assert result.returncode == 0, result.stderr
        assert time.monotonic() - started < 3
        assert json.loads(result.stdout).get("decision") != "block"
        assert pidfile.exists()
    finally:
        if pidfile.exists():
            with contextlib.suppress(ProcessLookupError):
                os.kill(int(pidfile.read_text()), signal.SIGKILL)


@pytest.mark.parametrize("mode", [0o700, 0o770])
@pytest.mark.parametrize("operation", ["policy", "notice", "log"])
def test_directory_swap_degrades_without_writing_substitute(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, mode: int, operation: str
) -> None:
    directory = tmp_path / "state"
    directory.mkdir(mode=0o700)
    substitute = tmp_path / "substitute"
    substitute.mkdir(mode=mode)
    substitute.chmod(mode)
    moved = tmp_path / "original"

    def swap(path: Path, directory_fd: int) -> None:
        path.rename(moved)
        substitute.rename(path)

    monkeypatch.setattr(idlecheck, "after_directory_validation", swap)
    env = {"HOME": str(tmp_path), "SAFO_IDLE_LOG": str(directory / "log")}
    if operation == "policy":
        from safo.ready import Item, Result

        result = Result((Item("o/r#1", 1, "title", "P1"),), 0, "hash")
        message, blocked = idlecheck.apply_policy(result, {"mode": "block"}, directory, time.time(), True)
        assert not blocked and "DEGRADED" in message["systemMessage"]
    elif operation == "notice":
        assert idlecheck.degraded_notice(env, time.time(), "DEGRADED") == {"systemMessage": "DEGRADED"}
    else:
        assert not idlecheck.log_row(env, {"count": 1})
    assert not list(directory.iterdir())
    assert not list(moved.iterdir())


@pytest.mark.parametrize("target", ["log", "lock", "state"])
def test_hard_linked_files_degrade_without_writing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, target: str
) -> None:
    setup_board(monkeypatch, ["good"])
    victim = tmp_path / "victim"
    original = b"{}"
    victim.write_bytes(original)
    paths = {"log": "log", "lock": "idle-policy.lock", "state": "idle-policy.json"}
    os.link(victim, tmp_path / paths[target])
    env = {"HOME": str(tmp_path), "SAFO_IDLE_LOG": str(tmp_path / "log"), "SAFO_IDLE_MODE": "block"}
    out = io.StringIO()
    assert idlecheck.main_with(io.StringIO("{}"), out, env, cast(idlecheck.Runner, None)) == 0
    result = json.loads(out.getvalue())
    assert result.get("decision") != "block"
    assert "DEGRADED" in result["systemMessage"]
    assert victim.read_bytes() == original


@pytest.mark.parametrize("kind", ["symlink", "hardlink"])
def test_unsafe_log_does_not_record_undelivered_block(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, kind: str
) -> None:
    setup_board(monkeypatch, ["good"])
    path = tmp_path / "log"
    victim = tmp_path / "victim"
    victim.write_text("original")
    if kind == "symlink":
        path.symlink_to(victim)
    else:
        os.link(victim, path)
    env = {"HOME": str(tmp_path), "SAFO_IDLE_LOG": str(path), "SAFO_IDLE_MODE": "block"}
    out = io.StringIO()
    idlecheck.main_with(io.StringIO("{}"), out, env, cast(idlecheck.Runner, None))
    assert "DEGRADED" in json.loads(out.getvalue())["systemMessage"]
    assert not (tmp_path / "idle-policy.json").exists()
    path.unlink()
    out = io.StringIO()
    idlecheck.main_with(io.StringIO("{}"), out, env, cast(idlecheck.Runner, None))
    assert json.loads(out.getvalue())["decision"] == "block"
