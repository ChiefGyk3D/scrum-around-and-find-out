# SPDX-License-Identifier: Apache-2.0
import configparser
import contextlib
import io
import json
import os
import resource
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from safo import idlealarm
from safo.credentials import find_executable
from safo.ready import Item, Result


def quarantined(state: Path) -> list[Path]:
    return sorted(state.glob("idlealarm.json.bad.*"))


def result(*ids: str) -> Result:
    return Result(tuple(Item(x, 1, "SECRET TITLE", "") for x in ids), 0, "")


def test_decisions_and_rearm(tmp_path: Any, monkeypatch: Any) -> None:
    transcript = tmp_path / "transcripts"
    transcript.mkdir()
    file = transcript / "session"
    file.write_text("x")
    os.utime(file, (100, 100))
    env = {"SAFO_IDLEALARM_TRANSCRIPTS": str(transcript), "SAFO_IDLEALARM_STATE_DIR": str(tmp_path / "state")}
    sent: list[str] = []

    def record_notification(text: str, env: Any) -> bool:
        sent.append(text)
        return True

    monkeypatch.setattr(idlealarm, "notify", record_notification)
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result())
    assert idlealarm.check(env, 2000) == "no ready cards"
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result("a/b#1"))
    assert idlealarm.check(env, 200) == "transcript fresh"
    assert idlealarm.check(env, 2000) == "alarm"
    assert idlealarm.check(env, 2000) == "already alerted"
    os.utime(file, (101, 101))
    assert idlealarm.check(env, 2000) == "alarm"
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result("a/b#2"))
    assert idlealarm.check(env, 2000) == "alarm"
    assert len(sent) == 3 and all("SECRET TITLE" not in x for x in sent)
    assert idlealarm.check(env, 2000, dry=True) == "already alerted"
    assert len(sent) == 3


def test_failure_and_unsafe_state(tmp_path: Any, monkeypatch: Any) -> None:
    t = tmp_path / "t"
    t.mkdir()
    (t / "x").write_text("x")
    os.utime(t / "x", (1, 1))
    state = tmp_path / "s"
    state.mkdir()
    env = {"SAFO_IDLEALARM_TRANSCRIPTS": str(t), "SAFO_IDLEALARM_STATE_DIR": str(state)}
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result("a/b#1"))
    monkeypatch.setattr(idlealarm, "notify", lambda *args: pytest.fail("notified"))
    p = state / "idlealarm.json"
    target = tmp_path / "target"
    target.write_text("{}")
    p.symlink_to(target)
    assert idlealarm.check(env, 2000) == "error"
    p.unlink()
    os.mkfifo(p)
    assert idlealarm.check(env, 2000) == "error"
    p.unlink()
    p.write_bytes(b"x" * 10000)
    assert idlealarm.check(env, 2000) == "error"
    p.write_text("{}")
    real_owned = idlealarm.owned
    monkeypatch.setattr(idlealarm, "owned", lambda info: real_owned(info) and info.st_ino != p.stat().st_ino)
    assert idlealarm.check(env, 2000) == "error"
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: 1 / 0)
    assert idlealarm.check(env, 2000) == "error"


def test_units() -> None:
    root = Path(__file__).resolve().parents[1] / "packaging/idlealarm"
    service = configparser.ConfigParser(interpolation=None, strict=False)
    service.read(root / "safo-idlealarm.service")
    for key in (
        "NoNewPrivileges",
        "PrivateTmp",
        "ProtectSystem",
        "ProtectHome",
        "ReadWritePaths",
        "MemoryMax",
        "CPUQuota",
        "TimeoutStartSec",
        "RestrictAddressFamilies",
    ):
        assert key in service["Service"]
    timer = configparser.ConfigParser()
    timer.read(root / "safo-idlealarm.timer")
    assert timer["Timer"]["OnUnitActiveSec"] == "5min"


def test_cli_dry_run(tmp_path: Any, monkeypatch: Any) -> None:
    from safo.cli import _run

    transcript = tmp_path / "transcripts"
    transcript.mkdir()
    (transcript / "session").write_text("x")
    os.utime(transcript / "session", (1, 1))
    source = tmp_path / "ready.json"
    source.write_text(json.dumps({"items": [{"id": "a/b#1", "number": 1, "title": "SECRET TITLE", "status": "Next"}]}))
    out = io.StringIO()
    monkeypatch.setattr(idlealarm, "notify", lambda *args: pytest.fail("sent"))
    rc = _run(
        ["idlealarm", "check", "--dry-run"],
        env={"HOME": str(tmp_path), "SAFO_READY_FILE": str(source), "SAFO_IDLEALARM_TRANSCRIPTS": str(transcript)},
        out=out,
    )
    assert rc == 0 and out.getvalue().strip() == "alarm"


@pytest.mark.parametrize("value", ["4", "241", "invalid"])
def test_invalid_threshold_falls_back_and_logs(tmp_path: Any, monkeypatch: Any, value: str) -> None:
    transcript = tmp_path / "transcripts"
    transcript.mkdir()
    session = transcript / "session"
    session.write_text("x")
    os.utime(session, (1, 1))
    state = tmp_path / "state"
    env = {
        "HOME": str(tmp_path),
        "SAFO_IDLEALARM_TRANSCRIPTS": str(transcript),
        "SAFO_IDLEALARM_STATE_DIR": str(state),
        "SAFO_IDLEALARM_MINUTES": value,
    }
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result("a/b#1"))
    sent: list[str] = []

    def record_notification(text: str, env: Any) -> bool:
        sent.append(text)
        return True

    monkeypatch.setattr(idlealarm, "notify", record_notification)
    assert idlealarm.check(env, 1202) == "alarm"
    assert "20 minutes" in sent[0]
    assert "invalid threshold" in (state / "idlealarm.log").read_text()
    assert "SECRET TITLE" not in (state / "idlealarm.log").read_text()


def test_hardening_values() -> None:
    root = Path(__file__).resolve().parents[1] / "packaging/idlealarm"
    service = configparser.ConfigParser(interpolation=None, strict=False)
    assert service.read(root / "safo-idlealarm.service")
    required = {
        "PrivateDevices": "yes",
        "ProtectKernelTunables": "yes",
        "ProtectKernelModules": "yes",
        "ProtectControlGroups": "yes",
        "ProtectClock": "yes",
        "RestrictSUIDSGID": "yes",
        "LockPersonality": "yes",
        "SystemCallArchitectures": "native",
        "UMask": "0077",
        "CapabilityBoundingSet": "",
        "NoNewPrivileges": "yes",
        "PrivateTmp": "yes",
        "ProtectSystem": "strict",
        "ProtectHome": "read-only",
        "ReadWritePaths": "%h/.local/state/safo/idlealarm",
        "MemoryMax": "256M",
        "CPUQuota": "50%",
        "TimeoutStartSec": "45",
        "RestrictAddressFamilies": "AF_INET AF_INET6 AF_UNIX",
    }
    for key, value in required.items():
        assert service["Service"][key] == value
    assert "RuntimeMaxSec" not in service["Service"]
    timer = configparser.ConfigParser(interpolation=None, strict=False)
    assert timer.read(root / "safo-idlealarm.timer")
    assert timer["Timer"]["Unit"] == "safo-idlealarm.service"


def test_idlealarm_unit_execution_policy() -> None:
    unit = (Path(__file__).resolve().parents[1] / "packaging/idlealarm/safo-idlealarm.service").read_text()
    lines = unit.splitlines()
    assert not any(line.startswith("EnvironmentFile=") for line in lines)
    command = next(line.removeprefix("ExecStart=") for line in lines if line.startswith("ExecStart="))
    assert command.startswith(("/", "%h/"))
    assert "/usr/bin/env" not in command
    assert "Environment=PATH=/usr/bin:/bin" in lines
    assert "Environment=SAFO_IDLEALARM_STATE_DIR=%h/.local/state/safo/idlealarm" in lines


def test_units_forbidden_relaxations() -> None:
    root = Path(__file__).resolve().parents[1] / "packaging/idlealarm"
    service = configparser.ConfigParser(interpolation=None, strict=False)
    assert service.read(root / "safo-idlealarm.service")
    forbidden = {"User": "root", "PrivateNetwork": "no"}
    for key, value in forbidden.items():
        assert service["Service"].get(key, "").casefold() != value


def test_units_systemd_verify(tmp_path: Path) -> None:
    binary = shutil.which("systemd-analyze")
    if binary is None:
        pytest.skip("systemd-analyze is unavailable")
    root = Path(__file__).resolve().parents[1] / "packaging/idlealarm"
    stub = tmp_path / ".local/bin/safo"
    stub.parent.mkdir(parents=True)
    stub.write_text("#!/bin/sh")
    stub.chmod(0o755)
    (tmp_path / ".local/state/safo/idlealarm").mkdir(parents=True)
    env = {**os.environ, "HOME": str(tmp_path)}
    verified = subprocess.run(  # noqa: S603 -- resolved executable and repository-owned unit paths
        [binary, "verify", str(root / "safo-idlealarm.service"), str(root / "safo-idlealarm.timer")],
        check=False,
        capture_output=True,
        env=env,
    )
    assert verified.returncode == 0
    assert verified.stderr == b""


@pytest.mark.parametrize("minutes", [5, 240])
def test_threshold_boundaries(tmp_path: Any, monkeypatch: Any, minutes: int) -> None:
    transcript = tmp_path / "t"
    transcript.mkdir()
    session = transcript / "session"
    session.write_text("x")
    os.utime(session, (1, 1))
    env = {"HOME": str(tmp_path), "SAFO_IDLEALARM_TRANSCRIPTS": str(transcript), "SAFO_IDLEALARM_MINUTES": str(minutes)}
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result("a/b#1"))
    monkeypatch.setattr(idlealarm, "notify", lambda *args: True)
    assert idlealarm.check(env, minutes * 60) == "transcript fresh"
    assert idlealarm.check(env, minutes * 60 + 1) == "alarm"


def test_board_failure_exit_nonzero_silent(tmp_path: Any, monkeypatch: Any) -> None:
    from safo.cli import _run

    def fail(ctx: Any) -> None:
        raise OSError("board failed")

    monkeypatch.setattr(idlealarm, "read_ready", fail)
    monkeypatch.setattr(idlealarm, "notify", lambda *args: pytest.fail("sent"))
    out = io.StringIO()
    assert _run(["idlealarm", "check"], env={"HOME": str(tmp_path)}, out=out) == 1
    assert out.getvalue() == ""


def test_untrusted_path_notifier_never_runs(tmp_path: Any, monkeypatch: Any) -> None:
    marker = tmp_path / "marker"
    fake = tmp_path / "notify-send"
    fake.write_text(f"#!/bin/sh\ntouch '{marker}'\n")
    fake.chmod(0o755)
    calls: list[Any] = []
    real_find = find_executable

    def find(name: Any, env: Any, **kwargs: Any) -> Any:
        found = real_find(name, env, **kwargs)
        calls.append(found)
        return found

    monkeypatch.setattr(idlealarm, "find_executable", find)
    idlealarm.notify("alarm", {"PATH": f"{tmp_path}:/usr/bin:/bin"})
    assert calls and calls[0] != str(fake)
    assert not marker.exists()


def test_notification_arguments_and_environment(monkeypatch: Any) -> None:
    calls: list[Any] = []
    monkeypatch.setattr(idlealarm, "find_executable", lambda *args, **kwargs: "/usr/bin/notify-send")

    class Child:
        def wait(self, timeout: float) -> int:
            return 0

    def popen(*args: Any, **kwargs: Any) -> Child:
        calls.append((args, kwargs))
        return Child()

    monkeypatch.setattr(subprocess, "Popen", popen)
    idlealarm.notify("--leading text", {"SECRET_VALUE": "secret", "DISPLAY": ":1", "PATH": "/hostile"})
    args, kwargs = calls[0]
    assert args[0] == ["/usr/bin/notify-send", "--", "SAFO idle alarm", "--leading text"]
    assert kwargs["env"] == {"DISPLAY": ":1", "PATH": "/usr/bin:/bin"}


def test_missing_notifier_is_silent_and_logs(tmp_path: Any, monkeypatch: Any, capsys: Any) -> None:
    transcript = tmp_path / "transcripts"
    transcript.mkdir()
    session = transcript / "session"
    session.write_text("x")
    os.utime(session, (1, 1))
    state = tmp_path / "state"
    env = {"HOME": str(tmp_path), "SAFO_IDLEALARM_TRANSCRIPTS": str(transcript), "SAFO_IDLEALARM_STATE_DIR": str(state)}
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result("a/b#1"))
    monkeypatch.setattr(idlealarm, "find_executable", lambda *args, **kwargs: None)
    calls: list[Any] = []
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: calls.append(args))
    assert idlealarm.check(env, 2000) == "alarm"
    assert calls == []
    assert "1 ready cards" in (state / "idlealarm.log").read_text()
    assert capsys.readouterr() == ("", "")


def test_duplicate_state_keys_degrade_silently(tmp_path: Any, monkeypatch: Any, capsys: Any) -> None:
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    state_file = state / "idlealarm.json"
    original = '{"ready":"first","ready":"second"}'
    state_file.write_text(original)
    state_file.chmod(0o600)
    env = {"HOME": str(tmp_path), "SAFO_IDLEALARM_STATE_DIR": str(state)}
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result())
    monkeypatch.setattr(idlealarm, "notify", lambda *args: pytest.fail("notified"))
    assert idlealarm.check(env, 2000) == "no ready cards"
    files = quarantined(state)
    assert len(files) == 1
    assert files[0].read_text() == original
    assert json.loads(state_file.read_text()) == {"version": 1, "status": "quiet"}
    assert idlealarm.check(env, 2001) == "no ready cards"
    assert quarantined(state) == files
    assert files[0].read_text() == original
    assert not (state / "idlealarm.log").exists()
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("failure", ["absent", "exit", "timeout"])
def test_notification_retry_and_rearm(tmp_path: Any, monkeypatch: Any, failure: str) -> None:
    transcript = tmp_path / "transcripts"
    transcript.mkdir()
    session = transcript / "session"
    session.write_text("x")
    os.utime(session, (1, 1))
    state = tmp_path / "state"
    env = {"HOME": str(tmp_path), "SAFO_IDLEALARM_TRANSCRIPTS": str(transcript), "SAFO_IDLEALARM_STATE_DIR": str(state)}
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result("a/b#1"))
    calls: list[int] = []
    monkeypatch.setattr(
        idlealarm, "find_executable", lambda *args, **kwargs: None if failure == "absent" else "/usr/bin/notify-send"
    )

    class Child:
        pid = 123

        def wait(self, timeout: float) -> int:
            if failure == "timeout" and timeout == 3:
                raise subprocess.TimeoutExpired("notify-send", 3)
            return 1

    def popen(*args: Any, **kwargs: Any) -> Child:
        calls.append(1)
        return Child()

    monkeypatch.setattr(subprocess, "Popen", popen)
    monkeypatch.setattr(os, "killpg", lambda *args: None)
    assert idlealarm.check(env, 2000) == "alarm"
    saved = json.loads((state / "idlealarm.json").read_text())
    assert saved["status"] == "notify-failed" and saved["attempts"] == 1 and saved["last_attempt"] == 2000
    assert idlealarm.check(env, 2899) != "alarm"
    for attempt in range(2, 7):
        idlealarm.check(env, 2000 + (attempt - 1) * 900)
    idlealarm.check(env, 2000 + 6 * 900)
    assert json.loads((state / "idlealarm.json").read_text())["attempts"] == 6
    assert len(calls) == (0 if failure == "absent" else 6)
    assert len((state / "idlealarm.log").read_text().splitlines()) == 1
    os.utime(session, (2, 2))
    idlealarm.check(env, 8000)
    assert json.loads((state / "idlealarm.json").read_text())["attempts"] == 1


def test_notification_success_after_failure(tmp_path: Any, monkeypatch: Any) -> None:
    transcript = tmp_path / "transcripts"
    transcript.mkdir()
    session = transcript / "session"
    session.write_text("x")
    os.utime(session, (1, 1))
    state = tmp_path / "state"
    env = {"HOME": str(tmp_path), "SAFO_IDLEALARM_TRANSCRIPTS": str(transcript), "SAFO_IDLEALARM_STATE_DIR": str(state)}
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result("a/b#1"))
    outcomes = iter([False, True])
    monkeypatch.setattr(idlealarm, "notify", lambda *args: next(outcomes))
    idlealarm.check(env, 2000)
    idlealarm.check(env, 2900)
    assert json.loads((state / "idlealarm.json").read_text())["status"] == "alerted"
    assert idlealarm.check(env, 3800) == "already alerted"


@pytest.mark.parametrize("name", ["idlealarm.json", "idlealarm.lock", "idlealarm.log"])
@pytest.mark.parametrize("fault", ["links", "mode"])
def test_private_files_rejected(tmp_path: Path, name: str, fault: str) -> None:
    dfd = idlealarm.directory(tmp_path)
    path = tmp_path / name
    path.write_text("{}")
    path.chmod(0o600)
    if fault == "links":
        os.link(path, tmp_path / "other")
    else:
        path.chmod(0o640)
    try:
        with pytest.raises(OSError):
            idlealarm.safe_file(dfd, name, os.O_RDONLY)
    finally:
        os.close(dfd)


def test_private_directory_rejected(tmp_path: Path) -> None:
    tmp_path.chmod(0o770)
    with pytest.raises(OSError):
        idlealarm.directory(tmp_path)


@pytest.mark.parametrize("size", [65534, 65535, 65536, 65537])
def test_log_rotation(tmp_path: Path, size: int) -> None:
    path = tmp_path / "idlealarm.log"
    path.write_bytes(b"x" * size)
    path.chmod(0o600)
    dfd = idlealarm.directory(tmp_path)
    try:
        idlealarm.log(dfd, "x")
    finally:
        os.close(dfd)
    assert path.stat().st_size <= 65536
    if size + 2 > 65536:
        assert (tmp_path / "idlealarm.log.1").read_bytes() == b"x" * size
    else:
        assert not (tmp_path / "idlealarm.log.1").exists()


@pytest.mark.parametrize("action", ["status", "check"])
@pytest.mark.parametrize("exists", [False, True])
def test_dry_run_state_tree_unchanged(tmp_path: Path, monkeypatch: Any, action: str, exists: bool) -> None:
    from safo.cli import _run

    state = tmp_path / "state"
    if exists:
        state.mkdir(mode=0o700)
        (state / "idlealarm.json").write_text("{}")
        (state / "idlealarm.json").chmod(0o600)

    def snapshot() -> list[tuple[str, bytes, int, int, int]]:
        return (
            [
                (
                    str(p.relative_to(tmp_path)),
                    p.read_bytes() if p.is_file() else b"",
                    p.stat().st_mode,
                    p.stat().st_mtime_ns,
                    p.stat().st_ctime_ns,
                )
                for p in [state, *sorted(state.iterdir())]
            ]
            if state.exists()
            else []
        )

    before = snapshot()
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result())
    args = ["idlealarm", action] + (["--dry-run"] if action == "check" else [])
    assert _run(args, env={"HOME": str(tmp_path), "SAFO_IDLEALARM_STATE_DIR": str(state)}, out=io.StringIO()) == 0
    assert snapshot() == before


def test_entry_deadline_covers_hung_startup() -> None:
    import sys

    code = """
import signal, sys, time
from safo import cli
original = signal.setitimer
def fast(which, seconds, *args):
    assert seconds == 25
    return original(which, 0.2, *args)
signal.setitimer = fast
cli.wrapper.early_refusal = lambda *args: time.sleep(10)
sys.argv = ["safo", "idlealarm", "check"]
cli.run()
"""
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, timeout=4, check=False)  # noqa: S603
    assert proc.returncode == 0
    assert proc.stdout == b""
    assert proc.stderr == b""


def test_notifier_kills_term_ignoring_child(tmp_path: Any, monkeypatch: Any) -> None:
    import time

    script = tmp_path / "notifier"
    marker = tmp_path / "ready"
    script.write_text(f"#!/bin/sh\ntrap '' TERM\necho $$ > '{marker}'\nwhile :; do sleep 1; done\n")
    script.chmod(0o755)
    monkeypatch.setattr(idlealarm, "find_executable", lambda *args, **kwargs: str(script))
    started = time.monotonic()
    assert not idlealarm.notify("test", {})
    assert marker.exists()
    pid = int(marker.read_text())
    try:
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(pid, 9)
    assert time.monotonic() - started < 6


def test_scan_budget_and_no_follow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "tree"
    root.mkdir()
    (root / "one").write_text("x")
    (root / "two").write_text("x")
    monkeypatch.setattr(idlealarm, "SCAN_ENTRIES", 1, raising=False)
    with pytest.raises(OSError):
        idlealarm.newest(root)


def test_timestamp_validity_and_clock_rearm(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "tree"
    root.mkdir()
    session = root / "session"
    session.write_text("x")
    env = {"SAFO_IDLEALARM_TRANSCRIPTS": str(root), "SAFO_IDLEALARM_STATE_DIR": str(tmp_path / "state")}
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result("a/b#1"))
    monkeypatch.setattr(idlealarm, "notify", lambda *args: True)
    os.utime(session, (0, 0))
    assert idlealarm.check(env, 2000) == "error"
    os.utime(session, (2301, 2301))
    assert idlealarm.check(env, 2000) == "error"
    os.utime(session, (1, 1))
    assert idlealarm.check(env, 2000) == "alarm"
    assert idlealarm.check(env, 1900) == "alarm"


def test_corrupt_state_recovers_without_repeat(tmp_path: Path, monkeypatch: Any) -> None:
    transcript = tmp_path / "transcripts"
    transcript.mkdir()
    (transcript / "entry").write_text("x")
    os.utime(transcript / "entry", (1, 1))
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    path = state / "idlealarm.json"
    path.write_text('{"status": 7}')
    path.chmod(0o600)
    env = {"SAFO_IDLEALARM_TRANSCRIPTS": str(transcript), "SAFO_IDLEALARM_STATE_DIR": str(state)}
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result("a/b#1"))
    sent: list[str] = []

    def record_notification(text: str, env: Any) -> bool:
        sent.append(text)
        return True

    monkeypatch.setattr(idlealarm, "notify", record_notification)
    assert idlealarm.check(env, 1000) == "transcript fresh"
    files = quarantined(state)
    assert len(files) == 1
    assert files[0].read_text() == '{"status": 7}'
    first = state / "idlealarm.json.bad.20000101000000.1"
    files[0].rename(first)
    assert idlealarm.check(env, 2000) == "alarm"
    assert idlealarm.check(env, 2001) == "already alerted"
    assert len(sent) == 1
    path.write_text('{"status": 8}')
    assert idlealarm.check(env, 2002) == "alarm"
    files = quarantined(state)
    assert len(files) == 2
    assert first.read_text() == '{"status": 7}'
    assert files[1].read_text() == '{"status": 8}'
    assert idlealarm.check(env, 2003) == "already alerted"
    assert len(sent) == 2


def test_missing_configuration_error_is_rate_limited(tmp_path: Path, monkeypatch: Any, capsys: Any) -> None:
    env = {"SAFO_IDLEALARM_STATE_DIR": str(tmp_path / "state")}
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result("a/b#1"))
    for now in (2000, 2001, 5599):
        assert idlealarm.check(env, now) == "error"
    assert len((tmp_path / "state" / "idlealarm.log").read_text().splitlines()) == 1
    assert capsys.readouterr() == ("", "")


def test_idlealarm_typechecks() -> None:
    root = Path(__file__).resolve().parents[1]
    completed = subprocess.run(
        [sys.executable, "-m", "mypy", "src/safo/idlealarm.py", "tests/test_idlealarm_900.py"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr


def test_missing_configuration_cli_rate_limit_boundary(tmp_path: Any, monkeypatch: Any) -> None:
    from safo.cli import _run

    state = tmp_path / "state"
    env = {"HOME": str(tmp_path), "SAFO_IDLEALARM_STATE_DIR": str(state)}
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result("a/b#1"))
    for now in (2000, 2001, 5599):
        monkeypatch.setattr(time, "time", lambda now=now: now)
        assert _run(["idlealarm", "check"], env=env, out=io.StringIO()) == 1
    assert (state / "idlealarm.log").read_text().splitlines() == ["idle alarm check failed"]
    monkeypatch.setattr(time, "time", lambda: 5600)
    assert _run(["idlealarm", "check"], env=env, out=io.StringIO()) == 1
    assert (state / "idlealarm.log").read_text().splitlines() == ["idle alarm check failed"] * 2


@pytest.mark.parametrize(
    "change",
    [
        {"attempts": "x"},
        {"attempts": True},
        {"attempts": -1},
        {"attempts": 7},
        {"last_attempt": None},
        {"last_attempt": True},
        {"last_attempt": float("inf")},
        {"last_attempt": -1},
        {"extra": 1},
        {"version": 2},
        {"status": "alerted"},
        {"status": "alerted", "alert_time": True},
    ],
)
def test_invalid_versioned_state_recovers(tmp_path: Path, monkeypatch: Any, change: dict[str, Any]) -> None:
    import hashlib

    transcript = tmp_path / "transcripts"
    transcript.mkdir()
    entry = transcript / "entry"
    entry.write_text("x")
    os.utime(entry, (1, 1))
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    path = state / "idlealarm.json"
    data: dict[str, Any] = {
        "version": 1,
        "status": "notify-failed",
        "ready": hashlib.sha256(json.dumps(["a/b#1"]).encode()).hexdigest(),
        "transcript": entry.stat().st_mtime_ns,
        "attempts": 1,
        "last_attempt": 1,
        "observed_monotonic": 1,
    }
    data.update(change)
    if change == {"last_attempt": None}:
        del data["last_attempt"]
    path.write_text(json.dumps(data))
    path.chmod(0o600)
    env = {"SAFO_IDLEALARM_TRANSCRIPTS": str(transcript), "SAFO_IDLEALARM_STATE_DIR": str(state)}
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result("a/b#1"))
    sent: list[str] = []

    def record(text: str, env: Any) -> bool:
        sent.append(text)
        return True

    monkeypatch.setattr(idlealarm, "notify", record)
    assert idlealarm.check(env, 1000) == "transcript fresh"
    files = quarantined(state)
    assert len(files) == 1
    assert json.loads(files[0].read_text()) == data
    assert json.loads(path.read_text()) == {"version": 1, "status": "quiet"}
    assert idlealarm.check(env, 2000) == "alarm"
    assert idlealarm.check(env, 2001) == "already alerted"
    assert len(sent) == 1


@pytest.mark.parametrize("operation", ["publish", "quarantine", "rotation"])
def test_durable_rename_order(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, operation: str) -> None:
    events: list[str] = []
    real_fsync, real_replace = os.fsync, os.replace

    def fsync(fd: int) -> None:
        events.append("directory sync" if os.path.samestat(os.fstat(fd), tmp_path.stat()) else "file sync")
        real_fsync(fd)

    def replace(src: str, dst: str, **kwargs: Any) -> None:
        events.append("rename")
        real_replace(src, dst, **kwargs)

    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(os, "replace", replace)
    if operation == "quarantine":
        path = tmp_path / "idlealarm.json"
        path.write_text('{"status": 7}')
        path.chmod(0o600)
        monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result())
        idlealarm.check({"SAFO_IDLEALARM_STATE_DIR": str(tmp_path)}, 2000)
        assert events[:3] == ["file sync", "rename", "directory sync"]
    else:
        if operation == "rotation":
            path = tmp_path / "idlealarm.log"
            path.write_bytes(b"x" * idlealarm.LOG_CAP)
            path.chmod(0o600)
        dfd = idlealarm.directory(tmp_path)
        try:
            if operation == "publish":
                idlealarm.publish(dfd, {"version": 1, "status": "quiet"})
            else:
                idlealarm.log(dfd, "x")
        finally:
            os.close(dfd)
        expected = ["file sync", "rename", "directory sync"]
        if operation == "rotation":
            expected += ["file sync", "directory sync"]
        assert events == expected


@pytest.mark.parametrize("kind", ["empty-dir", "nonempty-dir", "fifo", "symlink", "hardlink"])
def test_quarantine_obstructed_target(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    live = state / "idlealarm.json"
    live.write_text('{"status": 7}')
    live.chmod(0o600)
    target = state / "idlealarm.json.bad"
    outside = tmp_path / "outside"
    outside.write_text("keep")
    if kind.endswith("dir"):
        target.mkdir()
        if kind == "nonempty-dir":
            (target / "keep").write_text("keep")
    elif kind == "fifo":
        os.mkfifo(target)
    elif kind == "symlink":
        target.symlink_to(outside)
    else:
        os.link(outside, target)
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result())
    env = {"SAFO_IDLEALARM_STATE_DIR": str(state)}
    assert idlealarm.check(env, 1000) == "no ready cards"
    assert json.loads(live.read_text())["status"] == "quiet"
    files = quarantined(state)
    assert len(files) == 1
    assert files[0].read_text() == '{"status": 7}'
    assert outside.read_text() == "keep"
    if kind == "nonempty-dir":
        assert (target / "keep").read_text() == "keep"


def test_quarantine_rotation_preserves_unrelated_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    live = state / "idlealarm.json"
    live.write_text('{"status": 7}')
    live.chmod(0o600)
    existing = [state / f"idlealarm.json.bad.2020010100000{index}.{index}" for index in range(3)]
    for path in existing:
        path.write_text(path.name)
    unrelated = state / "idlealarm.json.bad.keepme"
    unrelated.write_text("keep")
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result())
    assert idlealarm.check({"SAFO_IDLEALARM_STATE_DIR": str(state)}, 1000) == "no ready cards"
    assert not existing[0].exists()
    assert all(path.read_text() == path.name for path in existing[1:])
    assert unrelated.read_text() == "keep"
    recovered = [path for path in quarantined(state) if path != unrelated]
    assert len(recovered) == 3
    assert [path.read_text() for path in recovered if path not in existing] == ['{"status": 7}']
    assert json.loads(live.read_text())["status"] == "quiet"
    assert capsys.readouterr() == ("", "")


def test_diagnostics_share_hourly_limit(tmp_path: Any, monkeypatch: Any) -> None:
    env = {
        "SAFO_IDLEALARM_STATE_DIR": str(tmp_path),
        "SAFO_IDLEALARM_MINUTES": "bad",
        "SAFO_IDLEALARM_TRANSCRIPTS": str(tmp_path),
    }
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result("a/b#1"))
    monkeypatch.setattr(idlealarm, "newest", lambda *args: (_ for _ in ()).throw(idlealarm.ScanBudget()))
    for now in (1000, 1900, 2800, 3700, 4600):
        assert idlealarm.check(env, now) == "error"
    assert len((tmp_path / "idlealarm.log").read_text().splitlines()) == 2
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result())
    for now in (4700, 5600, 6500, 7400, 8200):
        idlealarm.check(env, now)
    assert len((tmp_path / "idlealarm.log").read_text().splitlines()) == 3


def test_unrelated_argument_does_not_arm_deadline(monkeypatch: Any) -> None:
    import signal

    from safo import cli, wrapper

    monkeypatch.setattr(sys, "argv", ["safo", "--board", "idlealarm", "validate"])
    monkeypatch.setattr(signal, "setitimer", lambda *args: pytest.fail("armed"))
    monkeypatch.setattr(wrapper, "early_refusal", lambda *args: 0)
    with pytest.raises(SystemExit):
        cli.run()


def test_version_request_does_not_arm_deadline(monkeypatch: Any) -> None:
    import signal

    from safo import cli, wrapper

    monkeypatch.setattr(sys, "argv", ["safo", "--version", "idlealarm"])
    monkeypatch.setattr(signal, "setitimer", lambda *args: pytest.fail("armed"))
    monkeypatch.setattr(wrapper, "early_refusal", lambda *args: 0)
    with pytest.raises(SystemExit):
        cli.run()


@pytest.mark.parametrize("content", [b"{bad}", b'{"version":1,', b"\xff"])
def test_corrupt_decoding_recovers_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any, content: bytes
) -> None:
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    path = state / "idlealarm.json"
    path.write_bytes(content)
    os.chmod(path, 0o600)
    env = {"HOME": str(tmp_path), "SAFO_IDLEALARM_STATE_DIR": str(state)}
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result())
    assert idlealarm.check(env, 2000) == "no ready cards"
    quarantines = quarantined(state)
    assert len(quarantines) == 1
    assert quarantines[0].read_bytes() == content
    assert json.loads(path.read_text()) == {"version": 1, "status": "quiet"}
    assert idlealarm.check(env, 2001) == "no ready cards"
    assert quarantined(state) == quarantines
    assert not (state / "idlealarm.log").exists()
    assert capsys.readouterr() == ("", "")


def test_interrupted_notification_is_claimed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    transcript = tmp_path / "transcripts"
    transcript.mkdir()
    session = transcript / "session"
    session.write_text("x")
    os.utime(session, (1, 1))
    state = tmp_path / "state"
    env = {"HOME": str(tmp_path), "SAFO_IDLEALARM_TRANSCRIPTS": str(transcript), "SAFO_IDLEALARM_STATE_DIR": str(state)}
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result("a/b#1"))
    sent: list[int] = []

    def interrupted(*args: Any) -> bool:
        sent.append(1)
        os.kill(os.getpid(), signal.SIGALRM)
        return True

    def alarm_handler(signum: int, frame: Any) -> None:
        raise SystemExit(0)

    monkeypatch.setattr(idlealarm, "notify", interrupted)
    previous = signal.signal(signal.SIGALRM, alarm_handler)
    try:
        with pytest.raises(SystemExit):
            idlealarm.check(env, 2000)
    finally:
        signal.signal(signal.SIGALRM, previous)
    assert json.loads((state / "idlealarm.json").read_text())["status"] == "claimed"
    assert idlealarm.check(env, 2001) == "already alerted"
    assert sent == [1]
    assert idlealarm.check(env, 2600) == "already alerted"

    def record(*args: Any) -> bool:
        sent.append(1)
        return True

    monkeypatch.setattr(idlealarm, "notify", record)
    assert idlealarm.check(env, 2900) == "already alerted"
    assert sent == [1]


def test_incomplete_ready_preserves_identity(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    transcript = tmp_path / "transcripts"
    transcript.mkdir()
    session = transcript / "session"
    session.write_text("x")
    os.utime(session, (1, 1))
    env = {"SAFO_IDLEALARM_TRANSCRIPTS": str(transcript), "SAFO_IDLEALARM_STATE_DIR": str(tmp_path / "state")}
    observations = iter(
        [
            result("a/b#1"),
            Result(result("a/b#1", "a/b#2").items, 0, "", truncated=True),
            Result((), 0, "", unreadable=1),
            result("a/b#1"),
        ]
    )
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: next(observations))
    sent: list[int] = []

    def record(*args: Any) -> bool:
        sent.append(1)
        return True

    monkeypatch.setattr(idlealarm, "notify", record)
    assert idlealarm.check(env, 2000) == "alarm"
    assert idlealarm.check(env, 2300) == "error"
    assert idlealarm.check(env, 2600) == "error"
    assert idlealarm.check(env, 2900) == "already alerted"
    assert sent == [1]


def test_transcript_siblings_under_descriptor_limit(tmp_path: Path) -> None:
    for i in range(80):
        (tmp_path / str(i)).mkdir()
    (tmp_path / "session").write_text("x")
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    try:
        resource.setrlimit(resource.RLIMIT_NOFILE, (min(64, soft), hard))
        assert idlealarm.newest(tmp_path) > 0
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


def test_future_diagnostic_is_quarantined(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state = tmp_path / "idlealarm.json"
    record = {"version": 1, "status": "quiet", "last_diagnostic": 2301}
    state.write_text(json.dumps(record))
    state.chmod(0o600)
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result())
    env = {"SAFO_IDLEALARM_STATE_DIR": str(tmp_path)}
    assert idlealarm.check(env, 2000) == "no ready cards"
    quarantines = quarantined(tmp_path)
    assert len(quarantines) == 1
    assert json.loads(quarantines[0].read_text()) == record
    assert json.loads(state.read_text()) == {"version": 1, "status": "quiet"}
    assert idlealarm.check(env, 2001) == "no ready cards"
    assert quarantined(tmp_path) == quarantines


def test_default_state_directory(tmp_path: Path) -> None:
    assert idlealarm.state_dir({"HOME": str(tmp_path)}) == tmp_path / ".local/state/safo/idlealarm"


def test_log_syncs_before_return(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dfd = idlealarm.directory(tmp_path)
    calls: list[int] = []
    real_fsync = os.fsync

    def sync(fd: int) -> None:
        calls.append(fd)
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", sync)
    try:
        idlealarm.log(dfd, "alarm")
        assert len(calls) >= 2
    finally:
        os.close(dfd)


@pytest.mark.parametrize("status", ["alerted", "claimed", "notify-failed"])
def test_reboot_preserves_notification_identity(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status: str) -> None:
    import hashlib

    transcript = tmp_path / "transcript"
    transcript.mkdir()
    session = transcript / "session"
    session.write_text("x")
    os.utime(session, (1, 1))
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    record: dict[str, Any] = {
        "version": 1,
        "status": status,
        "ready": hashlib.sha256(json.dumps(["a/b#1"]).encode()).hexdigest(),
        "transcript": 1000000000,
        "observed_monotonic": 86400,
    }
    if status == "alerted":
        record["alert_time"] = 1900
    else:
        record.update(attempts=1, last_attempt=1900)
        if status == "claimed":
            record["attempt_id"] = "a" * 32
    path = state / "idlealarm.json"
    path.write_text(json.dumps(record))
    path.chmod(0o600)
    monkeypatch.setattr(time, "monotonic", lambda: 1.0)
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result("a/b#1"))
    monkeypatch.setattr(idlealarm, "notify", lambda *args: pytest.fail("re-delivered"))
    env = {"SAFO_IDLEALARM_TRANSCRIPTS": str(transcript), "SAFO_IDLEALARM_STATE_DIR": str(state)}
    assert idlealarm.check(env, 2000) == ("notify-failed" if status == "notify-failed" else "already alerted")


def test_oversize_state_recovers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "idlealarm.json"
    path.write_bytes(b"x" * 4097)
    path.chmod(0o600)
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result())
    assert idlealarm.check({"SAFO_IDLEALARM_STATE_DIR": str(tmp_path)}, 2000) == "no ready cards"
    assert json.loads(path.read_text())["status"] == "quiet"
    assert len(quarantined(tmp_path)) == 1


def test_quarantine_exact_obstruction_retains_evidence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    live = tmp_path / "idlealarm.json"
    live.write_text('{"status": 7}')
    live.chmod(0o600)
    name = "idlealarm.json.bad.20261206000000.42.abcdef12"
    retained = [tmp_path / f"idlealarm.json.bad.2020010100000{i}.1.12345678" for i in range(3)]
    for path in retained:
        path.write_text("evidence")
    (tmp_path / name).mkdir()
    monkeypatch.setattr(idlealarm, "quarantine_name", lambda: name, raising=False)
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result())
    env = {"SAFO_IDLEALARM_STATE_DIR": str(tmp_path)}
    assert idlealarm.check(env, 1000) == "error"
    assert live.read_text() == '{"status": 7}'
    assert all(path.read_text() == "evidence" for path in retained)
    assert (tmp_path / "idlealarm.log").read_text().splitlines() == ["idle alarm check failed"]
    assert idlealarm.check(env, 1001) == "error"
    assert (tmp_path / "idlealarm.log").read_text().splitlines() == ["idle alarm check failed"]


@pytest.mark.parametrize("args", [["idlealarm"], ["idlealarm", "check", "--unknown"], ["idlealarm", "unknown"]])
def test_idlealarm_bad_args_silent(args: list[str]) -> None:
    proc = subprocess.run(  # noqa: S603 -- fixed interpreter and test arguments
        [sys.executable, "-m", "safo", *args], capture_output=True, text=True, check=False
    )
    assert (proc.returncode, proc.stdout, proc.stderr) == (0, "", "")


def test_quarantine_same_second_distinct_names(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "getpid", lambda: 42)
    values = iter([b"abcd", b"efgh"])
    monkeypatch.setattr(os, "urandom", lambda size: next(values))
    dfd = idlealarm.directory(tmp_path)
    try:
        for content in ("first", "second"):
            (tmp_path / "idlealarm.json").write_text(content)
            idlealarm.quarantine(dfd)
    finally:
        os.close(dfd)
    assert sorted(path.read_text() for path in quarantined(tmp_path)) == ["first", "second"]


def test_claimed_stays_suppressed_after_clock_step(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    transcript = tmp_path / "transcripts"
    transcript.mkdir()
    session = transcript / "session"
    session.write_text("x")
    os.utime(session, (1, 1))
    state = tmp_path / "state"
    env = {"HOME": str(tmp_path), "SAFO_IDLEALARM_TRANSCRIPTS": str(transcript), "SAFO_IDLEALARM_STATE_DIR": str(state)}
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result("a/b#1"))

    def interrupted(*args: Any) -> bool:
        raise SystemExit(0)

    monkeypatch.setattr(idlealarm, "notify", interrupted)
    with pytest.raises(SystemExit):
        idlealarm.check(env, 2000)
    assert idlealarm.check(env, 1900) == "already alerted"


def test_quarantine_prunes_regular_files_past_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    obstruction = tmp_path / "idlealarm.json.bad.00000000000000.1.deadbeef"
    obstruction.mkdir()
    link = tmp_path / "idlealarm.json.bad.99999999999999.1.deadbeef"
    link.symlink_to(obstruction)
    existing = [tmp_path / f"idlealarm.json.bad.2020010100000{i}.1.deadbeef" for i in range(4)]
    for path in existing:
        path.write_text("old")
    live = tmp_path / "idlealarm.json"
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result())
    for now in (1000, 1001):
        live.write_text('{"status": 7}')
        live.chmod(0o600)
        assert idlealarm.check({"SAFO_IDLEALARM_STATE_DIR": str(tmp_path)}, now) == "no ready cards"
        assert json.loads(live.read_text())["status"] == "quiet"
        assert obstruction.is_dir()
        assert link.is_symlink()
        assert len([path for path in quarantined(tmp_path) if path.is_file()]) == 3
    assert not existing[0].exists()


def test_quarantine_pruning_failure_does_not_block_recovery(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for index in range(4):
        (tmp_path / f"idlealarm.json.bad.2020010100000{index}.1.deadbeef").write_text("old")
    real_unlink = os.unlink

    def fail_one(path: Any, *args: Any, **kwargs: Any) -> None:
        if str(path).endswith("0.1.deadbeef"):
            raise PermissionError("blocked")
        real_unlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "unlink", fail_one)
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result())
    live = tmp_path / "idlealarm.json"
    for now in (1000, 1001):
        live.write_text('{"status": 7}')
        live.chmod(0o600)
        assert idlealarm.check({"SAFO_IDLEALARM_STATE_DIR": str(tmp_path)}, now) == "no ready cards"
        assert json.loads(live.read_text())["status"] == "quiet"
    assert len((tmp_path / "idlealarm.log").read_text().splitlines()) == 1
    assert not (tmp_path / "idlealarm.json.bad.20200101000001.1.deadbeef").exists()


def test_contended_lock_preserves_concurrent_claim(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import fcntl

    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    claim = (
        b'{"version":1,"status":"claimed","ready":"'
        + b"a" * 64
        + b'","transcript":1,"attempt_id":"'
        + b"b" * 32
        + b'","attempts":1,"last_attempt":1000,"observed_monotonic":1}'
    )
    (state / "idlealarm.json").write_bytes(claim)
    (state / "idlealarm.json").chmod(0o600)
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result())
    monkeypatch.setattr(idlealarm, "notify", lambda *args: pytest.fail("notified"))
    with (state / "idlealarm.lock").open("w") as holder:
        os.chmod(holder.name, 0o600)
        fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert idlealarm.check({"SAFO_IDLEALARM_STATE_DIR": str(state)}, 2000) == "busy"
        assert (state / "idlealarm.json").read_bytes() == claim
        assert not (state / "idlealarm.log").exists()


def test_relative_state_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result())
    env = {"HOME": str(tmp_path / "home"), "XDG_STATE_HOME": "relative"}
    assert idlealarm.check(env, 2000) == "no ready cards"
    assert (tmp_path / "home/.local/state/safo/idlealarm").is_dir()
    assert not (tmp_path / "relative").exists()
    for home in ("relative-home", ""):
        assert idlealarm.check({"HOME": home, "XDG_STATE_HOME": "relative"}, 2000) == "error"
    assert not (tmp_path / "relative-home").exists()


def test_check_command_exit_reflects_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    import argparse
    import datetime
    import io

    from safo.context import LocalContext

    ctx = LocalContext(io.StringIO(), {}, datetime.datetime.now())
    args = argparse.Namespace(idlealarm_action="check", dry_run=False)
    monkeypatch.setattr(idlealarm, "check", lambda *args, **kwargs: "error")
    assert idlealarm.run(ctx, args) != 0
    monkeypatch.setattr(idlealarm, "check", lambda *args, **kwargs: "no ready cards")
    assert idlealarm.run(ctx, args) == 0
