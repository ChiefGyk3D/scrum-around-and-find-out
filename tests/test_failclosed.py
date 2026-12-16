# SPDX-License-Identifier: Apache-2.0
"""The fail-closed wrapper (#1113): every guard failure becomes a deny, an explicit allow passes through.

Codex and Antigravity let a tool call run when a hook exits 1, crashes, times out or prints invalid JSON. Codex blocks
on exit 2; Antigravity 1.5.31 fails open on any non-zero exit code and requires exit 0 with
`{"decision": "deny", "reason": "..."}` on stdout (and `{"decision": "allow"}` on allow). These run the wrapper as a
host would, around fake guard scripts in a tmp dir, plus unit tests for internal wrapper failure paths. Every wait is
bounded.
"""

from __future__ import annotations

import errno
import json
import os
import selectors
import signal
import subprocess
import sys
import textwrap
import time
from pathlib import Path
from typing import Any

import pytest

from safo import failclosed

SRC = str(Path(__file__).resolve().parent.parent / "src")
EVENT = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}})


def guard(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "guard.py"
    path.write_text("import sys\n" + textwrap.dedent(body))
    return path


def wrap_raw(argv: list[str], stdin: str = EVENT) -> subprocess.CompletedProcess[str]:
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": SRC}
    # Fixed argv of this interpreter and the module under test, never a shell.
    return subprocess.run(  # noqa: S603
        [sys.executable, "-m", "safo.failclosed", *argv],
        input=stdin,
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )


def wrap(
    guard_argv: list[str], client: str = "codex", timeout: str = "5", extra: tuple[str, ...] = (), stdin: str = EVENT
) -> subprocess.CompletedProcess[str]:
    return wrap_raw(["--client", client, "--timeout", timeout, *extra, "--", *guard_argv], stdin=stdin)


def run_guard(tmp_path: Path, body: str, **kw: Any) -> subprocess.CompletedProcess[str]:
    return wrap([sys.executable, str(guard(tmp_path, body))], **kw)


def assert_denied(done: subprocess.CompletedProcess[str], client: str = "codex") -> None:
    assert done.stderr.strip(), "a denial names its reason on stderr"
    if client == "antigravity":
        assert done.returncode == 0, (done.returncode, done.stdout, done.stderr)
        payload = json.loads(done.stdout)
        assert set(payload) == {"decision", "reason"}, payload
        assert payload["decision"] == "deny"
        assert isinstance(payload["reason"], str)
        assert payload["reason"].startswith("safo fail-closed: denied: "), payload
        assert "hookSpecificOutput" not in payload
    else:
        assert done.returncode == 2, (done.returncode, done.stdout, done.stderr)
        assert done.stdout == ""


@pytest.mark.parametrize("client", ["codex", "antigravity"])
def test_crash_becomes_deny(tmp_path: Path, client: str) -> None:
    done = run_guard(tmp_path, "raise RuntimeError('boom')\n", client=client)
    assert_denied(done, client)
    assert "boom" not in done.stderr  # the guard's own text never leaks into the reason
    assert "boom" not in done.stdout


@pytest.mark.parametrize("client", ["codex", "antigravity"])
def test_exit_one_becomes_deny(tmp_path: Path, client: str) -> None:
    assert_denied(run_guard(tmp_path, "sys.exit(1)\n", client=client), client)


@pytest.mark.parametrize("client", ["codex", "antigravity"])
def test_other_exit_codes_become_deny(tmp_path: Path, client: str) -> None:
    assert_denied(run_guard(tmp_path, "sys.exit(3)\n", client=client), client)


@pytest.mark.parametrize("client", ["codex", "antigravity"])
def test_signal_becomes_deny(tmp_path: Path, client: str) -> None:
    body = "import os, signal\nos.kill(os.getpid(), signal.SIGKILL)\n"
    assert_denied(run_guard(tmp_path, body, client=client), client)


@pytest.mark.parametrize("client", ["codex", "antigravity"])
def test_timeout_becomes_deny_and_is_bounded(tmp_path: Path, client: str) -> None:
    done = run_guard(tmp_path, "import time\ntime.sleep(60)\n", client=client, timeout="1")
    assert_denied(done, client)
    assert "timed out" in done.stderr
    if client == "antigravity":
        assert "timed out" in json.loads(done.stdout)["reason"]


@pytest.mark.parametrize("client", ["codex", "antigravity"])
def test_bad_json_becomes_deny(tmp_path: Path, client: str) -> None:
    assert_denied(run_guard(tmp_path, "print('not json{')\n", client=client), client)


@pytest.mark.parametrize("client", ["codex", "antigravity"])
def test_non_object_json_becomes_deny(tmp_path: Path, client: str) -> None:
    assert_denied(run_guard(tmp_path, "print('[1]')\n", client=client), client)


@pytest.mark.parametrize("client", ["codex", "antigravity"])
def test_empty_output_becomes_deny_by_default(tmp_path: Path, client: str) -> None:
    assert_denied(run_guard(tmp_path, "pass\n", client=client), client)


@pytest.mark.parametrize("client", ["codex", "antigravity"])
def test_missing_guard_becomes_deny(tmp_path: Path, client: str) -> None:
    assert_denied(wrap([str(tmp_path / "no-such-guard")], client=client), client)


@pytest.mark.parametrize("client", ["codex", "antigravity"])
def test_no_guard_command_becomes_deny(client: str) -> None:
    assert_denied(wrap([], client=client), client)


@pytest.mark.parametrize("client", ["codex", "antigravity"])
def test_oversize_output_becomes_deny(tmp_path: Path, client: str) -> None:
    assert_denied(run_guard(tmp_path, "sys.stdout.write('x' * (3 * 1024 * 1024))\n", client=client), client)


def test_unsupported_codex_fields_become_deny(tmp_path: Path) -> None:
    # Codex marks the hook failed and runs the tool for ask, approve, continue and stopReason.
    for payload in (
        {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask"}},
        {"decision": "approve"},
        {"continue": False},
        {"stopReason": "x"},
    ):
        assert_denied(run_guard(tmp_path, f"print({json.dumps(json.dumps(payload))})\n"))


def test_explicit_allow_passes_through_unchanged(tmp_path: Path) -> None:
    out = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow"}, "systemMessage": "ok"}
    done = run_guard(tmp_path, f"print({json.dumps(json.dumps(out))})\n")
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout) == out


def test_antigravity_claude_allow_emits_only_decision_allow(tmp_path: Path) -> None:
    out = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow"}, "systemMessage": "ok"}
    done = run_guard(tmp_path, f"print({json.dumps(json.dumps(out))})\n", client="antigravity")
    assert done.returncode == 0, done.stderr
    assert done.stderr == ""
    assert json.loads(done.stdout) == {"decision": "allow"}
    assert "hookSpecificOutput" not in done.stdout
    assert "systemMessage" not in done.stdout


def test_empty_object_is_an_explicit_allow(tmp_path: Path) -> None:
    done = run_guard(tmp_path, "print('{}')\n")
    assert done.returncode == 0 and json.loads(done.stdout) == {}


def test_antigravity_empty_object_emits_decision_allow(tmp_path: Path) -> None:
    done = run_guard(tmp_path, "print('{}')\n", client="antigravity")
    assert done.returncode == 0, done.stderr
    assert done.stderr == ""
    assert json.loads(done.stdout) == {"decision": "allow"}


def test_silent_allow_needs_the_flag(tmp_path: Path) -> None:
    done = run_guard(tmp_path, "pass\n", extra=("--silent-allow",))
    assert done.returncode == 0 and done.stdout == ""


def test_antigravity_silent_allow_emits_decision_allow(tmp_path: Path) -> None:
    done = run_guard(tmp_path, "pass\n", client="antigravity", extra=("--silent-allow",))
    assert done.returncode == 0, done.stderr
    assert done.stderr == ""
    assert json.loads(done.stdout) == {"decision": "allow"}


@pytest.mark.parametrize("client", ["codex", "antigravity"])
def test_silent_allow_flag_does_not_cover_a_failure(tmp_path: Path, client: str) -> None:
    assert_denied(run_guard(tmp_path, "sys.exit(1)\n", client=client, extra=("--silent-allow",)), client)


@pytest.mark.parametrize("client", ["codex", "antigravity"])
def test_guard_exit_two_is_a_deny_with_its_reason(tmp_path: Path, client: str) -> None:
    done = run_guard(tmp_path, "sys.stderr.write('policy says no')\nsys.exit(2)\n", client=client)
    assert_denied(done, client)
    assert "policy says no" in done.stderr
    if client == "antigravity":
        assert json.loads(done.stdout) == {
            "decision": "deny",
            "reason": "safo fail-closed: denied: policy says no",
        }


@pytest.mark.parametrize("client", ["codex", "antigravity"])
def test_guard_deny_json_becomes_the_wrappers_own_deny(tmp_path: Path, client: str) -> None:
    out = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": "no",
        }
    }
    done = run_guard(tmp_path, f"print({json.dumps(json.dumps(out))})\n", client=client)
    assert_denied(done, client)
    assert "no" in done.stderr
    if client == "antigravity":
        assert json.loads(done.stdout) == {
            "decision": "deny",
            "reason": "safo fail-closed: denied: no",
        }


@pytest.mark.parametrize("client", ["codex", "antigravity"])
def test_exit_two_with_allow_json_on_stdout_is_never_passed_on(tmp_path: Path, client: str) -> None:
    # A guard that exits 2 but prints an allow object: the client must see only the wrapper's deny.
    allow = json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow"}})
    done = run_guard(tmp_path, f"print({json.dumps(allow)})\nsys.exit(2)\n", client=client)
    assert_denied(done, client)


def test_guard_receives_the_event_on_stdin(tmp_path: Path) -> None:
    body = "import json\nev = json.load(sys.stdin)\nprint(json.dumps({'systemMessage': ev['tool_name']}))\n"
    done = run_guard(tmp_path, body)
    assert json.loads(done.stdout) == {"systemMessage": "Bash"}


def test_unknown_client_is_refused_closed(tmp_path: Path) -> None:
    done = wrap([sys.executable, str(guard(tmp_path, "print('{}')\n"))], client="nope")
    assert done.returncode == 2 and done.stderr.strip()


def test_event_left_open_is_a_bounded_deny(tmp_path: Path) -> None:
    # The client writes an event but never closes stdin: the wrapper must still answer, with a deny, in time.
    body = guard(tmp_path, "print('{}')\n")
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": SRC}
    argv = [
        sys.executable,
        "-m",
        "safo.failclosed",
        "--client",
        "codex",
        "--timeout",
        "1",
        "--",
        sys.executable,
        str(body),
    ]
    proc = subprocess.Popen(  # noqa: S603
        argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    proc.stdin.write(EVENT)
    proc.stdin.flush()  # stdin stays open: no end of input
    try:
        code = proc.wait(timeout=10)
        out, err = proc.stdout.read(), proc.stderr.read()
    finally:
        proc.stdin.close()
        if proc.poll() is None:
            proc.kill()
    assert code == 2 and out == "" and "in time" in err


def test_allow_with_non_ascii_text_survives_an_ascii_stdout(tmp_path: Path) -> None:
    allow = json.dumps({"systemMessage": "café"}, ensure_ascii=False)
    path = guard(tmp_path, f"sys.stdout.buffer.write({allow.encode()!r})\n")
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": SRC, "PYTHONIOENCODING": "ascii"}
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "safo.failclosed", "--client", "codex", "--", sys.executable, str(path)],
        input=EVENT.encode(),
        capture_output=True,
        env=env,
        timeout=30,
    )
    assert done.returncode == 0 and done.stdout == allow.encode()


def test_error_object_is_not_an_allow(tmp_path: Path) -> None:
    assert_denied(run_guard(tmp_path, 'print(\'{"error": "policy engine unavailable"}\')\n'))


def test_whitespace_is_not_silence_even_with_the_flag(tmp_path: Path) -> None:
    assert_denied(run_guard(tmp_path, "print(' ')\n", extra=("--silent-allow",)))


def test_duplicate_keys_are_denied(tmp_path: Path) -> None:
    deny = '{"permissionDecision": "deny", "permissionDecisionReason": "no"}'
    body = f'print(\'{{"hookSpecificOutput": {deny}, "hookSpecificOutput": {{}}}}\')\n'
    assert_denied(run_guard(tmp_path, body))


def test_lone_surrogate_is_denied(tmp_path: Path) -> None:
    assert_denied(run_guard(tmp_path, 'print(\'{"systemMessage": "\\\\ud800"}\')\n'))


def test_nan_is_not_json_and_is_denied(tmp_path: Path) -> None:
    body = 'print(\'{"hookSpecificOutput": {"permissionDecision": "allow"}, "systemMessage": NaN}\')\n'
    assert_denied(run_guard(tmp_path, body))


def test_timeout_leaves_the_client_a_margin(tmp_path: Path) -> None:
    assert_denied(run_guard(tmp_path, "print('{}')\n", timeout="600"))
    assert run_guard(tmp_path, "print('{}')\n", timeout="570").returncode == 0


def test_client_timeout_defaults_and_antigravity_ceiling(tmp_path: Path) -> None:
    assert failclosed.parse_args(["--client", "codex", "--", "guard"])[1] == 25.0
    assert failclosed.parse_args(["--client", "antigravity", "--", "guard"])[1] == 10.0
    assert_denied(run_guard(tmp_path, "print('{}')\n", client="antigravity", timeout="121"), "antigravity")
    ok = run_guard(tmp_path, "print('{}')\n", client="antigravity", timeout="120")
    assert ok.returncode == 0 and json.loads(ok.stdout) == {"decision": "allow"}


def _argv(path: Path, timeout: str = "5") -> list[str]:
    return [
        sys.executable,
        "-m",
        "safo.failclosed",
        "--client",
        "codex",
        "--timeout",
        timeout,
        "--",
        sys.executable,
        str(path),
    ]


def test_closed_stderr_still_exits_two(tmp_path: Path) -> None:
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": SRC}
    read_end, write_end = os.pipe()
    os.close(read_end)  # nobody reads the wrapper's stderr
    try:
        done = subprocess.run(  # noqa: S603
            _argv(guard(tmp_path, "sys.exit(1)\n")),
            input=EVENT.encode(),
            stdout=subprocess.PIPE,
            stderr=write_end,
            env=env,
            timeout=30,
        )
    finally:
        os.close(write_end)
    assert done.returncode == 2


def test_undrained_stdout_cannot_hold_an_allow_past_the_deadline(tmp_path: Path) -> None:
    big = json.dumps({"systemMessage": "x" * 900_000})
    path = guard(tmp_path, f"sys.stdout.write({big!r})\n")
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": SRC}
    read_end, write_end = os.pipe()  # the test never reads read_end, so the pipe fills
    try:
        proc = subprocess.Popen(_argv(path, "1"), stdin=subprocess.PIPE, stdout=write_end, env=env)  # noqa: S603
        assert proc.stdin is not None
        proc.stdin.write(EVENT.encode())
        proc.stdin.close()
        try:
            code = proc.wait(timeout=20)
        finally:
            if proc.poll() is None:
                proc.kill()
    finally:
        os.close(write_end)
        os.close(read_end)
    assert code == 2


@pytest.mark.parametrize(
    "bad_argv",
    [
        ["--client", "antigravity", "--timeout", "not-a-number", "--", sys.executable, "-c", "pass"],
        ["--client", "antigravity", "--timeout", "0", "--", sys.executable, "-c", "pass"],
        ["--client", "antigravity", "--timeout", "999", "--", sys.executable, "-c", "pass"],
        ["--client", "antigravity"],
        ["--client", "antigravity", "--unknown-flag", "--", sys.executable, "-c", "pass"],
        ["--unknown-flag", "--client", "antigravity"],
        ["--client=antigravity", "--", sys.executable, "-c", "pass"],
    ],
)
def test_antigravity_cli_parse_errors_still_deny_with_exit_zero(bad_argv: list[str]) -> None:
    done = wrap_raw(bad_argv)
    assert_denied(done, "antigravity")


def test_codex_guard_args_mentioning_antigravity_stay_codex() -> None:
    done = wrap_raw(["--client", "codex", "--timeout", "bad", "--", "guard", "--client", "antigravity"])
    assert_denied(done, "codex")


def test_antigravity_closed_stdout_exits_two_instead_of_silent_zero(tmp_path: Path) -> None:
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": SRC}
    argv = [
        sys.executable,
        "-m",
        "safo.failclosed",
        "--client",
        "antigravity",
        "--timeout",
        "5",
        "--",
        sys.executable,
        str(guard(tmp_path, "sys.exit(1)\n")),
    ]
    read_end, write_end = os.pipe()
    os.close(read_end)  # nobody reads the wrapper's stdout
    try:
        done = subprocess.run(  # noqa: S603
            argv,
            input=EVENT.encode(),
            stdout=write_end,
            stderr=subprocess.PIPE,
            env=env,
            timeout=30,
        )
    finally:
        os.close(write_end)
    assert done.returncode == 2
    assert b"safo fail-closed: denied:" in done.stderr


@pytest.mark.parametrize(
    ("bad_argv", "expected_client"),
    [
        (["--client", "antigravity", "--client", "codex", "--", sys.executable, "-c", "pass"], "antigravity"),
        (["--client", "codex", "--client", "antigravity", "--", sys.executable, "-c", "pass"], "antigravity"),
        (["--client", "antigravity", "--client", "antigravity", "--", sys.executable, "-c", "pass"], "antigravity"),
        (["--client", "codex", "--client=antigravity", "--", sys.executable, "-c", "pass"], "antigravity"),
        (["--client", "codex", "--client", "codex", "--", sys.executable, "-c", "pass"], "codex"),
        (["--client", "", "--client", "codex", "--", sys.executable, "-c", "pass"], "codex"),
    ],
)
def test_repeated_or_conflicting_client_flags_are_denied(bad_argv: list[str], expected_client: str) -> None:
    done = wrap_raw(bad_argv)
    assert_denied(done, expected_client)


def _wait_pid_dead(pid: int, timeout: float = 3.0, *, allow_zombie: bool = False) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
        if allow_zombie:
            stat_path = Path(f"/proc/{pid}/stat")
            try:
                stat_text = stat_path.read_text(encoding="utf-8", errors="replace")
            except FileNotFoundError:
                return
            rparen = stat_text.rfind(")")
            if rparen != -1 and stat_text[rparen + 2 : rparen + 3] == "Z":
                return
        time.sleep(0.05)
    pytest.fail(f"process {pid} is still alive after {timeout}s")


@pytest.mark.parametrize("client", ["codex", "antigravity"])
def test_sigterm_during_guard_denies_and_reaps_child(tmp_path: Path, client: str) -> None:
    guard_pid_file = tmp_path / "guard.pid"
    child_pid_file = tmp_path / "child.pid"
    script = guard(
        tmp_path,
        f"""
        import os, pathlib, subprocess, time
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        pathlib.Path({str(child_pid_file)!r}).write_text(str(child.pid))
        pathlib.Path({str(guard_pid_file)!r}).write_text(str(os.getpid()))
        time.sleep(60)
        """,
    )
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": SRC}
    argv = [
        sys.executable,
        "-m",
        "safo.failclosed",
        "--client",
        client,
        "--timeout",
        "30",
        "--",
        sys.executable,
        str(script),
    ]
    proc = subprocess.Popen(  # noqa: S603
        argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    proc.stdin.write(EVENT)
    proc.stdin.close()
    try:
        wait_deadline = time.monotonic() + 10.0
        while time.monotonic() < wait_deadline:
            if guard_pid_file.exists() and child_pid_file.exists():
                g_text = guard_pid_file.read_text().strip()
                c_text = child_pid_file.read_text().strip()
                if g_text and c_text:
                    break
            time.sleep(0.05)
        else:
            pytest.fail("guard did not start in time")
        guard_pid = int(guard_pid_file.read_text().strip())
        child_pid = int(child_pid_file.read_text().strip())
        proc.terminate()
        code = proc.wait(timeout=10)
        out, err = proc.stdout.read(), proc.stderr.read()
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
    done = subprocess.CompletedProcess(argv, code, out, err)
    assert_denied(done, client)
    assert "terminated" in err
    if client == "antigravity":
        assert json.loads(out) == {
            "decision": "deny",
            "reason": "safo fail-closed: denied: the wrapper was terminated",
        }
    _wait_pid_dead(guard_pid)
    _wait_pid_dead(child_pid, allow_zombie=True)


def test_main_restores_previous_sigterm_handler(capfd: pytest.CaptureFixture[str]) -> None:
    sentinel = lambda _signum, _frame: None  # noqa: E731
    original = signal.signal(signal.SIGTERM, sentinel)
    try:
        code = failclosed.main(["--client", "codex"])
        assert code == 2
        assert signal.getsignal(signal.SIGTERM) is sentinel
    finally:
        signal.signal(signal.SIGTERM, original)
    capfd.readouterr()


def test_partial_allow_write_does_not_append_deny_json(
    monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(failclosed, "read_event", lambda _fd, _deadline: b"{}")
    monkeypatch.setattr(failclosed, "run_guard", lambda _argv, _ev, _left: (0, b"{}", b""))
    real_write = os.write
    stdout_writes = 0

    def flaky_write(fd: int, data: Any) -> int:
        nonlocal stdout_writes
        if fd == 1:
            stdout_writes += 1
            if stdout_writes == 1:
                return real_write(fd, bytes(data)[:5])
            raise OSError(errno.EIO, "simulated write failure")
        return real_write(fd, data)

    monkeypatch.setattr(os, "write", flaky_write)
    code = failclosed.main(["--client", "antigravity", "--", "true"])
    captured = capfd.readouterr()
    assert code == 2
    assert captured.out == '{"dec'
    assert "deny" not in captured.out
    assert "safo fail-closed: denied:" in captured.err


def test_run_guard_selector_error_kills_and_reaps_child(monkeypatch: pytest.MonkeyPatch) -> None:
    spawned: list[subprocess.Popen[bytes]] = []
    real_popen = subprocess.Popen

    def tracking_popen(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
        proc: subprocess.Popen[bytes] = real_popen(*args, **kwargs)
        spawned.append(proc)
        return proc

    def broken_selector() -> Any:
        raise OSError(errno.EMFILE, "too many open files")

    monkeypatch.setattr(subprocess, "Popen", tracking_popen)
    monkeypatch.setattr(selectors, "DefaultSelector", broken_selector)
    with pytest.raises(OSError, match="too many open files"):
        failclosed.run_guard([sys.executable, "-c", "import time; time.sleep(60)"], b"{}", 5.0)
    assert len(spawned) == 1
    assert spawned[0].returncode is not None
    _wait_pid_dead(spawned[0].pid)


@pytest.mark.parametrize("client", ["codex", "antigravity"])
def test_devnull_grandchild_is_killed_on_normal_allow(tmp_path: Path, client: str) -> None:
    gc_pid_file = tmp_path / "grandchild.pid"
    body = f"""
    import pathlib, subprocess
    child = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    pathlib.Path({str(gc_pid_file)!r}).write_text(str(child.pid))
    print("{{}}")
    """
    done = run_guard(tmp_path, body, client=client)
    assert done.returncode == 0, (done.returncode, done.stdout, done.stderr)
    if client == "antigravity":
        assert json.loads(done.stdout) == {"decision": "allow"}
    else:
        assert json.loads(done.stdout) == {}
    grandchild_pid = int(gc_pid_file.read_text().strip())
    _wait_pid_dead(grandchild_pid, allow_zombie=True)


@pytest.mark.parametrize("client", ["codex", "antigravity"])
def test_pipe_inheriting_grandchild_is_killed_on_timeout(tmp_path: Path, client: str) -> None:
    gc_pid_file = tmp_path / "grandchild.pid"
    body = f"""
    import pathlib, subprocess
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    pathlib.Path({str(gc_pid_file)!r}).write_text(str(child.pid))
    print("{{}}", flush=True)
    """
    done = run_guard(tmp_path, body, client=client, timeout="0.5")
    assert_denied(done, client)
    assert "timed out" in done.stderr
    if client == "antigravity":
        assert "timed out" in json.loads(done.stdout)["reason"]
    grandchild_pid = int(gc_pid_file.read_text().strip())
    _wait_pid_dead(grandchild_pid, allow_zombie=True)


def test_run_guard_never_calls_kill_group_after_reap(monkeypatch: pytest.MonkeyPatch) -> None:
    events: list[str] = []
    real_kill_group = failclosed.kill_group
    real_popen = subprocess.Popen

    def spy_kill_group(proc: subprocess.Popen[bytes]) -> None:
        assert proc.returncode is None, "kill_group must never run after proc has been reaped"
        events.append("kill_group")
        real_kill_group(proc)

    def tracking_popen(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
        proc: subprocess.Popen[bytes] = real_popen(*args, **kwargs)
        real_wait = proc.wait

        def spy_wait(timeout: float | None = None) -> int:
            res = real_wait(timeout=timeout)
            events.append("reaped")
            return res

        monkeypatch.setattr(proc, "wait", spy_wait)
        return proc

    monkeypatch.setattr(failclosed, "kill_group", spy_kill_group)
    monkeypatch.setattr(subprocess, "Popen", tracking_popen)
    code, stdout, stderr = failclosed.run_guard([sys.executable, "-c", "print('{}')"], b"{}", 5.0)
    assert code == 0
    assert stdout == b"{}\n"
    assert stderr == b""
    assert events == ["kill_group", "reaped"]


def test_antigravity_event_left_open_is_a_bounded_deny(tmp_path: Path) -> None:
    body = guard(tmp_path, "print('{}')\n")
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": SRC}
    argv = [
        sys.executable,
        "-m",
        "safo.failclosed",
        "--client",
        "antigravity",
        "--timeout",
        "1",
        "--",
        sys.executable,
        str(body),
    ]
    proc = subprocess.Popen(  # noqa: S603
        argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    proc.stdin.write(EVENT)
    proc.stdin.flush()
    try:
        code = proc.wait(timeout=10)
        out, err = proc.stdout.read(), proc.stderr.read()
    finally:
        proc.stdin.close()
        if proc.poll() is None:
            proc.kill()
    assert code == 0
    assert json.loads(out) == {"decision": "deny", "reason": "safo fail-closed: denied: the event did not end in time"}
    assert "in time" in err


def test_antigravity_unexpected_wrapper_exception_denies_with_exit_zero(
    monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    def explode(_fd: int, _deadline: float) -> bytes:
        raise RuntimeError("internal boom")

    monkeypatch.setattr(failclosed, "read_event", explode)
    code = failclosed.main(["--client", "antigravity", "--", "true"])
    captured = capfd.readouterr()
    assert code == 0
    assert json.loads(captured.out) == {
        "decision": "deny",
        "reason": "safo fail-closed: denied: the wrapper failed",
    }
    assert "the wrapper failed" in captured.err
    assert "internal boom" not in captured.out
    assert "internal boom" not in captured.err


def test_codex_unexpected_wrapper_exception_exits_two(
    monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    def explode(_fd: int, _deadline: float) -> bytes:
        raise RuntimeError("internal boom")

    monkeypatch.setattr(failclosed, "read_event", explode)
    code = failclosed.main(["--client", "codex", "--", "true"])
    captured = capfd.readouterr()
    assert code == 2
    assert captured.out == ""
    assert "the wrapper failed" in captured.err
    assert "internal boom" not in captured.err


def test_detect_client_and_deny_helpers() -> None:
    assert failclosed._detect_client(["--client", "antigravity", "--timeout", "bad"]) == "antigravity"
    assert failclosed._detect_client(["--client", "antigravity", "--client", "codex"]) == "antigravity"
    assert failclosed._detect_client(["--client", "codex", "--client", "antigravity"]) == "antigravity"
    assert failclosed._detect_client(["--client", "codex", "--", "guard", "--client", "antigravity"]) == "codex"
    assert failclosed._detect_client(["--client", "nope"]) == "codex"
    assert failclosed.deny_exit("antigravity") == 0
    assert failclosed.deny_exit("antigravity", delivered=False) == 2
    assert failclosed.deny_exit("codex") == 2
    payload = json.loads(failclosed.deny_object("bad\nreason\x00here"))
    assert payload == {"decision": "deny", "reason": "safo fail-closed: denied: bad reason here"}
