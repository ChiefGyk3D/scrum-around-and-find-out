# SPDX-License-Identifier: Apache-2.0
"""The fail-closed wrapper (#1113): every guard failure becomes a deny, an explicit allow passes through.

Codex and Antigravity let a tool call run when a hook exits 1, crashes, times out or prints invalid JSON; only exit 2
(or exit 0 with a deny object) blocks. These run the wrapper as a host would, around fake guard scripts in a tmp dir.
Every wait is bounded.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Any

import pytest

SRC = str(Path(__file__).resolve().parent.parent / "src")
EVENT = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}})


def guard(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "guard.py"
    path.write_text("import sys\n" + textwrap.dedent(body))
    return path


def wrap(
    guard_argv: list[str], client: str = "codex", timeout: str = "5", extra: tuple[str, ...] = (), stdin: str = EVENT
) -> subprocess.CompletedProcess[str]:
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": SRC}
    # Fixed argv of this interpreter and the module under test, never a shell.
    return subprocess.run(  # noqa: S603
        [sys.executable, "-m", "safo.failclosed", "--client", client, "--timeout", timeout, *extra, "--", *guard_argv],
        input=stdin,
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )


def run_guard(tmp_path: Path, body: str, **kw: Any) -> subprocess.CompletedProcess[str]:
    return wrap([sys.executable, str(guard(tmp_path, body))], **kw)


def assert_denied(done: subprocess.CompletedProcess[str], client: str = "codex") -> None:
    assert done.returncode == 2, (done.returncode, done.stdout, done.stderr)
    assert done.stderr.strip(), "a denial names its reason on stderr"
    if client == "antigravity":
        assert json.loads(done.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"
    else:
        assert done.stdout == ""


@pytest.mark.parametrize("client", ["codex", "antigravity"])
def test_crash_becomes_deny(tmp_path: Path, client: str) -> None:
    done = run_guard(tmp_path, "raise RuntimeError('boom')\n", client=client)
    assert_denied(done, client)
    assert "boom" not in done.stderr  # the guard's own text never leaks into the reason


def test_exit_one_becomes_deny(tmp_path: Path) -> None:
    assert_denied(run_guard(tmp_path, "sys.exit(1)\n"))


def test_other_exit_codes_become_deny(tmp_path: Path) -> None:
    assert_denied(run_guard(tmp_path, "sys.exit(3)\n"))


def test_signal_becomes_deny(tmp_path: Path) -> None:
    assert_denied(run_guard(tmp_path, "import os, signal\nos.kill(os.getpid(), signal.SIGKILL)\n"))


def test_timeout_becomes_deny_and_is_bounded(tmp_path: Path) -> None:
    done = run_guard(tmp_path, "import time\ntime.sleep(60)\n", timeout="1")
    assert_denied(done)
    assert "timed out" in done.stderr


def test_bad_json_becomes_deny(tmp_path: Path) -> None:
    assert_denied(run_guard(tmp_path, "print('not json{')\n"))


def test_non_object_json_becomes_deny(tmp_path: Path) -> None:
    assert_denied(run_guard(tmp_path, "print('[1]')\n"))


def test_empty_output_becomes_deny_by_default(tmp_path: Path) -> None:
    assert_denied(run_guard(tmp_path, "pass\n"))


def test_missing_guard_becomes_deny(tmp_path: Path) -> None:
    assert_denied(wrap([str(tmp_path / "no-such-guard")]))


def test_no_guard_command_becomes_deny() -> None:
    assert_denied(wrap([]))


def test_oversize_output_becomes_deny(tmp_path: Path) -> None:
    assert_denied(run_guard(tmp_path, "sys.stdout.write('x' * (3 * 1024 * 1024))\n"))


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


def test_empty_object_is_an_explicit_allow(tmp_path: Path) -> None:
    done = run_guard(tmp_path, "print('{}')\n")
    assert done.returncode == 0 and json.loads(done.stdout) == {}


def test_silent_allow_needs_the_flag(tmp_path: Path) -> None:
    done = run_guard(tmp_path, "pass\n", extra=("--silent-allow",))
    assert done.returncode == 0 and done.stdout == ""


def test_silent_allow_flag_does_not_cover_a_failure(tmp_path: Path) -> None:
    assert_denied(run_guard(tmp_path, "sys.exit(1)\n", extra=("--silent-allow",)))


def test_guard_exit_two_is_a_deny_with_its_reason(tmp_path: Path) -> None:
    done = run_guard(tmp_path, "sys.stderr.write('policy says no')\nsys.exit(2)\n")
    assert done.returncode == 2 and "policy says no" in done.stderr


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
