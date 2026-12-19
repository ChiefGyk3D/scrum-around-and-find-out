# SPDX-License-Identifier: Apache-2.0
"""Subprocess and protocol tests for `safo-agy-hook` (Antigravity 1.5.31 fail-closed shim)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import tomllib
from pathlib import Path
from typing import Any

from safo import agyhook, bounded

ROOT = Path(__file__).parent.parent
ROOT_ID = "11111111-1111-4111-8111-111111111111"
CHILD_ID = "22222222-2222-4222-8222-222222222222"


def pre_tool_payload(
    name: str = "run_command",
    args: dict[str, Any] | None = None,
    *,
    conversation_id: str = ROOT_ID,
    root_conversation_id: str = ROOT_ID,
) -> dict[str, Any]:
    return {
        "artifactDirectoryPath": "/tmp/agy-demo/artifacts",
        "conversationId": conversation_id,
        "cwd": "/workspace/demo",
        "hookEventName": "PreToolUse",
        "lastUserInput": "run command",
        "modelName": "gemini-4-hydrogen-low",
        "rootConversationId": root_conversation_id,
        "stepIdx": 2,
        "toolCall": {
            "id": "call_1",
            "name": name,
            "args": {"CommandLine": "echo ok", "WaitMsBeforeAsync": 5000} if args is None else args,
        },
        "transcriptPath": "/tmp/agy-demo/transcript_full.jsonl",
        "workspacePaths": ["/workspace/demo"],
    }


def session_start_payload() -> dict[str, Any]:
    return {
        "artifactDirectoryPath": "/tmp/agy-demo/artifacts",
        "conversationId": ROOT_ID,
        "cwd": "/workspace/demo",
        "hookEventName": "SessionStart",
        "lastUserInput": "hello",
        "modelName": "gemini-4-hydrogen-low",
        "rootConversationId": ROOT_ID,
        "transcriptPath": "/tmp/agy-demo/transcript_full.jsonl",
        "workspacePaths": ["/workspace/demo"],
    }


def stop_payload(*, continuation_active: bool = False) -> dict[str, Any]:
    return {
        "artifactDirectoryPath": "/tmp/agy-demo/artifacts",
        "continuationActive": continuation_active,
        "conversationId": ROOT_ID,
        "cwd": "/workspace/demo",
        "error": "",
        "executionNum": 0,
        "fullyIdle": True,
        "hookEventName": "Stop",
        "lastUserInput": "done",
        "modelName": "gemini-4-hydrogen-low",
        "rootConversationId": ROOT_ID,
        "terminationReason": "NO_TOOL_CALL",
        "transcriptPath": "/tmp/agy-demo/transcript_full.jsonl",
        "workspacePaths": ["/workspace/demo"],
    }


def write_fake_guard(tmp_path: Path, name: str, body: str) -> Path:
    script = tmp_path / name
    script.write_text(f"#!{sys.executable}\n{body}\n", encoding="utf-8")
    script.chmod(0o755)
    return script


def run_shim(
    argv: list[str],
    stdin_text: str | bytes,
    *,
    extra_env: dict[str, str] | None = None,
    timeout: float = 15.0,
) -> subprocess.CompletedProcess[bytes]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("SAFO_")}
    existing_pp = env.get("PYTHONPATH", "")
    src_dir = str(ROOT / "src")
    env["PYTHONPATH"] = f"{src_dir}:{existing_pp}" if existing_pp else src_dir
    if extra_env:
        env.update(extra_env)
    raw_in = stdin_text.encode("utf-8") if isinstance(stdin_text, str) else stdin_text
    return subprocess.run(  # noqa: S603 - explicit python -m argv list, never a shell
        [sys.executable, "-m", "safo.agyhook", *argv],
        input=raw_in,
        capture_output=True,
        env=env,
        timeout=timeout,
    )


def parse_out(proc: subprocess.CompletedProcess[bytes]) -> dict[str, Any]:
    assert proc.returncode == 0, f"expected exit 0, got {proc.returncode}, stderr={proc.stderr!r}"
    data = bounded.loads(proc.stdout)
    assert isinstance(data, dict)
    return data


def test_pyproject_registers_safo_agy_hook_entrypoint() -> None:
    meta = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert meta["project"]["scripts"]["safo-agy-hook"] == "safo.agyhook:run"


def test_pre_tool_explicit_allow_and_warning_context(tmp_path: Path) -> None:
    guard_allow = write_fake_guard(
        tmp_path,
        "allow.py",
        'import json; print(json.dumps({"hookSpecificOutput": {"permissionDecision": "allow"}}))',
    )
    proc = run_shim(["--event", "pre-tool", "--", sys.executable, str(guard_allow)], json.dumps(pre_tool_payload()))
    assert parse_out(proc) == {"decision": "allow"}

    guard_warn = write_fake_guard(
        tmp_path,
        "warn.py",
        'import json; print(json.dumps({"systemMessage": "heads up\\n::warning::check"}))',
    )
    proc2 = run_shim(["--event", "pre-tool", "--", sys.executable, str(guard_warn)], json.dumps(pre_tool_payload()))
    out2 = parse_out(proc2)
    assert out2["decision"] == "allow"
    assert "heads up" in out2["reason"]
    assert "\n" not in out2["reason"]

    guard_ctx = write_fake_guard(
        tmp_path,
        "ctx.py",
        'import json; print(json.dumps({"hookSpecificOutput": {"additionalContext": "merge via safo-ship"}}))',
    )
    proc3 = run_shim(["--event", "pre-tool", "--", sys.executable, str(guard_ctx)], json.dumps(pre_tool_payload()))
    assert parse_out(proc3) == {"decision": "allow", "reason": "merge via safo-ship"}


def test_pre_tool_silent_allow_flag_vs_default_fail_closed(tmp_path: Path) -> None:
    silent = write_fake_guard(tmp_path, "silent.py", "import sys; sys.exit(0)")

    without_flag = run_shim(["--event", "pre-tool", "--", sys.executable, str(silent)], json.dumps(pre_tool_payload()))
    out_denied = parse_out(without_flag)
    assert out_denied["decision"] == "deny"
    assert "empty guard output" in out_denied["reason"]

    with_flag = run_shim(
        ["--event", "pre-tool", "--silent-allow", "--", sys.executable, str(silent)],
        json.dumps(pre_tool_payload()),
    )
    assert parse_out(with_flag) == {"decision": "allow"}


def test_pre_tool_deny_via_json_and_block_and_exit_2(tmp_path: Path) -> None:
    deny_hso = write_fake_guard(
        tmp_path,
        "deny_hso.py",
        'import json; print(json.dumps({"hookSpecificOutput": {"permissionDecision": "deny", '
        '"permissionDecisionReason": "rule lead-waits\\nblocked\\x00now"}}))',
    )
    out = parse_out(
        run_shim(["--event", "pre-tool", "--", sys.executable, str(deny_hso)], json.dumps(pre_tool_payload()))
    )
    assert out == {"decision": "deny", "reason": "rule lead-waits blockednow"}

    deny_block = write_fake_guard(
        tmp_path,
        "deny_block.py",
        'import json; print(json.dumps({"decision": "block", "reason": "blocked top-level"}))',
    )
    out2 = parse_out(
        run_shim(["--event", "pre-tool", "--", sys.executable, str(deny_block)], json.dumps(pre_tool_payload()))
    )
    assert out2 == {"decision": "deny", "reason": "blocked top-level"}

    # Exit 2 with arbitrary stderr must NEVER forward stderr text (AGY-04: prevent secret/token leak).
    deny_exit2_secret = write_fake_guard(
        tmp_path,
        "deny_exit2_secret.py",
        'import sys; sys.stderr.write("API_TOKEN=supersecret\\npolicy refused command\\n"); sys.exit(2)',
    )
    out3 = parse_out(
        run_shim(["--event", "pre-tool", "--", sys.executable, str(deny_exit2_secret)], json.dumps(pre_tool_payload()))
    )
    assert out3 == {"decision": "deny", "reason": "safo-agy-hook: denied by guard"}
    assert "supersecret" not in out3["reason"] and "API_TOKEN" not in out3["reason"]

    # Exit 2 with non-JSON stdout + stderr still uses fixed safe fallback and never leaks stderr.
    deny_exit2_nonjson = write_fake_guard(
        tmp_path,
        "deny_exit2_nonjson.py",
        'import sys; print("raw error"); sys.stderr.write("API_TOKEN=supersecret\\n"); sys.exit(2)',
    )
    out3b = parse_out(
        run_shim(["--event", "pre-tool", "--", sys.executable, str(deny_exit2_nonjson)], json.dumps(pre_tool_payload()))
    )
    assert out3b == {"decision": "deny", "reason": "safo-agy-hook: denied by guard"}
    assert "supersecret" not in out3b["reason"]

    # Exit 2 with structured JSON stdout DOES forward the sanitized structured denial reason.
    deny_exit2_json = write_fake_guard(
        tmp_path,
        "deny_exit2_json.py",
        'import json, sys; print(json.dumps({"reason": "structured deny"})); '
        'sys.stderr.write("API_TOKEN=supersecret\\n"); sys.exit(2)',
    )
    out4 = parse_out(
        run_shim(["--event", "pre-tool", "--", sys.executable, str(deny_exit2_json)], json.dumps(pre_tool_payload()))
    )
    assert out4 == {"decision": "deny", "reason": "structured deny"}
    assert "supersecret" not in out4["reason"]


def test_pre_tool_crash_signal_missing_binary_and_bad_json_fail_closed(tmp_path: Path) -> None:
    crash = write_fake_guard(
        tmp_path,
        "crash.py",
        'import sys; sys.stderr.write("SUPER_SECRET_BRIEF_TOKEN\\n"); raise RuntimeError("boom")',
    )
    out_crash = parse_out(
        run_shim(["--event", "pre-tool", "--", sys.executable, str(crash)], json.dumps(pre_tool_payload()))
    )
    assert out_crash["decision"] == "deny"
    assert "fail-closed" in out_crash["reason"]
    assert "SUPER_SECRET_BRIEF_TOKEN" not in out_crash["reason"]
    assert "RuntimeError" not in out_crash["reason"]

    sig = write_fake_guard(tmp_path, "sig.py", "import os, signal; os.kill(os.getpid(), signal.SIGTERM)")
    out_sig = parse_out(
        run_shim(["--event", "pre-tool", "--", sys.executable, str(sig)], json.dumps(pre_tool_payload()))
    )
    assert out_sig["decision"] == "deny"
    assert "signal" in out_sig["reason"]

    missing = tmp_path / "does-not-exist-guard"
    out_missing = parse_out(run_shim(["--event", "pre-tool", "--", str(missing)], json.dumps(pre_tool_payload())))
    assert out_missing["decision"] == "deny"
    assert "fail-closed" in out_missing["reason"]

    bad_json = write_fake_guard(tmp_path, "bad_json.py", 'print("{not json")')
    out_bad = parse_out(
        run_shim(["--event", "pre-tool", "--", sys.executable, str(bad_json)], json.dumps(pre_tool_payload()))
    )
    assert out_bad["decision"] == "deny"
    assert "invalid guard JSON" in out_bad["reason"]

    dup_keys = write_fake_guard(
        tmp_path,
        "dup.py",
        'print(\'{"decision": "block", "decision": "allow"}\')',
    )
    out_dup = parse_out(
        run_shim(["--event", "pre-tool", "--", sys.executable, str(dup_keys)], json.dumps(pre_tool_payload()))
    )
    assert out_dup["decision"] == "deny"
    assert "invalid guard JSON" in out_dup["reason"]

    unrecognized = write_fake_guard(
        tmp_path,
        "ask.py",
        'import json; print(json.dumps({"hookSpecificOutput": {"permissionDecision": "ask"}}))',
    )
    out_ask = parse_out(
        run_shim(["--event", "pre-tool", "--", sys.executable, str(unrecognized)], json.dumps(pre_tool_payload()))
    )
    assert out_ask["decision"] == "deny"
    assert "unrecognized guard decision" in out_ask["reason"]

    # Copilot #2: unknown top-level keys or empty hookSpecificOutput must fail closed, never fall through to allow.
    for idx, payload_obj in enumerate(
        (
            {"unexpected": True},
            {"decision": "allow", "unexpected": True},
            {"hookSpecificOutput": {}},
            {"hookSpecificOutput": {"hookEventName": "PreToolUse"}},
            {"hookSpecificOutput": {"permissionDecision": "allow", "extra": 1}},
            {},
        )
    ):
        weird = write_fake_guard(tmp_path, f"weird_{idx}.py", f"import json; print(json.dumps({payload_obj!r}))")
        out_weird = parse_out(
            run_shim(["--event", "pre-tool", "--", sys.executable, str(weird)], json.dumps(pre_tool_payload()))
        )
        assert out_weird["decision"] == "deny", payload_obj
        assert "fail-closed" in out_weird["reason"], payload_obj


def test_pre_tool_oversize_output_and_oversize_stdin_fail_closed(tmp_path: Path) -> None:
    huge_out = write_fake_guard(
        tmp_path,
        "huge_out.py",
        f'import sys; sys.stdout.write("x" * {agyhook.MAX_STDOUT_BYTES + 1024}); sys.stdout.flush()',
    )
    out = parse_out(
        run_shim(["--event", "pre-tool", "--", sys.executable, str(huge_out)], json.dumps(pre_tool_payload()))
    )
    assert out["decision"] == "deny"
    assert "size limit" in out["reason"]

    noop = write_fake_guard(tmp_path, "noop.py", "import sys; sys.exit(0)")
    huge_stdin = b"{" + b" " * (agyhook.MAX_STDIN_BYTES + 64) + b"}"
    out_in = parse_out(run_shim(["--event", "pre-tool", "--silent-allow", "--", sys.executable, str(noop)], huge_stdin))
    assert out_in["decision"] == "deny"
    assert "size limit" in out_in["reason"]


def test_pre_tool_duplicate_key_stdin_and_malformed_events_fail_closed(tmp_path: Path) -> None:
    noop = write_fake_guard(tmp_path, "noop.py", "import sys; sys.exit(0)")
    argv = ["--event", "pre-tool", "--silent-allow", "--", sys.executable, str(noop)]

    dup_stdin = '{"hookEventName": "PreToolUse", "hookEventName": "PreToolUse", "toolCall": {"name": "run_command"}}'
    assert parse_out(run_shim(argv, dup_stdin))["decision"] == "deny"

    wrong_event = json.dumps(session_start_payload())
    assert parse_out(run_shim(argv, wrong_event))["decision"] == "deny"

    missing_cmd = json.dumps(pre_tool_payload("run_command", {"WaitMsBeforeAsync": 5000}))
    assert parse_out(run_shim(argv, missing_cmd))["decision"] == "deny"

    missing_path = json.dumps(pre_tool_payload("write_file", {"Content": "x"}))
    assert parse_out(run_shim(argv, missing_path))["decision"] == "deny"

    # Invalid CLI arguments (including --generate-config combined with --event pre-tool) must fail closed exit 0.
    bad_cli = run_shim(
        ["--event", "pre-tool", "--timeout", "not-a-number", "--", str(noop)], json.dumps(pre_tool_payload())
    )
    assert parse_out(bad_cli)["decision"] == "deny"

    # AGY-02: --event pre-tool --generate-config -- safo-guard must exit 0 and deny (never exit 2).
    bad_gen = run_shim(["--event", "pre-tool", "--generate-config", "--", "safo-guard"], json.dumps(pre_tool_payload()))
    out_gen = parse_out(bad_gen)
    assert out_gen["decision"] == "deny"
    assert "invalid hook arguments" in out_gen["reason"]

    # AGY-02-R2: conflicting --event flags with --generate-config must bias fail-closed to pre-tool deny.
    multi_ev = run_shim(
        ["--generate-config", "--event", "stop", "--event", "pre-tool", "--", "safo-guard"],
        json.dumps(pre_tool_payload()),
    )
    out_multi = parse_out(multi_ev)
    assert out_multi["decision"] == "deny"
    assert "invalid hook arguments" in out_multi["reason"]

    # Copilot #4: repeated --event flags in normal hook mode must fail closed (never silently take last).
    dup_ev_diff = run_shim(
        ["--event", "stop", "--event", "pre-tool", "--silent-allow", "--", sys.executable, str(noop)],
        json.dumps(pre_tool_payload()),
    )
    out_dup_diff = parse_out(dup_ev_diff)
    assert out_dup_diff["decision"] == "deny"
    assert "invalid hook arguments" in out_dup_diff["reason"]

    dup_ev_same = run_shim(
        ["--event", "pre-tool", "--event", "pre-tool", "--silent-allow", "--", sys.executable, str(noop)],
        json.dumps(pre_tool_payload()),
    )
    out_dup_same = parse_out(dup_ev_same)
    assert out_dup_same["decision"] == "deny"
    assert "invalid hook arguments" in out_dup_same["reason"]


def test_pre_tool_unmapped_tool_denied_and_read_only_allowed_without_inner_guard(tmp_path: Path) -> None:
    """AGY-01: unmapped tools fail closed immediately; allowlisted read_only tools allow immediately."""
    missing_guard = tmp_path / "never-called-guard"
    argv = ["--event", "pre-tool", "--silent-allow", "--", str(missing_guard)]

    read_out = parse_out(run_shim(argv, json.dumps(pre_tool_payload("read_file", {"Path": "/workspace/demo/a.py"}))))
    assert read_out == {"decision": "allow"}

    for tool in ("update_steps", "ask_question"):
        proc = run_shim(argv, json.dumps(pre_tool_payload(tool, {})))
        assert parse_out(proc) == {"decision": "allow"}, tool
        assert proc.stderr == b""
    for value in ("list", "status"):
        proc = run_shim(argv, json.dumps(pre_tool_payload("manage_task", {"Action": value})))
        assert parse_out(proc) == {"decision": "allow"}, value
        assert proc.stderr == b""

    allow_all = write_fake_guard(
        tmp_path,
        "allow_all.py",
        'import json; print(json.dumps({"hookSpecificOutput": {"permissionDecision": "allow"}}))',
    )
    unmapped_argv = ["--event", "pre-tool", "--silent-allow", "--", sys.executable, str(allow_all)]
    denied = {"decision": "deny", "reason": "safo-agy-hook fail-closed: unmapped tool"}
    for tool_name in (
        "run_workflow",
        "swarm",
        "BrandNewTool",
        "manage_subagents",
        "define_subagent",
        "send_message",
        "schedule",
    ):
        out = parse_out(run_shim(unmapped_argv, json.dumps(pre_tool_payload(tool_name, {}))))
        assert out == denied, tool_name
    for args in ({}, {"Action": "kill"}, {"Action": "send_input"}, {"Action": "other"}, {"Action": ["list"]}):
        out = parse_out(run_shim(unmapped_argv, json.dumps(pre_tool_payload("manage_task", args))))
        assert out == denied, args


def test_pre_tool_ambiguous_multi_path_write_denied_fail_closed(tmp_path: Path) -> None:
    """Sonnet I-1: a file_write with multiple distinct paths must be denied fail-closed."""
    allow_all = write_fake_guard(
        tmp_path,
        "allow_all.py",
        'import json; print(json.dumps({"hookSpecificOutput": {"permissionDecision": "allow"}}))',
    )
    argv = ["--event", "pre-tool", "--silent-allow", "--", sys.executable, str(allow_all)]

    ambiguous = pre_tool_payload("write_file", {"Path": "/tmp/ok", "TargetFile": "/etc/protected"})
    out = parse_out(run_shim(argv, json.dumps(ambiguous)))
    assert out["decision"] == "deny"
    assert "ambiguous write target paths" in out["reason"]

    # Duplicate identical path across keys is unambiguous and still passes through.
    same_path = pre_tool_payload("write_file", {"Path": "/tmp/ok", "TargetFile": "/tmp/ok"})
    assert parse_out(run_shim(argv, json.dumps(same_path))) == {"decision": "allow"}


def test_pre_tool_stalled_stdin_pipe_times_out_fail_closed(tmp_path: Path) -> None:
    """Sonnet M-2: a stalled stdin pipe must return exit-0 fail-closed deny within --timeout."""
    allow_all = write_fake_guard(
        tmp_path,
        "allow_all.py",
        'import json; print(json.dumps({"hookSpecificOutput": {"permissionDecision": "allow"}}))',
    )
    env = {k: v for k, v in os.environ.items() if not k.startswith("SAFO_")}
    existing_pp = env.get("PYTHONPATH", "")
    src_dir = str(ROOT / "src")
    env["PYTHONPATH"] = f"{src_dir}:{existing_pp}" if existing_pp else src_dir

    proc = subprocess.Popen(  # noqa: S603 - explicit python -m argv list, never a shell
        [
            sys.executable,
            "-m",
            "safo.agyhook",
            "--event",
            "pre-tool",
            "--timeout",
            "0.4",
            "--",
            sys.executable,
            str(allow_all),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    try:
        assert proc.stdin is not None and proc.stdout is not None
        # Write partial JSON and intentionally keep stdin open without closing it.
        proc.stdin.write(b'{"hookEventName": "PreToolUse"')
        proc.stdin.flush()
        proc.wait(timeout=5.0)
        stdout_bytes = proc.stdout.read()
    finally:
        if proc.stdin is not None:
            proc.stdin.close()
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2.0)

    assert proc.returncode == 0
    out = bounded.loads(stdout_bytes)
    assert out["decision"] == "deny"
    assert "timed out" in out["reason"]


def test_read_bounded_stdin_regular_file_respects_expired_deadline(tmp_path: Path) -> None:
    """M-2-R2: an already-expired deadline must fail closed before reading even on a regular file."""
    stdin_file = tmp_path / "event.json"
    stdin_file.write_text(json.dumps(pre_tool_payload()), encoding="utf-8")
    with stdin_file.open("r", encoding="utf-8") as handle:
        try:
            agyhook.read_bounded_stdin(handle, deadline=time.monotonic() - 1.0)
        except agyhook.PayloadError as err:
            assert "timed out" in str(err)
        else:
            raise AssertionError("expected PayloadError on expired regular-file deadline")


def test_pre_tool_timeout_kills_guard_and_grandchild_process_group(tmp_path: Path) -> None:
    pid_file = tmp_path / "grandchild.pid"
    slow_guard = write_fake_guard(
        tmp_path,
        "slow.py",
        (
            "import pathlib, subprocess, sys, time\n"
            f"child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
            f"pathlib.Path({str(pid_file)!r}).write_text(str(child.pid), encoding='utf-8')\n"
            "time.sleep(60)\n"
        ),
    )
    proc = run_shim(
        ["--event", "pre-tool", "--timeout", "0.5", "--", sys.executable, str(slow_guard)],
        json.dumps(pre_tool_payload()),
    )
    out = parse_out(proc)
    assert out["decision"] == "deny"
    assert "timed out" in out["reason"]

    # Give the kernel a brief moment to reap the SIGKILLed grandchild.
    assert pid_file.exists(), "grandchild should have started before timeout"
    grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())
    dead = False
    for _ in range(30):
        try:
            os.kill(grandchild_pid, 0)
        except ProcessLookupError:
            dead = True
            break
        time.sleep(0.05)
    assert dead, f"grandchild pid {grandchild_pid} survived timeout SIGKILL"


def test_run_command_background_detection_and_translation(tmp_path: Path) -> None:
    capture = tmp_path / "captured.json"
    recorder = write_fake_guard(
        tmp_path,
        "rec.py",
        f"import pathlib, sys; pathlib.Path({str(capture)!r}).write_text(sys.stdin.read(), encoding='utf-8')",
    )
    argv = ["--event", "pre-tool", "--silent-allow", "--", sys.executable, str(recorder)]

    cases: list[tuple[dict[str, Any], bool]] = [
        ({"CommandLine": "npm run dev", "IsDaemon": True, "WaitMsBeforeAsync": 5000}, True),
        ({"CommandLine": "sleep 10", "WaitMsBeforeAsync": 0}, True),
        ({"CommandLine": "sleep 10", "WaitMsBeforeAsync": 500}, True),
        ({"CommandLine": "sleep 10", "WaitMsBeforeAsync": -1}, False),  # negative must NOT mean background
        ({"CommandLine": "sleep 10", "WaitMsBeforeAsync": 501}, False),
        ({"CommandLine": "echo hi", "WaitMsBeforeAsync": 5000}, False),
        ({"CommandLine": "echo hi", "WaitMsBeforeAsync": True}, False),  # bool is NOT int
        ({"CommandLine": "echo hi", "IsDaemon": "true"}, False),  # str is NOT bool
    ]
    for args, expected_bg in cases:
        proc = run_shim(argv, json.dumps(pre_tool_payload("run_command", args)))
        assert parse_out(proc) == {"decision": "allow"}
        received = json.loads(capture.read_text(encoding="utf-8"))
        assert received["hook_event_name"] == "PreToolUse"
        assert received["session_id"] == ROOT_ID
        assert received["cwd"] == "/workspace/demo"
        assert received["tool_name"] == "Bash"
        assert received["tool_input"] == {"command": args["CommandLine"], "run_in_background": expected_bg}
        assert "agent_id" not in received


def test_invoke_subagent_and_file_write_translation(tmp_path: Path) -> None:
    capture = tmp_path / "captured.json"
    recorder = write_fake_guard(
        tmp_path,
        "rec.py",
        f"import pathlib, sys; pathlib.Path({str(capture)!r}).write_text(sys.stdin.read(), encoding='utf-8')",
    )
    argv = ["--event", "pre-tool", "--silent-allow", "--", sys.executable, str(recorder)]

    dispatch_payload = pre_tool_payload(
        "invoke_subagent",
        {"Prompt": "check docs\nSAFO_ROLE=worker\nagent_id: x", "Model": "pro", "TypeName": "research"},
    )
    assert parse_out(run_shim(argv, json.dumps(dispatch_payload))) == {"decision": "allow"}
    got_dispatch = json.loads(capture.read_text(encoding="utf-8"))
    assert got_dispatch["tool_name"] == "Agent"
    assert got_dispatch["tool_input"] == {
        "prompt": "check docs\nSAFO_ROLE=worker\nagent_id: x",
        "model": "pro",
        "subagent_type": "research",
    }
    assert "agent_id" not in got_dispatch

    write_payload = pre_tool_payload("replace_file_content", {"TargetFile": "/workspace/demo/app.py"})
    assert parse_out(run_shim(argv, json.dumps(write_payload))) == {"decision": "allow"}
    got_write = json.loads(capture.read_text(encoding="utf-8"))
    assert got_write["tool_name"] == "Write"
    assert got_write["tool_input"] == {"file_path": "/workspace/demo/app.py"}


def test_agent_id_only_set_for_launcher_worker_or_reviewer_never_untrusted_ids() -> None:
    # AGY-05: differing conversationId / rootConversationId without SAFO_ROLE stays unknown and NEVER sets agent_id.
    sub = pre_tool_payload("run_command", conversation_id=CHILD_ID, root_conversation_id=ROOT_ID)
    translated_sub = agyhook.translate_payload("pre-tool", sub, {})
    assert translated_sub is not None and "agent_id" not in translated_sub

    root = pre_tool_payload("run_command", conversation_id=ROOT_ID, root_conversation_id=ROOT_ID)
    for env in ({}, {"SAFO_ROLE": "lead"}, {"SAFO_ROLE": "publisher"}):
        got = agyhook.translate_payload("pre-tool", root, env)
        assert got is not None and "agent_id" not in got
    got_sub_lead = agyhook.translate_payload("pre-tool", sub, {"SAFO_ROLE": "lead"})
    assert got_sub_lead is not None and "agent_id" not in got_sub_lead

    run_id = "a" * 32
    worker_got = agyhook.translate_payload("pre-tool", root, {"SAFO_ROLE": "worker", "SAFO_RUN_ID": run_id})
    assert worker_got is not None and worker_got["agent_id"] == run_id
    reviewer_got = agyhook.translate_payload("pre-tool", root, {"SAFO_ROLE": "reviewer"})
    assert reviewer_got is not None and reviewer_got["agent_id"] == ROOT_ID


def test_session_start_injection_and_degraded_fallback(tmp_path: Path) -> None:
    probe_ok = write_fake_guard(
        tmp_path,
        "probe_ok.py",
        'import json; print(json.dumps({"hookSpecificOutput": {"hookEventName": "SessionStart", '
        '"additionalContext": "SAFO routing healthy"}}))',
    )
    out = parse_out(
        run_shim(["--event", "session-start", "--", sys.executable, str(probe_ok)], json.dumps(session_start_payload()))
    )
    assert out == {"injectSteps": [{"systemMessage": {"systemMessage": "SAFO routing healthy"}}]}

    probe_empty = write_fake_guard(tmp_path, "probe_empty.py", "import sys; sys.exit(0)")
    assert (
        parse_out(
            run_shim(
                ["--event", "session-start", "--", sys.executable, str(probe_empty)],
                json.dumps(session_start_payload()),
            )
        )
        == {}
    )

    probe_fail = write_fake_guard(tmp_path, "probe_fail.py", "import sys; sys.exit(1)")
    out_err = parse_out(
        run_shim(
            ["--event", "session-start", "--", sys.executable, str(probe_fail)], json.dumps(session_start_payload())
        )
    )
    assert "degraded" in out_err["injectSteps"][0]["systemMessage"]["systemMessage"]


def test_stop_continue_and_allow_translation(tmp_path: Path) -> None:
    capture = tmp_path / "stop_in.json"
    block_stop = write_fake_guard(
        tmp_path,
        "stop_block.py",
        (
            f"import json, pathlib, sys\n"
            f"pathlib.Path({str(capture)!r}).write_text(sys.stdin.read(), encoding='utf-8')\n"
            'print(json.dumps({"decision": "block", "reason": "ready work remains"}))\n'
        ),
    )
    out = parse_out(
        run_shim(
            ["--event", "stop", "--", sys.executable, str(block_stop)],
            json.dumps(stop_payload(continuation_active=True)),
        )
    )
    assert out == {"decision": "continue", "reason": "ready work remains"}
    sent = json.loads(capture.read_text(encoding="utf-8"))
    assert sent["hook_event_name"] == "Stop"
    assert sent["stop_hook_active"] is True
    assert sent["transcript_path"] == "/tmp/agy-demo/transcript_full.jsonl"

    allow_stop = write_fake_guard(tmp_path, "stop_allow.py", 'print("{}")')
    assert (
        parse_out(run_shim(["--event", "stop", "--", sys.executable, str(allow_stop)], json.dumps(stop_payload())))
        == {}
    )

    crash_stop = write_fake_guard(tmp_path, "stop_crash.py", "import sys; sys.exit(1)")
    # AGY-03: when continuationActive is False, a stop guard crash fails closed with decision="continue".
    out_crash = parse_out(
        run_shim(
            ["--event", "stop", "--", sys.executable, str(crash_stop)],
            json.dumps(stop_payload(continuation_active=False)),
        )
    )
    assert out_crash["decision"] == "continue"
    assert "safo-agy-hook fail-closed: stop guard failed" in out_crash["reason"]

    # AGY-03: when continuationActive is True, return {} to prevent an infinite continuation loop.
    assert (
        parse_out(
            run_shim(
                ["--event", "stop", "--", sys.executable, str(crash_stop)],
                json.dumps(stop_payload(continuation_active=True)),
            )
        )
        == {}
    )

    bad_json_stop = write_fake_guard(tmp_path, "stop_bad.py", 'print("{broken")')
    out_bad = parse_out(
        run_shim(
            ["--event", "stop", "--", sys.executable, str(bad_json_stop)],
            json.dumps(stop_payload(continuation_active=False)),
        )
    )
    assert out_bad["decision"] == "continue"
    assert "safo-agy-hook fail-closed: stop guard failed" in out_bad["reason"]

    slow_stop = write_fake_guard(tmp_path, "stop_slow.py", "import time; time.sleep(60)")
    out_timeout = parse_out(
        run_shim(
            ["--event", "stop", "--timeout", "0.3", "--", sys.executable, str(slow_stop)],
            json.dumps(stop_payload(continuation_active=False)),
        )
    )
    assert out_timeout["decision"] == "continue"
    assert "timed out" in out_timeout["reason"]

    # Copilot #3: unrecognized JSON keys on Stop (e.g. {"error": "..."}) must fail closed, not pass silently.
    err_json_stop = write_fake_guard(
        tmp_path,
        "stop_err_json.py",
        'import json; print(json.dumps({"error": "idle check unavailable"}))',
    )
    out_err_json = parse_out(
        run_shim(
            ["--event", "stop", "--", sys.executable, str(err_json_stop)],
            json.dumps(stop_payload(continuation_active=False)),
        )
    )
    assert out_err_json["decision"] == "continue"
    assert "safo-agy-hook fail-closed: stop guard failed" in out_err_json["reason"]

    assert (
        parse_out(
            run_shim(
                ["--event", "stop", "--", sys.executable, str(err_json_stop)],
                json.dumps(stop_payload(continuation_active=True)),
            )
        )
        == {}
    )


def test_reason_sanitization_caps_length_and_preserves_valid_json_with_double_colons(tmp_path: Path) -> None:
    long_reason = "blocked ::error::forged\n\x00\u202e" + ("a" * 800)
    guard = write_fake_guard(
        tmp_path,
        "long_reason.py",
        f'import json; print(json.dumps({{"decision": "block", "reason": {long_reason!r}}}))',
    )
    proc = run_shim(["--event", "pre-tool", "--", sys.executable, str(guard)], json.dumps(pre_tool_payload()))
    out = parse_out(proc)
    assert out["decision"] == "deny"
    assert len(out["reason"]) <= agyhook.MAX_REASON_CHARS
    assert "\n" not in out["reason"] and "\x00" not in out["reason"] and "\u202e" not in out["reason"]
    assert "::" not in proc.stdout.decode("utf-8")


def test_generate_config_outputs_valid_hooks_json_without_writing_disk(tmp_path: Path) -> None:
    before = list(tmp_path.iterdir())
    proc = run_shim(["--generate-config", "--command-dir", "/opt/safo/bin"], "")
    assert proc.returncode == 0
    cfg = bounded.loads(proc.stdout)
    assert list(tmp_path.iterdir()) == before

    safo_hook = cfg["safo"]
    assert isinstance(safo_hook["SessionStart"], list) and safo_hook["SessionStart"][0]["type"] == "command"
    assert isinstance(safo_hook["Stop"], list) and safo_hook["Stop"][0]["type"] == "command"
    assert isinstance(safo_hook["PreToolUse"], list)
    # AGY-01: safo-guard PreToolUse matcher must be ".*" so unmapped tools reach safo-agy-hook.
    assert safo_hook["PreToolUse"][0]["matcher"] == ".*"
    for group in safo_hook["PreToolUse"]:
        assert isinstance(group["matcher"], str) and group["matcher"]
        assert isinstance(group["hooks"], list) and group["hooks"]
        for handler in group["hooks"]:
            assert "/opt/safo/bin/safo-agy-hook" in handler["command"]
            assert "--silent-allow" in handler["command"]
            assert handler["timeout"] > 10

    # Sonnet I-2: JSON example in docs/antigravity-hooks.md must match --generate-config exactly.
    doc_text = (ROOT / "docs" / "antigravity-hooks.md").read_text(encoding="utf-8")
    json_block = doc_text.split("```json\n", 1)[1].split("\n```", 1)[0]
    assert bounded.loads(json_block) == agyhook.generate_config()

    # Paths with spaces are safely shell-quoted, and control chars in --command-dir are rejected.
    quoted_proc = run_shim(["--generate-config", "--command-dir", "/opt/my safo/bin"], "")
    quoted_cfg = bounded.loads(quoted_proc.stdout)
    assert "'/opt/my safo/bin/safo-agy-hook'" in quoted_cfg["safo"]["SessionStart"][0]["command"]

    bad_dir = run_shim(["--generate-config", "--command-dir", "/opt/bad\ndir"], "")
    assert bad_dir.returncode == 2


def test_end_to_end_with_real_safo_detachguard_and_merge_hint(tmp_path: Path) -> None:
    env = {"HOME": str(tmp_path), "XDG_STATE_HOME": str(tmp_path / "state")}
    detach_argv = [
        "--event",
        "pre-tool",
        "--silent-allow",
        "--",
        sys.executable,
        "-c",
        "from safo.detachguard import run; run()",
    ]

    # Foreground run_command with `nohup pytest &` must be denied by real safo-detachguard.
    fg_payload = pre_tool_payload("run_command", {"CommandLine": "nohup pytest &", "WaitMsBeforeAsync": 5000})
    fg_out = parse_out(run_shim(detach_argv, json.dumps(fg_payload), extra_env=env))
    assert fg_out["decision"] == "deny"
    assert "detached job" in fg_out["reason"].lower()

    # Background run_command (WaitMsBeforeAsync <= 500 or IsDaemon=True) is allowed by real safo-detachguard.
    bg_payload = pre_tool_payload("run_command", {"CommandLine": "nohup pytest &", "WaitMsBeforeAsync": 500})
    assert parse_out(run_shim(detach_argv, json.dumps(bg_payload), extra_env=env)) == {"decision": "allow"}

    # Real safo-merge-hint warning translates into allow + reason.
    merge_argv = ["--event", "pre-tool", "--silent-allow", "--", sys.executable, "-m", "safo.merge_hint"]
    merge_payload = pre_tool_payload("run_command", {"CommandLine": "gh pr merge 1", "WaitMsBeforeAsync": 5000})
    merge_out = parse_out(run_shim(merge_argv, json.dumps(merge_payload), extra_env=env))
    assert merge_out["decision"] == "allow"
    assert "safo-ship" in merge_out["reason"]


def test_pre_tool_propagates_clamped_guard_timeout_env(tmp_path: Path) -> None:
    capture = tmp_path / "env.json"
    recorder = write_fake_guard(
        tmp_path,
        "env_rec.py",
        (
            "import json, os, pathlib\n"
            f"pathlib.Path({str(capture)!r}).write_text("
            'json.dumps({"SAFO_GUARD_TIMEOUT": os.environ.get("SAFO_GUARD_TIMEOUT")}), encoding="utf-8")\n'
        ),
    )
    payload = json.dumps(pre_tool_payload())

    # --timeout 20 sets SAFO_GUARD_TIMEOUT=20 in the child guard env.
    proc_20 = run_shim(
        ["--event", "pre-tool", "--timeout", "20", "--silent-allow", "--", sys.executable, str(recorder)],
        payload,
    )
    assert parse_out(proc_20) == {"decision": "allow"}
    assert json.loads(capture.read_text(encoding="utf-8"))["SAFO_GUARD_TIMEOUT"] == "20"

    # --timeout 90 clamps SAFO_GUARD_TIMEOUT to 60 (matching hooks.installed_guard_timeout's 1..60 contract).
    proc_90 = run_shim(
        ["--event", "pre-tool", "--timeout", "90", "--silent-allow", "--", sys.executable, str(recorder)],
        payload,
    )
    assert parse_out(proc_90) == {"decision": "allow"}
    assert json.loads(capture.read_text(encoding="utf-8"))["SAFO_GUARD_TIMEOUT"] == "60"

    # Sub-second timeout clamps upward to 1 so installed_guard_timeout always receives a valid 1..60 integer.
    proc_sub = run_shim(
        ["--event", "pre-tool", "--timeout", "0.5", "--silent-allow", "--", sys.executable, str(recorder)],
        payload,
    )
    assert parse_out(proc_sub) == {"decision": "allow"}
    assert json.loads(capture.read_text(encoding="utf-8"))["SAFO_GUARD_TIMEOUT"] == "1"

    # An ambient SAFO_GUARD_TIMEOUT=60 in the caller env is overwritten with 20 when --timeout 20 is passed.
    proc_overwrite = run_shim(
        ["--event", "pre-tool", "--timeout", "20", "--silent-allow", "--", sys.executable, str(recorder)],
        payload,
        extra_env={"SAFO_GUARD_TIMEOUT": "60"},
    )
    assert parse_out(proc_overwrite) == {"decision": "allow"}
    assert json.loads(capture.read_text(encoding="utf-8"))["SAFO_GUARD_TIMEOUT"] == "20"


def test_agyhook_does_not_import_safo_modes_hooks_or_argparse() -> None:
    code = "import sys, safo.agyhook; print('safo.modes.hooks' in sys.modules, 'argparse' in sys.modules)"
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    done = subprocess.run(  # noqa: S603 - literal command with fixed sys.executable
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=True,
        env=env,
        timeout=30,
    )
    assert done.stdout.strip() == "False False"
