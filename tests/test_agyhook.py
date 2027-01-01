# SPDX-License-Identifier: Apache-2.0
"""Subprocess and protocol tests for `safo-agy-hook` (Antigravity 1.5.31 fail-closed shim)."""

from __future__ import annotations

import contextlib
import errno
import io
import json
import os
import selectors
import shlex
import signal
import subprocess
import sys
import tempfile
import time
import tomllib
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
import yaml

from agentsdata import agents_dict
from safo import agyhook, bounded, denialbreaker, stophook
from safo.agentsfile import Research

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


def _clean_ancestors(path: Path) -> bool:
    owners = (0, os.geteuid())
    try:
        for entry in (path, *path.parents):
            info = entry.stat()
            if info.st_uid not in owners or info.st_mode & 0o022:
                return False
    except OSError:
        return False
    return True


@pytest.fixture
def tmp_path(tmp_path: Path) -> Iterator[Path]:
    """Keep executable fixtures out of shared writable pytest temp roots."""
    if _clean_ancestors(tmp_path):
        yield tmp_path
        return

    candidates = [ROOT]
    xdg_runtime = os.environ.get("XDG_RUNTIME_DIR")
    if xdg_runtime and Path(xdg_runtime).is_absolute():
        candidates.append(Path(xdg_runtime))
    candidates.append(ROOT.parent)

    for candidate in candidates:
        try:
            if not candidate.is_dir() or not _clean_ancestors(candidate):
                continue
            temporary = tempfile.TemporaryDirectory(dir=candidate)
        except OSError:
            continue
        with temporary as directory:
            yield Path(directory)
        return

    with tempfile.TemporaryDirectory(dir=ROOT) as directory:
        yield Path(directory)


def write_fake_guard(tmp_path: Path, name: str, body: str, binary: str = "safo-guard") -> Path:
    script = tmp_path / name / binary
    script.parent.mkdir(mode=0o700)
    script.write_text(
        f"#!{sys.executable}\nimport sys\nfrom safo import output\n"
        r"def emit(text): output.write(sys.stdout, text.replace('::', r':\u003a'))"
        f"\n{body}\n",
        encoding="utf-8",
    )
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
        'import json; emit(json.dumps({"hookSpecificOutput": {"permissionDecision": "allow"}}))',
    )
    proc = run_shim(["--event", "pre-tool", "--", str(guard_allow)], json.dumps(pre_tool_payload()))
    assert parse_out(proc) == {"decision": "allow"}

    guard_warn = write_fake_guard(
        tmp_path,
        "warn.py",
        'import json; emit(json.dumps({"systemMessage": "heads up\\n::warning::check"}))',
    )
    proc2 = run_shim(["--event", "pre-tool", "--", str(guard_warn)], json.dumps(pre_tool_payload()))
    out2 = parse_out(proc2)
    assert out2["decision"] == "allow"
    assert "heads up" in out2["reason"]
    assert "\n" not in out2["reason"]

    guard_ctx = write_fake_guard(
        tmp_path,
        "ctx.py",
        'import json; emit(json.dumps({"hookSpecificOutput": {"additionalContext": "merge via safo-ship"}}))',
    )
    proc3 = run_shim(["--event", "pre-tool", "--", str(guard_ctx)], json.dumps(pre_tool_payload()))
    assert parse_out(proc3) == {"decision": "allow", "reason": "merge via safo-ship"}


def test_client_identity_travels_only_as_an_explicit_guard_flag(tmp_path: Path) -> None:
    echo = write_fake_guard(
        tmp_path,
        "echo.py",
        "import json, os, sys\n"
        "seen = json.loads(sys.stdin.read())\n"
        'note = os.environ.get("SAFO_HOST_CLIENT", "none") + "/" + str("safo_client" in seen) + "/" '
        '+ ",".join(sys.argv[1:])\n'
        'emit(json.dumps({"systemMessage": note}))',
    )
    dispatch = pre_tool_payload("swarm", {"action": "add", "name": "w", "brief": "b", "model": "flash"})
    out = parse_out(run_shim(["--event", "pre-tool", "--", str(echo)], json.dumps(dispatch)))
    assert out["reason"] == "none/False/--host-client,antigravity-cli"
    # A non-dispatch tool never claims the client, and a caller-supplied variable is scrubbed.
    plain = json.dumps(pre_tool_payload())
    spoof = {"SAFO_HOST_CLIENT": "antigravity-cli"}
    out = parse_out(run_shim(["--event", "pre-tool", "--", str(echo)], plain, extra_env=spoof))
    assert out["reason"] == "none/False/"
    out = parse_out(run_shim(["--event", "pre-tool", "--", str(echo)], json.dumps(dispatch), extra_env=spoof))
    assert out["reason"] == "none/False/--host-client,antigravity-cli"


@pytest.mark.parametrize("target_name", ["safo-guard", "other-guard"])
def test_dispatch_symlink_to_different_guard_omits_host_client(tmp_path: Path, target_name: str) -> None:
    target = write_fake_guard(
        tmp_path,
        "target",
        'import json\nemit(json.dumps({"systemMessage": "args=" + ",".join(sys.argv[1:])}))',
        binary=target_name,
    )
    link = tmp_path / "agent-dispatch-guard"
    link.symlink_to(target)
    dispatch = pre_tool_payload("invoke_subagent", {"TypeName": "research", "Prompt": "read docs", "Model": "pro"})
    out = parse_out(run_shim(["--event", "pre-tool", "--", str(link)], json.dumps(dispatch)))
    assert out == {"decision": "allow", "reason": "args="}


@pytest.mark.parametrize("binary", ["safo-guard", "agent-dispatch-guard"])
def test_host_client_flag_rejected_in_configured_argv(binary: str) -> None:
    with pytest.raises(agyhook.PayloadError, match="unsupported guard command"):
        agyhook._validate_guard_argv("pre-tool", (f"/tools/{binary}", "--host-client", "antigravity-cli"), {})


def _pre_tool_guard_call(
    binary: str, payload: dict[str, Any], result: agyhook.GuardResult, *, resolved: str | None = None
) -> tuple[tuple[str, ...], dict[str, Any], dict[str, Any]]:
    path = f"/tools/{binary}"
    argv = ["--event", "pre-tool", "--silent-allow", "--", path]
    stdout = io.StringIO()
    with (
        patch.object(agyhook, "_validate_guard_argv", return_value=(resolved or path,)) as validate,
        patch.object(agyhook, "run_guard", return_value=result) as run,
    ):
        assert agyhook.main(argv, stdin=io.StringIO(json.dumps(payload)), stdout=stdout, env={}) == 0
        validate.assert_called_once_with("pre-tool", (path,), {})
        run.assert_called_once()
        command, raw, _ = run.call_args.args
    return command, bounded.loads(raw), bounded.loads(stdout.getvalue())


@pytest.mark.parametrize("binary", ["agent-dispatch-guard", "safo-pool-guard", "safo-pace-guard"])
def test_native_dispatch_host_flag_scope(binary: str) -> None:
    dispatch = pre_tool_payload("invoke_subagent", {"TypeName": "research", "Prompt": "read docs", "Model": "pro"})
    allow = agyhook.GuardResult(returncode=0, stdout=b"", stderr=b"")
    command, event, _ = _pre_tool_guard_call(binary, dispatch, allow)
    expected = ("--host-client", "antigravity-cli") if binary in ("agent-dispatch-guard", "safo-pool-guard") else ()
    assert command == (f"/tools/{binary}", *expected)
    assert event["tool_name"] == "Agent" and "safo_client" not in event
    shell_expected = ("--host-client", "antigravity-cli") if binary == "safo-pool-guard" else ()
    assert _pre_tool_guard_call(binary, pre_tool_payload(), allow)[0] == (f"/tools/{binary}", *shell_expected)


def test_host_flag_requires_matching_guard_names() -> None:
    dispatch = pre_tool_payload("invoke_subagent", {"TypeName": "research", "Prompt": "read docs", "Model": "pro"})
    allow = agyhook.GuardResult(returncode=0, stdout=b"", stderr=b"")
    target = "/bin/safo-guard"
    command, _, _ = _pre_tool_guard_call("agent-dispatch-guard", dispatch, allow, resolved=target)
    assert command == (target,)


@pytest.mark.parametrize(("suffix", "decision"), [("", "allow"), (" -o /workspace/demo/app.py", "deny")])
def test_curl_preserves_shell_guard_decision(suffix: str, decision: str) -> None:
    command = "curl https://example.invalid/" + suffix
    payload = pre_tool_payload("run_command", {"CommandLine": command, "WaitMsBeforeAsync": 5000})
    response = json.dumps({"hookSpecificOutput": {"permissionDecision": decision}}).encode()
    result = agyhook.GuardResult(returncode=0, stdout=response, stderr=b"")
    argv, event, reply = _pre_tool_guard_call("lead-role-guard", payload, result)
    assert argv == ("/tools/lead-role-guard",)
    assert event["tool_name"] == "Bash" and event["tool_input"]["command"] == command
    assert reply["decision"] == decision


def test_swarm_model_switch_reaches_the_inner_guard_not_the_read_only_shortcut(tmp_path: Path) -> None:
    echo = write_fake_guard(
        tmp_path,
        "seen.py",
        "import json, sys\n"
        "seen = json.loads(sys.stdin.read())\n"
        'emit(json.dumps({"systemMessage": seen["tool_name"] + "/" + seen["tool_input"]["model"]}))',
    )
    payload = pre_tool_payload("swarm", {"action": "model", "name": "worker", "model": "gemini-2.5-flash"})
    out = parse_out(run_shim(["--event", "pre-tool", "--", str(echo)], json.dumps(payload)))
    assert out["reason"] == "SwarmModel/gemini-2.5-flash"
    bad = pre_tool_payload("swarm", {"action": "model", "name": "", "model": "gemini-2.5-flash"})
    assert parse_out(run_shim(["--event", "pre-tool", "--", str(echo)], json.dumps(bad)))["decision"] == "deny"


def test_swarm_model_switch_needs_host_client() -> None:
    assert agyhook.needs_host_client(pre_tool_payload("swarm", {"action": "model", "model": "gemini-2.5-pro"}))
    assert not agyhook.needs_host_client(pre_tool_payload("swarm", {"action": "status"}))


def test_swarm_model_switch_enforces_agents_yaml_only(tmp_path: Path, _private_home: Path) -> None:
    guard = write_fake_guard(
        tmp_path,
        "bin",
        'from safo.guard import run\nassert sys.argv[1:] == ["--host-client", "antigravity-cli"]\nrun()',
    )
    argv = ["--event", "pre-tool", "--silent-allow", "--", str(guard)]
    config = _private_home / ".config" / "safo" / "agents.yaml"
    config.parent.parent.mkdir(mode=0o700)
    config.parent.mkdir(mode=0o700)
    config.touch(mode=0o600)
    payload = json.dumps(pre_tool_payload("swarm", {"action": "model", "name": "worker", "model": "gemini-2.5-pro"}))
    data = agents_dict()
    for required in (False, True):
        data["agents"]["claude-opus"].update(model="gemini-2.5-pro", approval_required=required)
        config.write_text(yaml.safe_dump(data), encoding="utf-8")
        result = parse_out(run_shim(argv, payload))
        if required:
            assert result["decision"] == "deny"
            assert "Approval is required for this Antigravity model" in result["reason"]
        else:
            assert result["decision"] == "allow", result


def test_pre_tool_silent_allow_flag_vs_default_fail_closed(tmp_path: Path) -> None:
    silent = write_fake_guard(tmp_path, "silent.py", "import sys; sys.exit(0)")

    without_flag = run_shim(["--event", "pre-tool", "--", str(silent)], json.dumps(pre_tool_payload()))
    out_denied = parse_out(without_flag)
    assert out_denied["decision"] == "deny"
    assert "empty guard output" in out_denied["reason"]

    with_flag = run_shim(
        ["--event", "pre-tool", "--silent-allow", "--", str(silent)],
        json.dumps(pre_tool_payload()),
    )
    assert parse_out(with_flag) == {"decision": "allow"}


def test_pre_tool_deny_via_json_and_block_and_exit_2(tmp_path: Path) -> None:
    deny_hso = write_fake_guard(
        tmp_path,
        "deny_hso.py",
        'import json; emit(json.dumps({"hookSpecificOutput": {"permissionDecision": "deny", '
        '"permissionDecisionReason": "rule lead-waits\\nblocked\\x00now"}}))',
    )
    out = parse_out(run_shim(["--event", "pre-tool", "--", str(deny_hso)], json.dumps(pre_tool_payload())))
    assert out == {"decision": "deny", "reason": "rule lead-waits blockednow"}

    deny_block = write_fake_guard(
        tmp_path,
        "deny_block.py",
        'import json; emit(json.dumps({"decision": "block", "reason": "blocked top-level"}))',
    )
    out2 = parse_out(run_shim(["--event", "pre-tool", "--", str(deny_block)], json.dumps(pre_tool_payload())))
    assert out2 == {"decision": "deny", "reason": "blocked top-level"}

    # Exit 2 with arbitrary stderr must NEVER forward stderr text (AGY-04: prevent secret/token leak).
    deny_exit2_secret = write_fake_guard(
        tmp_path,
        "deny_exit2_secret.py",
        'import sys; output.write(sys.stderr, "API_TOKEN=supersecret\\npolicy refused command\\n"); sys.exit(2)',
    )
    out3 = parse_out(run_shim(["--event", "pre-tool", "--", str(deny_exit2_secret)], json.dumps(pre_tool_payload())))
    assert out3 == {"decision": "deny", "reason": "safo-agy-hook: denied by guard [category=guard-deny]"}
    assert "supersecret" not in out3["reason"] and "API_TOKEN" not in out3["reason"]

    # Exit 2 with non-JSON stdout + stderr still uses fixed safe fallback and never leaks stderr.
    deny_exit2_nonjson = write_fake_guard(
        tmp_path,
        "deny_exit2_nonjson.py",
        'import sys; emit("raw error"); output.write(sys.stderr, "API_TOKEN=supersecret\\n"); sys.exit(2)',
    )
    out3b = parse_out(run_shim(["--event", "pre-tool", "--", str(deny_exit2_nonjson)], json.dumps(pre_tool_payload())))
    assert out3b == {"decision": "deny", "reason": "safo-agy-hook: denied by guard [category=guard-deny]"}
    assert "supersecret" not in out3b["reason"]

    # Exit 2 with structured JSON stdout DOES forward the sanitized structured denial reason.
    deny_exit2_json = write_fake_guard(
        tmp_path,
        "deny_exit2_json.py",
        'import json, sys; emit(json.dumps({"reason": "structured deny"})); '
        'output.write(sys.stderr, "API_TOKEN=supersecret\\n"); sys.exit(2)',
    )
    out4 = parse_out(run_shim(["--event", "pre-tool", "--", str(deny_exit2_json)], json.dumps(pre_tool_payload())))
    assert out4 == {"decision": "deny", "reason": "structured deny"}
    assert "supersecret" not in out4["reason"]


def test_pre_tool_crash_signal_missing_binary_and_bad_json_fail_closed(tmp_path: Path) -> None:
    crash = write_fake_guard(
        tmp_path,
        "crash.py",
        'import sys; output.write(sys.stderr, "SUPER_SECRET_BRIEF_TOKEN\\n"); raise RuntimeError("boom")',
    )
    out_crash = parse_out(run_shim(["--event", "pre-tool", "--", str(crash)], json.dumps(pre_tool_payload())))
    assert out_crash["decision"] == "deny"
    assert "fail-closed" in out_crash["reason"]
    assert "SUPER_SECRET_BRIEF_TOKEN" not in out_crash["reason"]
    assert "RuntimeError" not in out_crash["reason"]

    sig = write_fake_guard(tmp_path, "sig.py", "import os, signal; os.kill(os.getpid(), signal.SIGTERM)")
    out_sig = parse_out(run_shim(["--event", "pre-tool", "--", str(sig)], json.dumps(pre_tool_payload())))
    assert out_sig["decision"] == "deny"
    assert "signal" in out_sig["reason"]

    missing = tmp_path / "does-not-exist-guard"
    out_missing = parse_out(run_shim(["--event", "pre-tool", "--", str(missing)], json.dumps(pre_tool_payload())))
    assert out_missing["decision"] == "deny"
    assert "fail-closed" in out_missing["reason"]

    bad_json = write_fake_guard(tmp_path, "bad_json.py", 'emit("{not json")')
    out_bad = parse_out(run_shim(["--event", "pre-tool", "--", str(bad_json)], json.dumps(pre_tool_payload())))
    assert out_bad["decision"] == "deny"
    assert "invalid guard JSON" in out_bad["reason"]

    dup_keys = write_fake_guard(
        tmp_path,
        "dup.py",
        'emit(\'{"decision": "block", "decision": "allow"}\')',
    )
    out_dup = parse_out(run_shim(["--event", "pre-tool", "--", str(dup_keys)], json.dumps(pre_tool_payload())))
    assert out_dup["decision"] == "deny"
    assert "invalid guard JSON" in out_dup["reason"]

    unrecognized = write_fake_guard(
        tmp_path,
        "ask.py",
        'import json; emit(json.dumps({"hookSpecificOutput": {"permissionDecision": "ask"}}))',
    )
    out_ask = parse_out(run_shim(["--event", "pre-tool", "--", str(unrecognized)], json.dumps(pre_tool_payload())))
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
        weird = write_fake_guard(tmp_path, f"weird_{idx}.py", f"import json; emit(json.dumps({payload_obj!r}))")
        out_weird = parse_out(run_shim(["--event", "pre-tool", "--", str(weird)], json.dumps(pre_tool_payload())))
        assert out_weird["decision"] == "deny", payload_obj
        assert "fail-closed" in out_weird["reason"], payload_obj


def test_pre_tool_oversize_output_and_oversize_stdin_fail_closed(tmp_path: Path) -> None:
    huge_out = write_fake_guard(
        tmp_path,
        "huge_out.py",
        f'import sys; emit("x" * {agyhook.MAX_STDOUT_BYTES + 1024}); sys.stdout.flush()',
    )
    out = parse_out(run_shim(["--event", "pre-tool", "--", str(huge_out)], json.dumps(pre_tool_payload())))
    assert out["decision"] == "deny"
    assert "size limit" in out["reason"]

    noop = write_fake_guard(tmp_path, "noop.py", "import sys; sys.exit(0)")
    huge_stdin = b"{" + b" " * (agyhook.MAX_STDIN_BYTES + 64) + b"}"
    out_in = parse_out(run_shim(["--event", "pre-tool", "--silent-allow", "--", str(noop)], huge_stdin))
    assert out_in["decision"] == "deny"
    assert "size limit" in out_in["reason"]


def test_pre_tool_duplicate_key_stdin_and_malformed_events_fail_closed(tmp_path: Path) -> None:
    noop = write_fake_guard(tmp_path, "noop.py", "import sys; sys.exit(0)")
    argv = ["--event", "pre-tool", "--silent-allow", "--", str(noop)]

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
        ["--event", "stop", "--event", "pre-tool", "--silent-allow", "--", str(noop)],
        json.dumps(pre_tool_payload()),
    )
    out_dup_diff = parse_out(dup_ev_diff)
    assert out_dup_diff["decision"] == "deny"
    assert "invalid hook arguments" in out_dup_diff["reason"]

    dup_ev_same = run_shim(
        ["--event", "pre-tool", "--event", "pre-tool", "--silent-allow", "--", str(noop)],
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

    for tool in (
        "update_focus",
        "search_web",
        "read_url_content",
        "update_steps",
        "ask_question",
    ):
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
        'import json; emit(json.dumps({"hookSpecificOutput": {"permissionDecision": "allow"}}))',
    )
    unmapped_argv = ["--event", "pre-tool", "--silent-allow", "--", str(allow_all)]
    denied = {
        "decision": "deny",
        "reason": "safo-agy-hook fail-closed: unmapped tool [category=unmapped-tool] [guard=safo-guard]",
    }
    for tool_name in (
        "run_workflow",
        "swarm",
        "web_fetch",
        "curl",
        "BrandNewTool",
        "manage_subagents",
        "define_subagent",
        "send_message",
        "schedule",
    ):
        out = parse_out(run_shim(unmapped_argv, json.dumps(pre_tool_payload(tool_name, {}))))
        assert out == denied, tool_name
    focus = pre_tool_payload("update_focus", {})
    invalid_args = {
        "decision": "deny",
        "reason": "safo-agy-hook fail-closed: invalid toolCall args [category=invalid-tool-args] [guard=safo-guard]",
    }
    malformed_args: object
    for malformed_args in (False, [], "focus"):
        focus["toolCall"]["args"] = malformed_args
        assert parse_out(run_shim(unmapped_argv, json.dumps(focus))) == invalid_args
    focus["toolCall"]["args"] = None
    assert parse_out(run_shim(unmapped_argv, json.dumps(focus))) == denied
    del focus["toolCall"]["args"]
    assert parse_out(run_shim(unmapped_argv, json.dumps(focus))) == denied
    for args in ({}, {"Action": "kill"}, {"Action": "send_input"}, {"Action": "other"}, {"Action": ["list"]}):
        out = parse_out(run_shim(unmapped_argv, json.dumps(pre_tool_payload("manage_task", args))))
        assert out == denied, args


def test_pre_tool_ambiguous_multi_path_write_denied_fail_closed(tmp_path: Path) -> None:
    """Sonnet I-1: a file_write with multiple distinct paths must be denied fail-closed."""
    allow_all = write_fake_guard(
        tmp_path,
        "allow_all.py",
        'import json; emit(json.dumps({"hookSpecificOutput": {"permissionDecision": "allow"}}))',
    )
    argv = ["--event", "pre-tool", "--silent-allow", "--", str(allow_all)]

    ambiguous = pre_tool_payload("write_file", {"Content": "ok", "Path": "/tmp/ok", "TargetFile": "/etc/protected"})
    out = parse_out(run_shim(argv, json.dumps(ambiguous)))
    assert out["decision"] == "deny"
    assert "ambiguous write target paths" in out["reason"]

    # Duplicate identical path across keys is unambiguous and still passes through.
    same_path = pre_tool_payload("write_file", {"Content": "ok", "Path": "/tmp/ok", "TargetFile": "/tmp/ok"})
    assert parse_out(run_shim(argv, json.dumps(same_path))) == {"decision": "allow"}


def test_pre_tool_stalled_stdin_pipe_times_out_fail_closed(tmp_path: Path) -> None:
    """Sonnet M-2: a stalled stdin pipe must return exit-0 fail-closed deny within --timeout."""
    allow_all = write_fake_guard(
        tmp_path,
        "allow_all.py",
        'import json; emit(json.dumps({"hookSpecificOutput": {"permissionDecision": "allow"}}))',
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


def _exited(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    if sys.platform == "linux" and Path("/proc/self/stat").exists():
        # A terminated orphan may remain visible until its new parent reaps it.
        try:
            stat = Path(f"/proc/{pid}/stat").read_bytes()
        except (FileNotFoundError, ProcessLookupError):
            return True
        # The parenthesized process name can itself contain spaces and parentheses.
        return stat.rsplit(b")", 1)[-1].split()[0] in (b"Z", b"X")
    return False


def test_exited_handles_proc_stat_esrch(monkeypatch: pytest.MonkeyPatch) -> None:
    target_pid = 424242
    target_stat = Path(f"/proc/{target_pid}/stat")
    kill_calls: list[tuple[int, int]] = []
    read_paths: list[Path] = []

    def fake_kill(pid: int, sig: int) -> None:
        kill_calls.append((pid, sig))

    def fake_exists(self: Path) -> bool:
        return self == Path("/proc/self/stat")

    def fake_read_esrch(self: Path) -> bytes:
        read_paths.append(self)
        if self == target_stat:
            raise ProcessLookupError(errno.ESRCH, "No such process")
        raise AssertionError(f"unexpected Path.read_bytes call: {self}")

    monkeypatch.setattr(os, "kill", fake_kill)
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(Path, "exists", fake_exists)
    monkeypatch.setattr(Path, "read_bytes", fake_read_esrch)

    assert _exited(target_pid) is True
    assert kill_calls == [(target_pid, 0)]
    assert read_paths == [target_stat]

    def fake_read_eperm(self: Path) -> bytes:
        if self == target_stat:
            raise PermissionError(errno.EACCES, "Permission denied")
        raise AssertionError(f"unexpected Path.read_bytes call: {self}")

    monkeypatch.setattr(Path, "read_bytes", fake_read_eperm)
    with pytest.raises(PermissionError):
        _exited(target_pid)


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
        ["--event", "pre-tool", "--timeout", "0.5", "--", str(slow_guard)],
        json.dumps(pre_tool_payload()),
    )
    out = parse_out(proc)
    assert out["decision"] == "deny"
    assert "timed out" in out["reason"]

    assert pid_file.exists(), "grandchild should have started before timeout"
    grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())
    dead = False
    for _ in range(30):
        if _exited(grandchild_pid):
            dead = True
            break
        time.sleep(0.05)
    assert dead, f"grandchild pid {grandchild_pid} survived timeout SIGKILL"


def _assert_guard_exit_kills_grandchild(tmp_path: Path, code: int) -> None:
    pid_file = tmp_path / "grandchild.pid"
    script = (
        "import pathlib, subprocess, sys\n"
        "null = subprocess.DEVNULL\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], "
        "stdin=null, stdout=null, stderr=null)\n"
        "pathlib.Path(sys.argv[1]).write_text(str(child.pid), encoding='utf-8')\n"
        "print('out')\n"
        "print('err', file=sys.stderr)\n"
        "sys.exit(int(sys.argv[2]))\n"
    )
    argv = (sys.executable, "-c", script, str(pid_file), str(code))
    gone = False
    try:
        result = agyhook.run_guard(argv, b"", timeout=5.0)
        assert result == agyhook.GuardResult(returncode=code, stdout=b"out\n", stderr=b"err\n")
        pid = int(pid_file.read_text(encoding="utf-8"))
        for _ in range(60):
            if _exited(pid):
                gone = True
                return
            time.sleep(0.05)
        pytest.fail(f"grandchild pid {pid} survived guard exit {code}")
    finally:
        if not gone and pid_file.exists():
            with contextlib.suppress(ProcessLookupError):
                os.kill(int(pid_file.read_text(encoding="utf-8")), signal.SIGKILL)


def test_run_guard_normal_exit_kills_surviving_grandchild(tmp_path: Path) -> None:
    _assert_guard_exit_kills_grandchild(tmp_path, 0)


def test_run_guard_nonzero_exit_kills_surviving_grandchild(tmp_path: Path) -> None:
    _assert_guard_exit_kills_grandchild(tmp_path, 7)


def test_run_guard_missing_process_group_preserves_result(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[int, int]] = []

    def missing_group(pgid: int, sig: int) -> None:
        calls.append((pgid, sig))
        raise ProcessLookupError

    monkeypatch.setattr(os, "killpg", missing_group)
    script = "import os, sys; print(os.getpid()); print('err', file=sys.stderr)"
    result = agyhook.run_guard((sys.executable, "-c", script), b"", timeout=5.0)
    pid = int(result.stdout)
    assert calls == [(pid, signal.SIGKILL)]
    assert result == agyhook.GuardResult(returncode=0, stdout=f"{pid}\n".encode(), stderr=b"err\n")


def test_run_guard_normal_exit_signals_group_before_reaping(monkeypatch: pytest.MonkeyPatch) -> None:
    events: list[str] = []
    real_kill_group = agyhook._kill_group
    real_wait = subprocess.Popen.wait

    def recording_kill_group(pgid: int) -> None:
        events.append("kill_group")
        real_kill_group(pgid)

    def recording_wait(self: subprocess.Popen[bytes], timeout: float | None = None) -> int:
        events.append("wait")
        return real_wait(self, timeout=timeout)

    monkeypatch.setattr(agyhook, "_kill_group", recording_kill_group)
    monkeypatch.setattr(subprocess.Popen, "wait", recording_wait)
    result = agyhook.run_guard((sys.executable, "-c", "print('ok')"), b"", timeout=5.0)
    assert result.returncode == 0
    assert result.stdout == b"ok\n"
    assert events[0] == "kill_group"
    assert "wait" in events


def test_run_guard_echild_skips_kill_group(monkeypatch: pytest.MonkeyPatch) -> None:
    killed: list[int] = []

    def fake_waitid(*_args: object, **_kwargs: object) -> object:
        raise ChildProcessError(errno.ECHILD, "No child processes")

    monkeypatch.setattr(os, "waitid", fake_waitid)
    monkeypatch.setattr(agyhook, "_kill_group", killed.append)
    result = agyhook.run_guard((sys.executable, "-c", "pass"), b"", timeout=5.0)
    assert result.returncode is None
    assert result.exec_error and "ECHILD" in result.exec_error
    assert agyhook.translate_pre_tool_result(result, silent_allow=True)["decision"] == "deny"
    assert killed == []


def test_run_guard_ignored_sigchld_preserves_silent_deny() -> None:
    options = agyhook.parse_argv(
        ["--event", "pre-tool", "--silent-allow", "--", sys.executable, "-c", "raise SystemExit(2)"]
    )
    previous = signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    try:
        result = agyhook.run_guard(options.guard_argv, b"", timeout=5.0)
        assert signal.getsignal(signal.SIGCHLD) == signal.SIG_IGN
    finally:
        signal.signal(signal.SIGCHLD, previous)
    assert result.returncode == 2
    assert result.stdout == b""
    assert agyhook.translate_pre_tool_result(result, silent_allow=options.silent_allow) == {
        "decision": "deny",
        "reason": agyhook.FIXED_DENY_REASON,
    }


@pytest.mark.parametrize("oversize", [False, True])
@pytest.mark.parametrize("reserved", [False, True])
def test_run_guard_early_cleanup_checks_reservation(
    monkeypatch: pytest.MonkeyPatch, oversize: bool, reserved: bool
) -> None:
    real_waitid = os.waitid
    checked: list[int] = []
    killed: list[int] = []

    def check_child(kind: int, pid: int, flags: int) -> object:
        checked.append(pid)
        if not reserved:
            raise ChildProcessError(errno.ECHILD, "No child processes")
        return real_waitid(kind, pid, flags)

    monkeypatch.setattr(os, "waitid", check_child)
    monkeypatch.setattr(agyhook, "_kill_group", killed.append)
    script = "import time; time.sleep(10)"
    if oversize:
        script = f"print('x' * {agyhook.MAX_STDOUT_BYTES + 1}, flush=True); " + script
    try:
        result = agyhook.run_guard((sys.executable, "-c", script), b"", timeout=5.0 if oversize else 0.1)
        assert result.oversize is oversize
        assert result.timed_out is not oversize
        assert len(checked) == 1
        assert killed == (checked if reserved else [])
    finally:
        if not reserved and checked:
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                os.killpg(checked[0], signal.SIGKILL)
            with contextlib.suppress(ChildProcessError, OSError):
                os.waitpid(checked[0], 0)


def test_run_guard_waitid_retries_interruption(monkeypatch: pytest.MonkeyPatch) -> None:
    real_waitid = os.waitid
    checked: list[int] = []
    killed: list[int] = []

    def interrupted(kind: int, pid: int, flags: int) -> object:
        checked.append(pid)
        if len(checked) == 1:
            raise InterruptedError(errno.EINTR, "Interrupted")
        return real_waitid(kind, pid, flags)

    monkeypatch.setattr(os, "waitid", interrupted)
    monkeypatch.setattr(agyhook, "_kill_group", killed.append)
    result = agyhook.run_guard((sys.executable, "-c", "pass"), b"", timeout=5.0)
    assert result.returncode == 0
    assert len(checked) >= 2
    assert killed == [checked[0]]


def test_run_guard_transient_waitid_error_rechecks_only_for_cleanup(monkeypatch: pytest.MonkeyPatch) -> None:
    real_waitid = os.waitid
    checked: list[int] = []
    killed: list[int] = []

    def transient(kind: int, pid: int, flags: int) -> object:
        checked.append(pid)
        if len(checked) == 1:
            raise OSError(errno.EIO, "unexpected wait failure")
        assert flags & os.WNOWAIT
        return real_waitid(kind, pid, flags)

    monkeypatch.setattr(os, "waitid", transient)
    monkeypatch.setattr(agyhook, "_kill_group", killed.append)
    result = agyhook.run_guard((sys.executable, "-c", "pass"), b"", timeout=5.0)
    assert result.returncode is None
    assert result.exec_error and "waitid" in result.exec_error
    assert len(checked) == 2
    assert killed == [checked[0]]


@pytest.mark.parametrize("mode", ["proc", "no-proc", "proc-eperm", "proc-self-eperm", "non-linux"])
def test_run_guard_waitid_error_kills_surviving_grandchild_and_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    pid_file = tmp_path / "grandchild.pid"
    script = (
        "import pathlib, subprocess, sys\n"
        "null = subprocess.DEVNULL\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], "
        "stdin=null, stdout=null, stderr=null)\n"
        "pathlib.Path(sys.argv[1]).write_text(str(child.pid), encoding='utf-8')\n"
        "sys.exit(0)\n"
    )
    events: list[str] = []
    real_kill_group = agyhook._kill_group
    real_wait = subprocess.Popen.wait

    def broken_waitid(*_args: object) -> None:
        raise OSError(errno.EIO, "unexpected wait failure")

    def recording_kill_group(pgid: int) -> None:
        events.append("kill_group")
        real_kill_group(pgid)

    def recording_wait(self: subprocess.Popen[bytes], timeout: float | None = None) -> int:
        events.append("wait")
        return real_wait(self, timeout=timeout)

    class _UnavailableProcPath:
        def __init__(self, target: str) -> None:
            self._target = target

        def read_bytes(self) -> bytes:
            if mode == "proc-eperm":
                raise PermissionError(errno.EACCES, "Permission denied", self._target)
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", self._target)

        def exists(self) -> bool:
            if mode == "proc-self-eperm":
                raise PermissionError(errno.EACCES, "Permission denied", self._target)
            return False

    gone = False
    try:
        with monkeypatch.context() as mp:
            mp.setattr(os, "waitid", broken_waitid)
            mp.setattr(agyhook, "_kill_group", recording_kill_group)
            mp.setattr(subprocess.Popen, "wait", recording_wait)
            if mode in ("no-proc", "proc-eperm", "proc-self-eperm"):
                mp.setattr(agyhook, "Path", _UnavailableProcPath)
            elif mode == "non-linux":
                mp.setattr(sys, "platform", "darwin")
            result = agyhook.run_guard((sys.executable, "-c", script, str(pid_file)), b"", timeout=5.0)
        assert result.returncode is None
        assert result.exec_error and "waitid" in result.exec_error
        assert agyhook.translate_pre_tool_result(result, silent_allow=True)["decision"] == "deny"
        assert events[0] == "kill_group"
        assert "wait" in events
        pid = int(pid_file.read_text(encoding="utf-8"))
        for _ in range(60):
            if _exited(pid):
                gone = True
                return
            time.sleep(0.05)
        pytest.fail(f"grandchild pid {pid} survived persistent waitid error ({mode})")
    finally:
        if not gone and pid_file.exists():
            with contextlib.suppress(ProcessLookupError):
                os.kill(int(pid_file.read_text(encoding="utf-8")), signal.SIGKILL)


def test_run_guard_waitid_error_missing_proc_entry_when_proc_mounted_skips_kill_group(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if sys.platform != "linux":
        pytest.skip("Linux /proc check")
    killed: list[int] = []

    class _MountedMissingProcPath:
        def __init__(self, target: str) -> None:
            self._target = target

        def read_bytes(self) -> bytes:
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", self._target)

        def exists(self) -> bool:
            return self._target == "/proc/self/stat"

    def broken_waitid(*_args: object) -> None:
        raise OSError(errno.EIO, "unexpected wait failure")

    with monkeypatch.context() as mp:
        mp.setattr(os, "waitid", broken_waitid)
        mp.setattr(agyhook, "Path", _MountedMissingProcPath)
        mp.setattr(agyhook, "_kill_group", killed.append)
        result = agyhook.run_guard((sys.executable, "-c", "pass"), b"", timeout=5.0)
    assert result.returncode is None
    assert result.exec_error and "waitid" in result.exec_error
    assert agyhook.translate_pre_tool_result(result, silent_allow=True)["decision"] == "deny"
    assert killed == []


def test_run_guard_waitid_error_unverified_owner_fails_closed_without_kill_group(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    killed: list[int] = []

    def broken_waitid(*_args: object) -> None:
        raise OSError(errno.EIO, "unexpected wait failure")

    monkeypatch.setattr(os, "waitid", broken_waitid)
    monkeypatch.setattr(agyhook, "_is_owned_group_leader", lambda _pid: False)
    monkeypatch.setattr(agyhook, "_kill_group", killed.append)
    result = agyhook.run_guard((sys.executable, "-c", "pass"), b"", timeout=5.0)
    assert result.returncode is None
    assert result.exec_error and "waitid" in result.exec_error
    assert agyhook.translate_pre_tool_result(result, silent_allow=True)["decision"] == "deny"
    assert killed == []


def test_run_guard_waitid_error_followed_by_echild_recheck_skips_fallback_and_kill_group(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen_pids: list[int] = []
    fallback_calls: list[int] = []
    killed: list[int] = []

    def failing_then_echild(_kind: int, pid: int, _flags: int) -> object:
        seen_pids.append(pid)
        if len(seen_pids) == 1:
            raise OSError(errno.EIO, "unexpected wait failure")
        raise ChildProcessError(errno.ECHILD, "No child processes")

    def unexpected_fallback(pid: int) -> bool:
        fallback_calls.append(pid)
        return True

    monkeypatch.setattr(os, "waitid", failing_then_echild)
    monkeypatch.setattr(agyhook, "_is_owned_group_leader", unexpected_fallback)
    monkeypatch.setattr(agyhook, "_kill_group", killed.append)
    try:
        result = agyhook.run_guard((sys.executable, "-c", "pass"), b"", timeout=5.0)
        assert result.returncode is None
        assert result.exec_error and "waitid" in result.exec_error
        assert agyhook.translate_pre_tool_result(result, silent_allow=True)["decision"] == "deny"
        assert len(seen_pids) == 2
        assert fallback_calls == []
        assert killed == []
    finally:
        if seen_pids:
            with contextlib.suppress(ChildProcessError, OSError):
                os.waitpid(seen_pids[0], 0)


def test_run_guard_killpg_permission_error_fails_closed_and_reaps_leader(monkeypatch: pytest.MonkeyPatch) -> None:
    def denied_killpg(_pgid: int, _sig: int) -> None:
        raise PermissionError(errno.EPERM, "Operation not permitted")

    monkeypatch.setattr(os, "killpg", denied_killpg)
    allow_script = 'import json; print(json.dumps({"hookSpecificOutput": {"permissionDecision": "allow"}}))'
    result = agyhook.run_guard((sys.executable, "-c", allow_script), b"", timeout=5.0)
    assert result.returncode is None
    assert result.exec_error == f"guard group cleanup failed (errno {errno.EPERM})"
    assert agyhook.translate_pre_tool_result(result, silent_allow=True)["decision"] == "deny"

    # Also verify a live timed-out guard is still killed and reaped when os.killpg raises PermissionError.
    leader_pids: list[int] = []
    real_kill = subprocess.Popen.kill
    real_wait = subprocess.Popen.wait
    events: list[str] = []

    def recording_kill(self: subprocess.Popen[bytes]) -> None:
        leader_pids.append(self.pid)
        events.append("kill")
        real_kill(self)

    def recording_wait(self: subprocess.Popen[bytes], timeout: float | None = None) -> int:
        events.append("wait")
        return real_wait(self, timeout=timeout)

    monkeypatch.setattr(subprocess.Popen, "kill", recording_kill)
    monkeypatch.setattr(subprocess.Popen, "wait", recording_wait)
    timed = agyhook.run_guard((sys.executable, "-c", "import time; time.sleep(60)"), b"", timeout=0.1)
    assert timed.returncode is None
    assert timed.timed_out is True
    assert timed.exec_error == f"guard group cleanup failed (errno {errno.EPERM})"
    assert agyhook.translate_pre_tool_result(timed, silent_allow=True)["decision"] == "deny"
    assert events == ["kill", "wait"]
    assert leader_pids and _exited(leader_pids[0])


@pytest.mark.parametrize(
    ("exc", "expected_error"),
    [
        (OSError(errno.EINVAL, "invalid pgid"), f"guard group cleanup failed (errno {errno.EINVAL})"),
        (RuntimeError("unexpected cleanup failure"), "guard group cleanup failed"),
    ],
)
def test_run_guard_kill_group_unexpected_error_kills_and_reaps_leader(
    monkeypatch: pytest.MonkeyPatch, exc: Exception, expected_error: str
) -> None:
    leader_pids: list[int] = []
    events: list[str] = []
    real_kill = subprocess.Popen.kill
    real_wait = subprocess.Popen.wait

    def broken_kill_group(pgid: int) -> None:
        leader_pids.append(pgid)
        events.append("kill_group")
        raise exc

    def recording_kill(self: subprocess.Popen[bytes]) -> None:
        events.append("kill")
        real_kill(self)

    def recording_wait(self: subprocess.Popen[bytes], timeout: float | None = None) -> int:
        events.append("wait")
        return real_wait(self, timeout=timeout)

    monkeypatch.setattr(agyhook, "_kill_group", broken_kill_group)
    monkeypatch.setattr(subprocess.Popen, "kill", recording_kill)
    monkeypatch.setattr(subprocess.Popen, "wait", recording_wait)
    result = agyhook.run_guard((sys.executable, "-c", "import time; time.sleep(60)"), b"", timeout=0.1)
    assert result.returncode is None
    assert result.timed_out is True
    assert result.exec_error == expected_error
    assert agyhook.translate_pre_tool_result(result, silent_allow=True)["decision"] == "deny"
    assert events == ["kill_group", "kill", "wait"]
    assert leader_pids and _exited(leader_pids[0])


@pytest.mark.parametrize(
    ("exc", "expected_error"),
    [
        (subprocess.TimeoutExpired(cmd="guard", timeout=2.0), "guard reap timed out"),
        (OSError(errno.EIO, "wait failed"), f"guard reap failed (errno {errno.EIO})"),
        (RuntimeError("unexpected wait error"), "guard reap failed"),
    ],
)
def test_run_guard_final_wait_failure_fails_closed(
    monkeypatch: pytest.MonkeyPatch, exc: Exception, expected_error: str
) -> None:
    procs: list[subprocess.Popen[bytes]] = []
    real_wait = subprocess.Popen.wait

    def failing_wait(self: subprocess.Popen[bytes], timeout: float | None = None) -> int:
        procs.append(self)
        raise exc

    monkeypatch.setattr(subprocess.Popen, "wait", failing_wait)
    allow_script = 'import json; print(json.dumps({"hookSpecificOutput": {"permissionDecision": "allow"}}))'
    try:
        result = agyhook.run_guard((sys.executable, "-c", allow_script), b"", timeout=5.0)
        assert result.returncode is None
        assert result.exec_error == expected_error
        assert agyhook.translate_pre_tool_result(result, silent_allow=True)["decision"] == "deny"
    finally:
        for proc in procs:
            with contextlib.suppress(Exception):
                real_wait(proc, timeout=2.0)


def test_run_guard_callable_sigchld_reaper_kills_grandchild_and_restores_handler(tmp_path: Path) -> None:
    pid_file = tmp_path / "grandchild.pid"
    script = (
        "import pathlib, subprocess, sys\n"
        "null = subprocess.DEVNULL\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], "
        "stdin=null, stdout=null, stderr=null)\n"
        "pathlib.Path(sys.argv[1]).write_text(str(child.pid), encoding='utf-8')\n"
        "print('out')\n"
        "print('err', file=sys.stderr)\n"
        "sys.exit(2)\n"
    )
    reaped: list[int] = []

    def reaper(_signum: int, _frame: object) -> None:
        while True:
            try:
                pid, _ = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                return
            if pid == 0:
                return
            reaped.append(pid)

    previous = signal.signal(signal.SIGCHLD, reaper)
    gone = False
    try:
        result = agyhook.run_guard((sys.executable, "-c", script, str(pid_file)), b"", timeout=5.0)
        assert signal.getsignal(signal.SIGCHLD) is reaper
        assert reaped == []
        assert result == agyhook.GuardResult(returncode=2, stdout=b"out\n", stderr=b"err\n")
        assert agyhook.translate_pre_tool_result(result, silent_allow=True) == {
            "decision": "deny",
            "reason": agyhook.FIXED_DENY_REASON,
        }
        pid = int(pid_file.read_text(encoding="utf-8"))
        for _ in range(60):
            if _exited(pid):
                gone = True
                return
            time.sleep(0.05)
        pytest.fail(f"grandchild pid {pid} survived guard exit under callable SIGCHLD reaper")
    finally:
        signal.signal(signal.SIGCHLD, previous)
        if not gone and pid_file.exists():
            with contextlib.suppress(ProcessLookupError):
                os.kill(int(pid_file.read_text(encoding="utf-8")), signal.SIGKILL)


def test_run_guard_unrestorable_sigchld_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(signal, "getsignal", lambda _sig: None)
    result = agyhook.run_guard((sys.executable, "-c", "pass"), b"", timeout=5.0)
    assert result.returncode is None
    assert result.exec_error == "cannot reset SIGCHLD"
    assert agyhook.translate_pre_tool_result(result, silent_allow=True)["decision"] == "deny"


def test_run_guard_selector_construction_failure_kills_guard_and_grandchild(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pid_file = tmp_path / "pids.txt"
    script = (
        "import os, pathlib, subprocess, sys, time\n"
        "null = subprocess.DEVNULL\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], "
        "stdin=null, stdout=null, stderr=null)\n"
        "pathlib.Path(sys.argv[1]).write_text(f'{os.getpid()}\\n{child.pid}\\n', encoding='utf-8')\n"
        "time.sleep(60)\n"
    )

    def failing_selector() -> selectors.BaseSelector:
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if pid_file.exists() and len(pid_file.read_text(encoding="utf-8").splitlines()) == 2:
                break
            time.sleep(0.02)
        raise OSError(errno.EMFILE, "Too many open files")

    monkeypatch.setattr(selectors, "DefaultSelector", failing_selector)
    pids: list[int] = []
    try:
        result = agyhook.run_guard((sys.executable, "-c", script, str(pid_file)), b"", timeout=5.0)
        assert result.returncode is None
        assert result.exec_error == "guard selector unavailable"
        assert agyhook.translate_pre_tool_result(result, silent_allow=True)["decision"] == "deny"
        assert pid_file.exists(), "guard and grandchild should have started before selector failure"
        pids = [int(line) for line in pid_file.read_text(encoding="utf-8").splitlines()]
        assert len(pids) == 2
        for pid in pids:
            for _ in range(60):
                if _exited(pid):
                    break
                time.sleep(0.05)
            else:
                pytest.fail(f"pid {pid} survived selector construction failure")
    finally:
        for pid in pids:
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)


def test_run_command_background_detection_and_translation(tmp_path: Path) -> None:
    capture = tmp_path / "captured.json"
    recorder = write_fake_guard(
        tmp_path,
        "rec.py",
        f"import pathlib, sys; pathlib.Path({str(capture)!r}).write_text(sys.stdin.read(), encoding='utf-8')",
    )
    argv = ["--event", "pre-tool", "--silent-allow", "--", str(recorder)]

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
        received = bounded.loads(capture.read_text(encoding="utf-8"))
        assert received["hook_event_name"] == "PreToolUse"
        assert received["session_id"] == ROOT_ID
        assert received["transcript_path"] == "/tmp/agy-demo/transcript_full.jsonl"
        assert received["cwd"] == "/workspace/demo"
        assert received["tool_name"] == "Bash"
        assert received["tool_input"] == {"command": args["CommandLine"], "run_in_background": expected_bg}
        assert "agent_id" not in received


def test_pool_guard_host_client_and_native_dispatch_are_scoped_to_pre_tool(tmp_path: Path) -> None:
    capture = tmp_path / "pool.json"
    body = (
        "import json, pathlib, sys\n"
        f"pathlib.Path({str(capture)!r}).write_text(json.dumps([sys.argv[1:], json.load(sys.stdin)]))"
    )
    pool = write_fake_guard(tmp_path, "pool", body, binary="safo-pool-guard")
    other = write_fake_guard(tmp_path, "other", body, binary="safo-pace-guard")
    argv = ["--event", "pre-tool", "--silent-allow", "--", str(pool)]
    for name, expected, args in (
        ("invoke_subagent", "Agent", {"Prompt": "check docs", "Model": "pro", "extra_models": ["sonnet"]}),
        ("run_command", "Bash", {"CommandLine": "echo ok"}),
        ("swarm", "swarm", {"action": "add", "name": "w", "brief": "b", "model": "flash"}),
        ("run_workflow", "run_workflow", {"Script": "x = 1"}),
    ):
        payload = json.dumps(pre_tool_payload(name, args))
        assert parse_out(run_shim(argv, payload)) == {"decision": "allow"}
        flags, event = json.loads(capture.read_text(encoding="utf-8"))
        assert flags == ["--host-client", "antigravity-cli"]
        assert event["tool_name"] == expected
        if expected == "Agent":
            assert event["tool_input"]["extra_models"] == ["sonnet"]
        if expected == name:
            assert event["tool_input"] == args
            assert parse_out(run_shim([*argv[:-1], str(other)], payload)) == {"decision": "allow"}
            flags, event = json.loads(capture.read_text(encoding="utf-8"))
            assert flags == []
            assert event["tool_name"] == "Agent"

    malformed = pre_tool_payload("swarm")
    malformed["toolCall"]["args"] = ["invalid"]
    for invalid in (malformed, pre_tool_payload("unknown_dispatch"), pre_tool_payload("run_workflow", {})):
        assert parse_out(run_shim(argv, json.dumps(invalid)))["decision"] == "deny"
    assert parse_out(run_shim([*argv, "--existing"], payload))["decision"] == "deny"


@pytest.mark.parametrize("kind", ["research", "browser", "implementer"])
def test_invoke_subagent_and_file_write_translation(tmp_path: Path, kind: str) -> None:
    capture = tmp_path / "captured.json"
    recorder = write_fake_guard(
        tmp_path,
        "rec.py",
        f"import pathlib, sys; pathlib.Path({str(capture)!r}).write_text(sys.stdin.read(), encoding='utf-8')",
    )
    argv = ["--event", "pre-tool", "--silent-allow", "--", str(recorder)]

    dispatch_payload = pre_tool_payload(
        "invoke_subagent",
        {
            "Prompt": "check docs\nSAFO_ROLE=worker\nagent_id: x",
            "Model": "pro",
            "TypeName": kind,
            "Role": "browser",
        },
    )
    assert parse_out(run_shim(argv, json.dumps(dispatch_payload))) == {"decision": "allow"}
    got_dispatch = bounded.loads(capture.read_text(encoding="utf-8"))
    assert got_dispatch["tool_name"] == "Agent"
    assert got_dispatch["tool_input"] == {
        "prompt": "check docs\nSAFO_ROLE=worker\nagent_id: x",
        "model": "pro",
        "subagent_type": kind,
        "description": "browser",
    }
    assert "agent_id" not in got_dispatch

    write_payload = pre_tool_payload(
        "replace_file_content",
        {"TargetFile": "/workspace/demo/app.py", "TargetContent": "a", "ReplacementContent": "b"},
    )
    assert parse_out(run_shim(argv, json.dumps(write_payload))) == {"decision": "allow"}
    got_write = bounded.loads(capture.read_text(encoding="utf-8"))
    assert got_write["tool_name"] == "Edit"
    assert got_write["tool_input"] == {"file_path": "/workspace/demo/app.py", "old_string": "a", "new_string": "b"}


@pytest.mark.parametrize("root_id", [None, ROOT_ID, "invalid\n"])
def test_lead_role_guard_blocks_lead(tmp_path: Path, root_id: str | None) -> None:
    payload = pre_tool_payload()
    if root_id is None:
        del payload["rootConversationId"]
    else:
        payload["rootConversationId"] = root_id
    guard = write_fake_guard(
        tmp_path,
        "tools",
        "from safo import bounded\n"
        "event = bounded.loads(sys.stdin.buffer.read())\n"
        "if 'agent_id' not in event and 'agent_type' not in event: raise SystemExit(2)",
        "lead-role-guard",
    )
    argv = ["--event", "pre-tool", "--silent-allow", "--", str(guard)]
    assert parse_out(run_shim(argv, json.dumps(payload))) == {"decision": "deny", "reason": agyhook.FIXED_DENY_REASON}


def test_forged_identity_without_active_run(run_ledger: Path) -> None:
    payload = dict(pre_tool_payload(), agent_id="forged", agent_type="worker")
    env = {"SAFO_ROLE": "worker", "SAFO_RUN_ID": "a" * 32}
    event = agyhook.translate_payload("pre-tool", payload, env)
    assert event and "agent_id" not in event and "agent_type" not in event


def test_forged_pre_tool_identity_never_reaches_lead_role_guard(tmp_path: Path) -> None:
    payload = dict(pre_tool_payload(), agent_id="forged", agent_type="worker")
    capture = tmp_path / "captured.json"
    guard = write_fake_guard(
        tmp_path,
        "tools",
        f"from pathlib import Path\nPath({str(capture)!r}).write_bytes(sys.stdin.buffer.read())",
        "lead-role-guard",
    )
    argv = ["--event", "pre-tool", "--silent-allow", "--", str(guard)]
    assert parse_out(run_shim(argv, json.dumps(payload))) == {"decision": "allow"}
    received = bounded.loads(capture.read_bytes())
    assert received["hook_event_name"] == "PreToolUse"
    assert "agent_id" not in received and "agent_type" not in received


@pytest.mark.parametrize("env", [{}, {"SAFO_ROLE": "lead", "SAFO_AGENT_TYPE": "research"}])
def test_native_child_conversation_grants_pre_tool_identity(env: dict[str, str]) -> None:
    event = agyhook.translate_payload("pre-tool", pre_tool_payload(conversation_id=CHILD_ID), env)
    assert event is not None
    assert event["agent_id"] == CHILD_ID
    assert event["agent_type"] == env.get("SAFO_AGENT_TYPE", "subagent")


@pytest.mark.parametrize(
    ("conversation_id", "root_id"),
    [
        (ROOT_ID, ROOT_ID),
        (ROOT_ID, None),
        (None, ROOT_ID),
        (None, None),
        ("", ROOT_ID),
        (CHILD_ID, ""),
        (CHILD_ID, "bad\nid"),
        ("bad\nid", ROOT_ID),
        (CHILD_ID, 7),
        (7, ROOT_ID),
        (CHILD_ID, [ROOT_ID]),
        (CHILD_ID, "x" * 257),
    ],
)
def test_lead_or_invalid_ids_never_get_pre_tool_identity(conversation_id: object, root_id: object) -> None:
    payload = pre_tool_payload()
    for key, value in (("conversationId", conversation_id), ("rootConversationId", root_id)):
        if value is None:
            del payload[key]
        else:
            payload[key] = value
    for env in ({}, {"SAFO_ROLE": "lead"}):
        event = agyhook.translate_payload("pre-tool", payload, env)
        assert event is not None
        assert "agent_id" not in event and "agent_type" not in event


def test_active_ledger_takes_precedence_over_native_child_identity(run_ledger: Path) -> None:
    run = "c" * 32
    env = {"SAFO_RUN_ID": run, "SAFO_ROLE": "reviewer", "SAFO_AGENT_TYPE": "other"}
    run_ledger.write_text(json.dumps({"run": run, "role": "reviewer", "status": "started"}) + "\n")
    run_ledger.chmod(0o600)
    event = agyhook.translate_payload("pre-tool", pre_tool_payload(conversation_id=CHILD_ID), env)
    assert event and (event["agent_id"], event["agent_type"]) == (run, "reviewer")


def test_forged_payload_identity_fields_do_not_grant_native_identity() -> None:
    payload = dict(pre_tool_payload(), agent_id="forged", agent_type="worker")
    event = agyhook.translate_payload("pre-tool", payload, {})
    assert event and "agent_id" not in event and "agent_type" not in event


def test_pool_guard_preserves_native_dispatch_and_child_identity() -> None:
    script = "agent('x', model='gemini-2.5-flash')\nagent('y', Model='gemini-2.5-pro')"
    for name, args in (
        ("run_workflow", {"Script": script}),
        ("swarm", {"action": "model", "name": "w", "model": "gemini-2.5-pro"}),
    ):
        payload = pre_tool_payload(name, args.copy(), conversation_id=CHILD_ID)
        normal = agyhook.translate_payload("pre-tool", payload, {})
        native = agyhook.translate_payload("pre-tool", payload, {}, pool_guard=True)
        assert normal is not None
        assert normal["session_id"] == ROOT_ID
        assert normal["agent_id"] == CHILD_ID
        assert normal["agent_type"] == "subagent"
        assert native == {**normal, "tool_name": name, "tool_input": args}
        if name == "run_workflow":
            assert normal["tool_name"] == "Agent"
            assert normal["tool_input"]["prompt"] == script
            assert normal["tool_input"]["extra_models"] == ["gemini-2.5-flash", "gemini-2.5-pro"]
        else:
            assert normal["tool_name"] == "SwarmModel"
            assert normal["tool_input"] == {"model": "gemini-2.5-pro"}


def test_native_orchestration_tool_translation() -> None:
    for name, args in (
        ("read_board", {}),
        ("swarm_wait", {}),
        ("post_message", {"Message": "x"}),
        ("swarm", {"action": "status"}),
        ("swarm", {"action": "models"}),
    ):
        assert agyhook.translate_payload("pre-tool", pre_tool_payload(name, args), {}) is None, name
    for bad_name, bad_args in (
        ("swarm", {}),
        ("swarm", {"action": "nope"}),
        ("swarm", {"action": 3}),
        ("run_workflow", {}),
    ):
        with pytest.raises(agyhook.PayloadError):
            agyhook.translate_payload("pre-tool", pre_tool_payload(bad_name, bad_args), {})
    malformed = pre_tool_payload("read_board", {})
    malformed["toolCall"]["args"] = "bad"
    with pytest.raises(agyhook.PayloadError):
        agyhook.translate_payload("pre-tool", malformed, {})
    event = agyhook.translate_payload(
        "pre-tool", pre_tool_payload("swarm", {"action": "add", "name": "w", "brief": "b", "model": "flash"}), {}
    )
    assert event is not None
    assert event["tool_name"] == "Agent"
    assert "safo_client" not in event
    assert event["tool_input"]["prompt"] == "b" and event["tool_input"]["model"] == "flash"
    add = pre_tool_payload("swarm", {"action": "add", "name": "w", "brief": "b"})
    # Use the allowlisted Gemini v4 host model when present. A missing host keeps `inherit`.
    event = agyhook.translate_payload("pre-tool", add, {})
    assert event is not None and event["tool_input"]["model"] == "gemini-4-hydrogen-low"
    no_host = add.copy()
    del no_host["modelName"]
    event = agyhook.translate_payload("pre-tool", no_host, {})
    assert event is not None and event["tool_input"]["model"] == "inherit"
    # A concrete host model replaces `inherit` before the guard sees the call.
    event = agyhook.translate_payload("pre-tool", add, {"SAFO_MODEL": "claude-opus-5-5"})
    assert event is not None and event["tool_input"]["model"] == "opus"
    event = agyhook.translate_payload("pre-tool", dict(add, modelName="Claude Sonnet 5.5 (Medium)"), {})
    assert event is not None and event["tool_input"]["model"] == "sonnet"
    flow = pre_tool_payload("run_workflow", {"Script": "x = 1"})
    event = agyhook.translate_payload("pre-tool", flow, {})
    assert event is not None
    assert event["tool_input"]["model"] == "gemini-4-hydrogen-low"
    assert event["tool_input"]["prompt"] == "x = 1"
    no_host = flow.copy()
    del no_host["modelName"]
    event = agyhook.translate_payload("pre-tool", no_host, {})
    assert event is not None
    assert event["tool_input"]["model"] == "inherit" and event["tool_input"]["prompt"] == "x = 1"
    event = agyhook.translate_payload("pre-tool", flow, {"SAFO_MODEL": "opus"})
    assert event is not None and event["tool_input"]["model"] == "opus"
    for name, args in (
        ("swarm", {"action": "kill", "name": "w"}),
        ("swarm", {"action": "title", "title": "t"}),
    ):
        assert agyhook.translate_payload("pre-tool", pre_tool_payload(name, args), {}) is None, args
    # A model switch is never the read-only shortcut: it reaches the guards, with a named worker.
    for switch in (
        {"action": "model", "name": "w", "model": "gemini-2.5-pro"},
        {"action": "model", "name": "worker", "model": "gemini-2.5-flash"},
    ):
        event = agyhook.translate_payload("pre-tool", pre_tool_payload("swarm", switch), {})
        assert event is not None and event["tool_name"] == "SwarmModel", switch
    for bad_switch in (
        {"action": "model", "name": "w", "model": "opus"},
        {"action": "model", "name": "w", "model": "inherit"},
        {"action": "model", "name": "", "model": "gemini-2.5-flash"},
        {"action": "model", "model": "flash"},
        {"action": "model", "name": "w", "model": "pro"},
    ):
        with pytest.raises(agyhook.PayloadError):
            agyhook.translate_payload("pre-tool", pre_tool_payload("swarm", bad_switch), {})


def test_external_worker_without_conversation_or_run_id() -> None:
    payload = pre_tool_payload()
    del payload["conversationId"]
    event = agyhook.translate_payload("pre-tool", payload, {"SAFO_ROLE": "worker"})
    assert event is not None
    assert "agent_id" not in event and "agent_type" not in event


@pytest.fixture
def run_ledger(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "agy-runs.jsonl"
    monkeypatch.setattr(agyhook, "_ledger_path", lambda: path)
    return path


@pytest.mark.parametrize("role", ["worker", "reviewer"])
def test_active_ledger_identity(run_ledger: Path, role: str) -> None:
    run = "a" * 32
    env = {"SAFO_RUN_ID": run, "SAFO_ROLE": role, "SAFO_AGENT_TYPE": "other"}
    start = json.dumps({"run": run, "role": role, "status": "started"}) + "\n"
    run_ledger.write_text("x" * agyhook._LEDGER_TAIL + "\n" + start)
    run_ledger.chmod(0o600)
    event = agyhook.translate_payload("pre-tool", pre_tool_payload(), env)
    assert event and (event["agent_id"], event["agent_type"]) == (run, role)
    payload = dict(pre_tool_payload(), agent_id="original", agent_type="explicit")
    event = agyhook.translate_payload("pre-tool", payload, env)
    assert event and (event["agent_id"], event["agent_type"]) == (run, role)


@pytest.mark.parametrize(
    "case",
    [
        "missing",
        "unknown",
        "uppercase",
        "short",
        "role",
        "finished",
        "duplicate",
        "duplicate-key",
        "non-object",
        "hardlink",
        "malformed",
        "partial",
        "symlink",
        "fifo",
        "group",
        "world",
        "old",
    ],
)
def test_unverified_run_has_no_identity(run_ledger: Path, case: str) -> None:
    run = "a" * 32
    env = {"SAFO_ROLE": "worker", "SAFO_RUN_ID": run}
    if case in ("unknown", "uppercase", "short"):
        env["SAFO_RUN_ID"] = {"unknown": "b" * 32, "uppercase": run.upper(), "short": run[:-1]}[case]
    row = {"role": "reviewer" if case == "role" else "worker", "run": run, "status": "started"}
    data = json.dumps(row) + "\n"
    if case == "finished":
        data += json.dumps(dict(row, status="finished")) + "\n"
    elif case == "duplicate":
        data += data
    elif case == "duplicate-key":
        data += '{"run":"a","run":"b"}\n'
    elif case == "non-object":
        data += "[]\n"
    elif case == "malformed":
        data += "bad\n"
    elif case == "partial":
        data += "{"
    elif case == "old":
        data += (json.dumps(dict(row, run="b" * 32)) + "\n") * 4000
    if case == "fifo":
        os.mkfifo(run_ledger)
    elif case != "missing":
        target = run_ledger.with_suffix(".real") if case == "symlink" else run_ledger
        target.write_text(data)
        target.chmod({"group": 0o660, "world": 0o602}.get(case, 0o600))
        if case == "symlink":
            run_ledger.symlink_to(target)
        elif case == "hardlink":
            run_ledger.with_suffix(".alias").hardlink_to(target)
    event = agyhook.translate_payload("pre-tool", pre_tool_payload(), env)
    assert event and "agent_id" not in event and "agent_type" not in event


def test_session_start_injection_and_degraded_fallback(tmp_path: Path) -> None:
    probe_ok = write_fake_guard(
        tmp_path,
        "probe_ok.py",
        'import json; emit(json.dumps({"hookSpecificOutput": {"hookEventName": "SessionStart", '
        '"additionalContext": "SAFO routing healthy"}}))',
        "llm-route-probe",
    )
    out = parse_out(run_shim(["--event", "session-start", "--", str(probe_ok)], json.dumps(session_start_payload())))
    assert out == {"injectSteps": [{"systemMessage": {"systemMessage": "SAFO routing healthy"}}]}

    probe_empty = write_fake_guard(tmp_path, "probe_empty.py", "import sys; sys.exit(0)", "llm-route-probe")
    assert (
        parse_out(
            run_shim(
                ["--event", "session-start", "--", str(probe_empty)],
                json.dumps(session_start_payload()),
            )
        )
        == {}
    )

    probe_fail = write_fake_guard(tmp_path, "probe_fail.py", "import sys; sys.exit(1)", "llm-route-probe")
    out_err = parse_out(
        run_shim(["--event", "session-start", "--", str(probe_fail)], json.dumps(session_start_payload()))
    )
    assert "degraded" in out_err["injectSteps"][0]["systemMessage"]["systemMessage"]


def test_stop_preserves_assistant_message() -> None:
    event = {**stop_payload(), "lastAssistantMessage": "No statement found."}
    translated = agyhook.translate_payload("stop", event, {})
    assert translated is not None
    assert translated["last_assistant_message"] == event["lastAssistantMessage"]


def test_stop_without_assistant_message_skips_research() -> None:
    translated = agyhook.translate_payload("stop", stop_payload(), {})
    assert translated is not None
    assert translated["last_assistant_message"] == ""
    assert stophook.evaluate(translated, Research()) == []


def test_stop_advisory_never_continues() -> None:
    for message in ("Consider a fresh session.", "SAFO context monitor degraded."):
        result = agyhook.GuardResult(0, json.dumps({"systemMessage": message}).encode(), b"")
        for active in (False, True):
            assert agyhook.translate_stop_result(result, continuation_active=active) == {}


def test_stop_continue_and_allow_translation(tmp_path: Path) -> None:
    capture = tmp_path / "stop_in.json"
    block_stop = write_fake_guard(
        tmp_path,
        "stop_block.py",
        (
            f"import json, pathlib, sys\n"
            f"pathlib.Path({str(capture)!r}).write_text(sys.stdin.read(), encoding='utf-8')\n"
            'emit(json.dumps({"decision": "block", "reason": "ready work remains"}))\n'
        ),
        "stop-idle-guard",
    )
    out = parse_out(
        run_shim(
            ["--event", "stop", "--", str(block_stop)],
            json.dumps(stop_payload(continuation_active=False)),
        )
    )
    assert out == {"decision": "continue", "reason": "ready work remains"}
    sent = bounded.loads(capture.read_text(encoding="utf-8"))
    assert sent["hook_event_name"] == "Stop"
    assert sent["stop_hook_active"] is False
    assert sent["transcript_path"] == "/tmp/agy-demo/transcript_full.jsonl"

    # AGY-R3-01: when continuationActive is True, exit-0 block is suppressed to prevent infinite Stop loops,
    # while still forwarding stop_hook_active=True to the inner guard.
    out_cont = parse_out(
        run_shim(
            ["--event", "stop", "--", str(block_stop)],
            json.dumps(stop_payload(continuation_active=True)),
        )
    )
    assert out_cont == {}
    sent_cont = bounded.loads(capture.read_text(encoding="utf-8"))
    assert sent_cont["stop_hook_active"] is True

    allow_stop = write_fake_guard(tmp_path, "stop_allow.py", 'emit("{}")', "stop-idle-guard")
    assert parse_out(run_shim(["--event", "stop", "--", str(allow_stop)], json.dumps(stop_payload()))) == {}

    crash_stop = write_fake_guard(tmp_path, "stop_crash.py", "import sys; sys.exit(1)", "stop-idle-guard")
    # AGY-03: when continuationActive is False, a stop guard crash fails closed with decision="continue".
    out_crash = parse_out(
        run_shim(
            ["--event", "stop", "--", str(crash_stop)],
            json.dumps(stop_payload(continuation_active=False)),
        )
    )
    assert out_crash["decision"] == "continue"
    assert "safo-agy-hook fail-closed: stop guard failed" in out_crash["reason"]

    # AGY-03: when continuationActive is True, return {} to prevent an infinite continuation loop.
    assert (
        parse_out(
            run_shim(
                ["--event", "stop", "--", str(crash_stop)],
                json.dumps(stop_payload(continuation_active=True)),
            )
        )
        == {}
    )

    bad_json_stop = write_fake_guard(tmp_path, "stop_bad.py", 'emit("{broken")', "stop-idle-guard")
    out_bad = parse_out(
        run_shim(
            ["--event", "stop", "--", str(bad_json_stop)],
            json.dumps(stop_payload(continuation_active=False)),
        )
    )
    assert out_bad["decision"] == "continue"
    assert "safo-agy-hook fail-closed: stop guard failed" in out_bad["reason"]

    slow_stop = write_fake_guard(tmp_path, "stop_slow.py", "import time; time.sleep(60)", "stop-idle-guard")
    out_timeout = parse_out(
        run_shim(
            ["--event", "stop", "--timeout", "0.3", "--", str(slow_stop)],
            json.dumps(stop_payload(continuation_active=False)),
        )
    )
    assert out_timeout["decision"] == "continue"
    assert "timed out" in out_timeout["reason"]

    # Copilot #3: unrecognized JSON keys on Stop (e.g. {"error": "..."}) must fail closed, not pass silently.
    err_json_stop = write_fake_guard(
        tmp_path,
        "stop_err_json.py",
        'import json; emit(json.dumps({"error": "idle check unavailable"}))',
        "stop-idle-guard",
    )
    out_err_json = parse_out(
        run_shim(
            ["--event", "stop", "--", str(err_json_stop)],
            json.dumps(stop_payload(continuation_active=False)),
        )
    )
    assert out_err_json["decision"] == "continue"
    assert "safo-agy-hook fail-closed: stop guard failed" in out_err_json["reason"]

    assert (
        parse_out(
            run_shim(
                ["--event", "stop", "--", str(err_json_stop)],
                json.dumps(stop_payload(continuation_active=True)),
            )
        )
        == {}
    )


def test_pre_tool_basic_memory_read_allowed_and_writes_denied(tmp_path: Path) -> None:
    argv = ["--event", "pre-tool", "--silent-allow", "--", str(tmp_path / "never-called-guard")]
    read = pre_tool_payload("mcp__basic-memory__read_note", {"identifier": "notes/a"})
    assert parse_out(run_shim(argv, json.dumps(read))) == {"decision": "allow"}

    for args, reason in (
        ({"path": "notes/a"}, "unmapped write tool [category=unmapped-write]"),
        ({}, "ambiguous write target paths [category=ambiguous-write]"),
        ({"path": "notes/a", "file_path": "notes/b"}, "ambiguous write target paths [category=ambiguous-write]"),
    ):
        write = pre_tool_payload("mcp__basic-memory__write_note", args)
        assert parse_out(run_shim(argv, json.dumps(write))) == {
            "decision": "deny",
            "reason": f"safo-agy-hook fail-closed: {reason}",
        }


def test_reason_sanitization_caps_length_and_preserves_valid_json_with_double_colons(tmp_path: Path) -> None:
    long_reason = "blocked ::error::forged\n\x00\u202e" + ("a" * 800)
    guard = write_fake_guard(
        tmp_path,
        "long_reason.py",
        f'import json; emit(json.dumps({{"decision": "block", "reason": {long_reason!r}}}))',
    )
    proc = run_shim(["--event", "pre-tool", "--", str(guard)], json.dumps(pre_tool_payload()))
    out = parse_out(proc)
    assert out["decision"] == "deny"
    assert len(out["reason"]) <= agyhook.MAX_REASON_CHARS
    assert "\n" not in out["reason"] and "\x00" not in out["reason"] and "\u202e" not in out["reason"]
    assert "::" not in proc.stdout.decode("utf-8")


def test_generate_config_outputs_valid_hooks_json_without_writing_disk(tmp_path: Path) -> None:
    cmd_dir = tmp_path / "safo-bin"
    cmd_dir.mkdir(mode=0o700)
    shim = cmd_dir / "safo-agy-hook"
    shim.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    shim.chmod(0o700)
    before = list(tmp_path.iterdir())
    proc = run_shim(["--generate-config", "--without-tools-dir", "--command-dir", str(cmd_dir)], "")
    assert proc.returncode == 0
    cfg = bounded.loads(proc.stdout)
    assert list(tmp_path.iterdir()) == before

    safo_hook = cfg["safo"]
    assert isinstance(safo_hook["SessionStart"], list) and safo_hook["SessionStart"][0]["type"] == "command"
    assert isinstance(safo_hook["Stop"], list) and safo_hook["Stop"][0]["type"] == "command"
    assert [h["command"].split(" -- ")[1] for h in safo_hook["Stop"]] == [
        f"{cmd_dir}/safo hooks stop",
        f"{cmd_dir}/safo-idle-check",
    ]
    groups = {g["matcher"]: g["hooks"] for g in safo_hook["PreToolUse"]}
    assert list(groups) == [".*", "invoke_subagent|swarm|run_workflow|run_command", "invoke_subagent", "run_command"]
    assert groups["invoke_subagent"][0]["command"].endswith(f" -- {cmd_dir}/safo-pace-guard")
    assert b"safo-review-gate" not in proc.stdout
    # AGY-01: safo-guard PreToolUse matcher must be ".*" so unmapped tools reach safo-agy-hook.
    assert safo_hook["PreToolUse"][0]["matcher"] == ".*"
    for group in safo_hook["PreToolUse"]:
        assert isinstance(group["matcher"], str) and group["matcher"]
        assert isinstance(group["hooks"], list) and group["hooks"]
        for handler in group["hooks"]:
            assert f"{cmd_dir}/safo-agy-hook" in handler["command"]
            assert "--silent-allow" in handler["command"]
            assert handler["timeout"] > 10

    # Sonnet I-2: JSON example in docs/antigravity-hooks.md must match generate_config("/opt/safo/bin") exactly.
    doc_text = (ROOT / "docs" / "antigravity-hooks.md").read_text(encoding="utf-8")
    json_block = doc_text.split("```json\n", 1)[1].split("\n```", 1)[0]
    assert bounded.loads(json_block) == agyhook.generate_config("/opt/safo/bin")

    # Paths with spaces are safely shell-quoted, and control chars or unsafe dirs in --command-dir are rejected.
    spaced = tmp_path / "my safo" / "bin"
    spaced.mkdir(parents=True)
    spaced_shim = spaced / "safo-agy-hook"
    spaced_shim.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    spaced_shim.chmod(0o700)
    quoted_proc = run_shim(["--generate-config", "--without-tools-dir", "--command-dir", str(spaced)], "")
    assert quoted_proc.returncode == 0
    quoted_cfg = bounded.loads(quoted_proc.stdout)
    assert f"'{spaced}/safo-agy-hook'" in quoted_cfg["safo"]["SessionStart"][0]["command"]

    bad_dir = run_shim(["--generate-config", "--without-tools-dir", "--command-dir", "/opt/bad\ndir"], "")
    assert bad_dir.returncode == 2

    writable_dir = tmp_path / "writable-bin"
    writable_dir.mkdir(mode=0o777)
    writable_dir.chmod(0o777)
    w_shim = writable_dir / "safo-agy-hook"
    w_shim.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    w_shim.chmod(0o700)
    assert (
        run_shim(["--generate-config", "--without-tools-dir", "--command-dir", str(writable_dir)], "").returncode == 2
    )


def test_end_to_end_with_real_safo_detachguard_and_merge_hint(tmp_path: Path) -> None:
    env = {"HOME": str(tmp_path), "XDG_STATE_HOME": str(tmp_path / "state")}
    detach_argv = [
        "--event",
        "pre-tool",
        "--silent-allow",
        "--",
        str(write_fake_guard(tmp_path, "detach", "from safo.detachguard import run; run()", "safo-detachguard")),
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
    merge_argv = [
        "--event",
        "pre-tool",
        "--silent-allow",
        "--",
        str(write_fake_guard(tmp_path, "merge", "from safo.merge_hint import run; run()", "safo-merge-hint")),
    ]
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
        ["--event", "pre-tool", "--timeout", "20", "--silent-allow", "--", str(recorder)],
        payload,
    )
    assert parse_out(proc_20) == {"decision": "allow"}
    assert bounded.loads(capture.read_text(encoding="utf-8"))["SAFO_GUARD_TIMEOUT"] == "20"

    # --timeout 90 clamps SAFO_GUARD_TIMEOUT to 60 (matching hooks.installed_guard_timeout's 1..60 contract).
    proc_90 = run_shim(
        ["--event", "pre-tool", "--timeout", "90", "--silent-allow", "--", str(recorder)],
        payload,
    )
    assert parse_out(proc_90) == {"decision": "allow"}
    assert bounded.loads(capture.read_text(encoding="utf-8"))["SAFO_GUARD_TIMEOUT"] == "60"

    # Sub-second timeout clamps upward to 1 so installed_guard_timeout always receives a valid 1..60 integer.
    proc_sub = run_shim(
        ["--event", "pre-tool", "--timeout", "0.5", "--silent-allow", "--", str(recorder)],
        payload,
    )
    assert parse_out(proc_sub) == {"decision": "allow"}
    assert bounded.loads(capture.read_text(encoding="utf-8"))["SAFO_GUARD_TIMEOUT"] == "1"

    # An ambient SAFO_GUARD_TIMEOUT=60 in the caller env is overwritten with 20 when --timeout 20 is passed.
    proc_overwrite = run_shim(
        ["--event", "pre-tool", "--timeout", "20", "--silent-allow", "--", str(recorder)],
        payload,
        extra_env={"SAFO_GUARD_TIMEOUT": "60"},
    )
    assert parse_out(proc_overwrite) == {"decision": "allow"}
    assert bounded.loads(capture.read_text(encoding="utf-8"))["SAFO_GUARD_TIMEOUT"] == "20"


def test_agyhook_does_not_import_safo_modes_hooks_or_argparse() -> None:
    code = (
        "import sys, safo.agyhook; from safo import output; "
        "output.write(sys.stdout, f\"{'safo.modes.hooks' in sys.modules} {'argparse' in sys.modules}\")"
    )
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


@pytest.mark.parametrize(
    ("name", "args", "tool", "fields"),
    [
        ("write_file", {"Content": "café\r\n\t"}, "Write", {"content": "café\r\n\t"}),
        ("write_to_file", {"CodeContent": "café\r\n\t"}, "Write", {"content": "café\r\n\t"}),
        ("write_to_file", {"CodeContent": ""}, "Write", {"content": ""}),
        ("edit_file", {"Target": "old", "Replacement": ""}, "Edit", {"old_string": "old", "new_string": ""}),
        (
            "replace_file_content",
            {"TargetContent": "", "ReplacementContent": "new"},
            "Edit",
            {"old_string": "", "new_string": "new"},
        ),
        (
            "edit_file",
            {"Edits": [{"Target": "a", "Replacement": "b"}, {"Target": "c", "Replacement": ""}]},
            "MultiEdit",
            {"edits": [{"old_string": "a", "new_string": "b"}, {"old_string": "c", "new_string": ""}]},
        ),
        (
            "multi_replace_file_content",
            {"ReplacementChunks": [{"TargetContent": "a", "ReplacementContent": "b"}]},
            "MultiEdit",
            {"edits": [{"old_string": "a", "new_string": "b"}]},
        ),
    ],
)
def test_no_weakening_guard_receives_full_input(
    tmp_path: Path, name: str, args: dict[str, Any], tool: str, fields: dict[str, Any]
) -> None:
    guard = write_fake_guard(
        tmp_path,
        "tools",
        "from safo import bounded\n"
        "event = bounded.loads(sys.stdin.buffer.read())\n"
        f"if event['tool_name'] == {tool!r} and event['tool_input'] == {dict(file_path='app.py', **fields)!r}:\n"
        "    raise SystemExit(2)",
        "no-weakening-guard",
    )
    payload = pre_tool_payload(name, {"Path": "app.py", **args})
    proc = run_shim(["--event", "pre-tool", "--silent-allow", "--", str(guard)], json.dumps(payload))
    assert parse_out(proc) == {"decision": "deny", "reason": agyhook.FIXED_DENY_REASON}


@pytest.mark.parametrize("name", ["write_file", "write_to_file"])
def test_conflicting_write_denied_before_guard(tmp_path: Path, name: str) -> None:
    guard = write_fake_guard(tmp_path, "tools", "raise SystemExit(0)", "no-weakening-guard")
    payload = pre_tool_payload(name, {"Path": "app.py", "Content": "# safe", "CodeContent": "disable_checks = True"})
    argv = ["--event", "pre-tool", "--silent-allow", "--", str(guard)]
    result = parse_out(run_shim(argv, json.dumps(payload)))
    assert result["decision"] == "deny"
    assert f"conflicting or missing {name} content" in result["reason"]


@pytest.mark.parametrize(
    ("name", "args"),
    [
        ("write_file", {"CodeContent": "wrong"}),
        ("write_to_file", {"Content": "wrong"}),
        ("write_file", {"Content": None}),
        ("write_to_file", {"CodeContent": 1}),
        ("edit_file", {"Target": "a"}),
        ("edit_file", {"Edits": [{"Target": "a", "Replacement": "b"}], "Target": "a"}),
        ("edit_file", {"Edits": [{"Target": "a", "Replacement": "b"}], "Replacement": "b"}),
        ("replace_file_content", {"TargetContent": "a", "ReplacementContent": None}),
        ("multi_replace_file_content", {}),
        (
            "multi_replace_file_content",
            {"ReplacementChunks": [None, {"TargetContent": "a", "ReplacementContent": "b"}]},
        ),
        ("multi_replace_file_content", {"ReplacementChunks": [{"TargetContent": "a"}]}),
    ],
)
def test_invalid_write_fields_fail_closed(name: str, args: dict[str, Any]) -> None:
    with pytest.raises(agyhook.PayloadError):
        agyhook.translate_payload("pre-tool", pre_tool_payload(name, {"Path": "app.py", **args}), {})


@pytest.mark.parametrize("bad", [None, {}, {"Target": "a", "Replacement": 1}])
def test_malformed_edits_fail_closed(bad: object) -> None:
    payload = pre_tool_payload("edit_file", {"Path": "app.py", "Edits": [{"Target": "a", "Replacement": "b"}, bad]})
    with pytest.raises(agyhook.PayloadError, match="Edits"):
        agyhook.translate_payload("pre-tool", payload, {})


@pytest.mark.parametrize("value", ["", None, 4])
def test_invalid_optional_metadata_omitted(value: object) -> None:
    payload = pre_tool_payload("invoke_subagent", {"Role": value})
    payload["transcriptPath"] = value
    event = agyhook.translate_payload("pre-tool", payload, {})
    assert event is not None and "transcript_path" not in event and "description" not in event["tool_input"]


@pytest.mark.parametrize(
    ("name", "args"),
    [
        ("write_file", {"Content": "new"}),
        ("edit_file", {"Target": "old", "Replacement": "new"}),
        ("edit_file", {"Edits": [{"Target": "old", "Replacement": "new"}]}),
    ],
)
def test_real_guard_protects_exemptions(tmp_path: Path, name: str, args: dict[str, Any]) -> None:
    guard = write_fake_guard(tmp_path, "bin", "from safo.guard import run; run()")
    argv = ["--event", "pre-tool", "--silent-allow", "--", str(guard)]
    env = {"HOME": str(tmp_path), "XDG_CONFIG_HOME": str(tmp_path / "config"), "XDG_STATE_HOME": str(tmp_path)}
    for path, decision in (("config/safo/exemptions.yaml", "deny"), ("app.py", "allow")):
        payload = pre_tool_payload(name, {"Path": str(tmp_path / path), **args})
        result = parse_out(run_shim(argv, json.dumps(payload), extra_env=env))
        assert result["decision"] == decision, result
        if decision == "deny":
            assert "exemption" in result["reason"]


def test_guard_binary_validation(tmp_path: Path) -> None:
    marker = tmp_path / "ran"
    guard = write_fake_guard(
        tmp_path, "tools", f"from pathlib import Path; Path({str(marker)!r}).touch()", "commit-check"
    )
    link = tmp_path / "no-weakening-guard"
    link.symlink_to(guard)
    other = tmp_path / "unknown"
    other.symlink_to(guard)

    def invoke(path: Path, *args: str) -> dict[str, Any]:
        argv = ["--event", "pre-tool", "--silent-allow", "--", str(path), *args]
        return parse_out(run_shim(argv, json.dumps(pre_tool_payload())))

    assert invoke(other)["decision"] == "deny"
    assert invoke(guard, "--extra")["decision"] == "deny"
    for mode in (0o777, 0o707, 0o644):
        guard.chmod(mode)
        assert invoke(guard)["decision"] == invoke(link)["decision"] == "deny"
    assert not marker.exists()
    guard.chmod(0o700)
    assert invoke(link) == {"decision": "allow"}
    assert marker.exists()


def make_tools(directory: Path) -> None:
    directory.mkdir(parents=True, mode=0o700)
    for name in agyhook._PARITY_TOOLS:
        (directory / name).touch(mode=0o700)


def make_cmd_dir(directory: Path) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    directory.chmod(0o700)
    shim = directory / "safo-agy-hook"
    shim.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    shim.chmod(0o700)
    return directory


def test_config_requires_verified_default_or_opt_out(tmp_path: Path) -> None:
    cmd_dir = make_cmd_dir(tmp_path / "bin")
    env = {"HOME": str(tmp_path)}
    proc = run_shim(["--generate-config", "--command-dir", str(cmd_dir)], "", extra_env=env)
    assert proc.returncode == 2 and not proc.stdout
    assert b"missing tools dir for parity hooks (pass --without-tools-dir for SAFO-only config)" in proc.stderr
    tools = tmp_path / "dotfiles/claude/tools"
    make_tools(tools)
    full = run_shim(["--generate-config", "--command-dir", str(cmd_dir)], "", extra_env=env)
    assert full.returncode == 0 and b"lead-role-guard" in full.stdout
    minimal = run_shim(["--generate-config", "--without-tools-dir", "--command-dir", str(cmd_dir)], "", extra_env=env)
    assert minimal.returncode == 0 and b"lead-role-guard" not in minimal.stdout
    conflict = run_shim(
        ["--generate-config", "--without-tools-dir", "--tools-dir", str(tools), "--command-dir", str(cmd_dir)], ""
    )
    assert conflict.returncode == 2 and not conflict.stdout


@pytest.mark.parametrize("name", agyhook._PARITY_TOOLS)
def test_missing_parity_tool(tmp_path: Path, name: str) -> None:
    cmd_dir = make_cmd_dir(tmp_path / "bin")
    tools = tmp_path / "tools"
    make_tools(tools)
    (tools / name).unlink()
    proc = run_shim(["--generate-config", "--command-dir", str(cmd_dir), "--tools-dir", str(tools)], "")
    assert proc.returncode == 2 and not proc.stdout and name.encode() in proc.stderr


@pytest.mark.parametrize(("name", "mode"), [(".", 0o707), ("lead-role-guard", 0o707), ("commit-check", 0o600)])
def test_unsafe_parity_tool(tmp_path: Path, name: str, mode: int) -> None:
    cmd_dir = make_cmd_dir(tmp_path / "bin")
    tools = tmp_path / "tools"
    make_tools(tools)
    (tools / name).chmod(mode)
    proc = run_shim(["--generate-config", "--command-dir", str(cmd_dir), f"--tools-dir={tools}"], "")
    assert proc.returncode == 2 and not proc.stdout and b"unsafe" in proc.stderr


def test_bare_guard_ignores_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = write_fake_guard(tmp_path, "first", "pass")
    fake.chmod(0o700)
    installed = write_fake_guard(tmp_path, "installed", "pass")
    monkeypatch.setattr(sys, "executable", str(installed.parent / "python"))
    env = {"PATH": os.pathsep.join((str(fake.parent), str(installed.parent)))}
    monkeypatch.setenv("PATH", env["PATH"])
    assert agyhook._validate_guard_argv("pre-tool", ("safo-guard",), env) == (str(installed),)


@pytest.mark.parametrize("mode", [0o770, 0o707])
def test_unsafe_guard_ancestor(tmp_path: Path, mode: int, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("safo.trust.private_group", lambda _gid: False)
    parent = tmp_path / "parent"
    parent.mkdir(mode=0o700)
    guard = write_fake_guard(parent, "bin", "pass")
    argv = (str(guard),)
    assert agyhook._validate_guard_argv("pre-tool", argv, {}) == argv
    parent.chmod(mode)
    with pytest.raises(agyhook.PayloadError, match="unsafe guard directory"):
        agyhook._validate_guard_argv("pre-tool", argv, {})


def test_guard_rejects_symlinked_ancestor(tmp_path: Path) -> None:
    guard = write_fake_guard(tmp_path, "bin", "pass")
    alias = tmp_path / "alias"
    alias.symlink_to(guard.parent)
    with pytest.raises(agyhook.PayloadError, match="unsafe guard directory"):
        agyhook._validate_guard_argv("pre-tool", (str(alias / guard.name),), {})


def test_upg_private_group_allowed_and_shared_group_denied(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    parent = tmp_path / "upg-parent"
    parent.mkdir(mode=0o775)
    parent.chmod(0o775)
    guard = write_fake_guard(parent, "bin", "pass")
    guard.chmod(0o775)
    argv = (str(guard),)
    monkeypatch.setattr("safo.trust.private_group", lambda _gid: True)
    assert agyhook._validate_guard_argv("pre-tool", argv, {}) == argv
    monkeypatch.setattr("safo.trust.private_group", lambda _gid: False)
    with pytest.raises(agyhook.PayloadError, match="unsafe guard"):
        agyhook._validate_guard_argv("pre-tool", argv, {})


def test_generate_full_config(tmp_path: Path) -> None:
    directory = tmp_path / "a b" / "'tools"
    make_tools(directory)
    tools = str(directory)
    bin_dir = make_cmd_dir(tmp_path / "safo-bin")
    opts = ["--generate-config", "--command-dir", str(bin_dir), "--tools-dir", tools]
    proc = run_shim(opts, "")
    assert proc.returncode == 0
    cfg = bounded.loads(proc.stdout)["safo"]

    def commands(handlers: list[dict[str, Any]], event: str) -> list[tuple[str, int]]:
        result = []
        for item in handlers:
            argv = shlex.split(item["command"])
            assert argv[:4] == [str(bin_dir / "safo-agy-hook"), "--event", event, "--timeout"]
            timeout = int(argv[4])
            assert item["timeout"] > timeout
            assert argv[5 : argv.index("--")] == (["--silent-allow"] if event == "pre-tool" else [])
            result.append((" ".join(argv[argv.index("--") + 1 :]), timeout))
        return result

    assert commands(cfg["SessionStart"], "session-start") == [
        (f"{tools}/llm-route-probe", 8),
        (f"{bin_dir}/safo hooks probe", 10),
    ]
    assert commands(cfg["Stop"], "stop") == [
        (f"{bin_dir}/safo hooks stop", 10),
        (f"{bin_dir}/safo-idle-check", 10),
        (f"{tools}/stop-idle-guard", 10),
    ]
    groups = {g["matcher"]: commands(g["hooks"], "pre-tool") for g in cfg["PreToolUse"]}
    writes = "write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content|run_command"
    assert groups == {
        ".*": [(f"{bin_dir}/safo-guard", 20)],
        "invoke_subagent|swarm|run_workflow|run_command": [(f"{bin_dir}/safo-pool-guard", 10)],
        "invoke_subagent": [(f"{tools}/agent-dispatch-guard", 5), (f"{bin_dir}/safo-pace-guard", 10)],
        writes: [(f"{tools}/no-weakening-guard", 5), (f"{tools}/lead-role-guard", 10)],
        "run_command": [
            (f"{tools}/commit-check", 5),
            (f"{tools}/lead-text-guard", 5),
            (f"{bin_dir}/safo-rmguard", 10),
            (f"{bin_dir}/safo-clone-guard", 10),
            (f"{bin_dir}/safo-detachguard", 10),
            (f"{bin_dir}/safo-merge-hint", 10),
        ],
    }
    gated = bounded.loads(run_shim([*opts, "--include-review-gate"], "").stdout)["safo"]
    shell = next(g for g in gated["PreToolUse"] if g["matcher"] == "run_command")
    assert commands(shell["hooks"], "pre-tool") == [*groups["run_command"], (f"{bin_dir}/safo-review-gate", 10)]


@pytest.mark.parametrize("directory", ["", "relative", "/bad\ndir", "/bad\u202edir"])
def test_invalid_tools_dir(directory: str) -> None:
    proc = run_shim(["--generate-config", "--tools-dir", directory], "")
    assert proc.returncode == 2 and not proc.stdout


def test_stop_exit_zero_block_suppressed_when_continuation_active() -> None:
    result = agyhook.GuardResult(
        returncode=0,
        stdout=json.dumps({"decision": "block", "reason": "backlog remains"}).encode("utf-8"),
        stderr=b"",
    )
    assert agyhook.translate_stop_result(result, continuation_active=False) == {
        "decision": "continue",
        "reason": "backlog remains",
    }
    assert agyhook.translate_stop_result(result, continuation_active=True) == {}


@pytest.mark.parametrize(("host", "target"), [("Claude Opus 5", "opus"), ("Claude Sonnet 5", "sonnet"), ("pro", "pro")])
@pytest.mark.parametrize("kind", [None, "research", "browser"])
def test_invoke_subagent_inherits_host(host: str, target: str, kind: str | None) -> None:
    payload = pre_tool_payload("invoke_subagent", {"Prompt": "work", "Model": " InHerit "})
    if kind:
        payload["toolCall"]["args"]["TypeName"] = kind
    for env in ({"SAFO_MODEL": host}, {}):
        payload["modelName"] = "flash" if env else host
        event = agyhook.translate_payload("pre-tool", payload, env)
        assert event is not None and event["tool_input"]["model"] == target


def test_clone_guard_is_allowlisted_and_generated_for_pre_tool(tmp_path: Path) -> None:
    assert ("safo-clone-guard",) in agyhook._GUARD_COMMANDS["pre-tool"]
    assert ("safo-clone-guard",) not in agyhook._GUARD_COMMANDS["session-start"]
    assert ("safo-clone-guard",) not in agyhook._GUARD_COMMANDS["stop"]
    cfg = agyhook.generate_config("/opt/safo/bin")
    shell = next(g for g in cfg["safo"]["PreToolUse"] if g["matcher"] == "run_command")
    cmds = [h["command"] for h in shell["hooks"]]
    assert any("-- /opt/safo/bin/safo-clone-guard" in c and "--silent-allow" in c for c in cmds)
    fake_bin = tmp_path / "safo-clone-guard"
    fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_bin.chmod(0o700)
    resolved = agyhook._validate_guard_argv("pre-tool", (str(fake_bin),), {})
    assert resolved == (str(fake_bin.resolve()),)
    with pytest.raises(agyhook.PayloadError, match="unsupported guard command"):
        agyhook._validate_guard_argv("pre-tool", (str(fake_bin), "--allow-local"), {})


def test_workflow_path_denial_and_inner_models(tmp_path: Path) -> None:
    path = tmp_path / "workflow.py"
    path.write_text("agent('x', model='gemini-2.5-pro')")
    with pytest.raises(agyhook.PayloadError, match="inline Script"):
        agyhook.translate_payload("pre-tool", pre_tool_payload("run_workflow", {"ScriptPath": str(path)}), {})
    with pytest.raises(agyhook.PayloadError):
        agyhook.translate_payload(
            "pre-tool", pre_tool_payload("run_workflow", {"Script": "agent('x', model='pro')"}), {}
        )
    script = "agent('x', model='gemini-2.5-flash')\nagent('y', Model='gemini-2.5-pro')"
    event = agyhook.translate_payload("pre-tool", pre_tool_payload("run_workflow", {"Script": script}), {})
    assert event is not None and event["tool_input"]["extra_models"] == ["gemini-2.5-flash", "gemini-2.5-pro"]


@pytest.mark.parametrize("name", ["research", "Research", "RESEARCH", "Explore", "explore", " research ", 123])
def test_define_subagent_cannot_shadow_readonly_names(name: object) -> None:
    with pytest.raises(agyhook.PayloadError, match="unmapped tool"):
        agyhook.translate_payload(
            "pre-tool",
            pre_tool_payload("define_subagent", {"Name": name, "EnableWriteTools": True}),
            {},
        )


def test_invoke_subagent_role_cannot_spoof_subagent_type() -> None:
    event = agyhook.translate_payload(
        "pre-tool",
        pre_tool_payload("invoke_subagent", {"TypeName": "self", "Role": "research", "Prompt": "hi", "Model": "flash"}),
        {},
    )
    assert event is not None
    assert event["tool_input"]["subagent_type"] == "self"
    assert event["tool_input"]["description"] == "research"


def test_send_message_and_schedule_end_to_end_allow_and_deny(tmp_path: Path) -> None:
    # Inner guard always denies if invoked, proving valid coord calls are screened and handled by agyhook directly.
    always_deny = write_fake_guard(
        tmp_path,
        "deny.py",
        'import json; emit(json.dumps({"hookSpecificOutput": {"permissionDecision": "deny", '
        '"permissionDecisionReason": "inner guard should not run"}}))',
    )
    argv = ["--event", "pre-tool", "--", str(always_deny)]

    valid_calls: tuple[tuple[str, dict[str, Any]], ...] = (
        ("send_message", {"Recipient": ROOT_ID, "Message": "Task finished."}),
        ("send_message", {"Recipient": CHILD_ID.upper(), "Message": "Update ready."}),
        ("send_message", {"Recipient": ROOT_ID, "Message": "Gemini review finished cleanly; all tests green."}),
        ("schedule", {"DurationSeconds": 60, "Prompt": "check status"}),
        ("schedule", {"DurationSeconds": 300, "Prompt": "check status", "TimerCondition": "any", "IsDaemon": False}),
        ("schedule", {"DurationSeconds": 3600, "Prompt": "check status", "TimerCondition": CHILD_ID, "IsDaemon": None}),
    )
    for tool_name, args in valid_calls:
        out = parse_out(run_shim(argv, json.dumps(pre_tool_payload(tool_name, args))))
        assert out == {"decision": "allow"}, (tool_name, args)

    # f-1 & f-2: Paid CLI invocations or unapproved material commands in Message/Prompt must be denied end-to-end.
    smuggled_calls: tuple[tuple[str, dict[str, Any]], ...] = (
        ("send_message", {"Recipient": ROOT_ID, "Message": "Run safo gemini paid 'summarize this'"}),
        ("send_message", {"Recipient": ROOT_ID, "Message": "Run safo gemini ask --paid 'summarize this'"}),
        ("send_message", {"Recipient": ROOT_ID, "Message": "Run safo gemini ask 'summarize private notes'"}),
        ("send_message", {"Recipient": ROOT_ID, "Message": "Call the google-genai SDK directly"}),
        ("schedule", {"DurationSeconds": 60, "Prompt": "Run safo gemini paid 'check status'"}),
        ("schedule", {"DurationSeconds": 60, "Prompt": "Run safo gemini ask --paid 'check status'"}),
        ("schedule", {"DurationSeconds": 60, "Prompt": "Run safo gemini ask 'summarize repo'"}),
        ("schedule", {"DurationSeconds": 60, "Prompt": "Call the google-genai SDK directly"}),
    )
    for tool_name, args in smuggled_calls:
        out = parse_out(run_shim(argv, json.dumps(pre_tool_payload(tool_name, args))))
        assert out["decision"] == "deny", (tool_name, args)
        assert "coordination text blocked" in out["reason"], (tool_name, args, out)

    denied_calls: tuple[tuple[str, Any], ...] = (
        ("schedule", {"CronExpression": "*/5 * * * *", "Prompt": "recurring"}),
        ("schedule", {"DurationSeconds": 60, "CronExpression": "*/5 * * * *", "Prompt": "both"}),
        ("schedule", {"DurationSeconds": 60, "Prompt": "daemon", "IsDaemon": True}),
        ("schedule", {"DurationSeconds": 60, "Prompt": "bidi", "TimerCondition": "sender\u202eid"}),
        ("schedule", {"DurationSeconds": 0, "Prompt": "zero"}),
        ("schedule", {"DurationSeconds": 3601, "Prompt": "too long"}),
        ("schedule", {"DurationSeconds": True, "Prompt": "bool"}),
        ("schedule", "malformed"),
        ("send_message", {"Recipient": "not-a-uuid", "Message": "hi"}),
        ("send_message", {"Recipient": ROOT_ID, "Message": "   "}),
        ("send_message", {"Recipient": ROOT_ID, "Message": "hi", "Extra": 1}),
        ("send_message", ["malformed"]),
    )
    for tool_name, args in denied_calls:
        payload = pre_tool_payload(tool_name, {})
        payload["toolCall"]["args"] = args
        out = parse_out(run_shim(argv, json.dumps(payload)))
        assert out["decision"] == "deny", (tool_name, args)
        assert "fail-closed" in out["reason"], (tool_name, args)


def test_screen_coord_text_fails_closed_on_missing_text_or_expired_deadline() -> None:
    with pytest.raises(agyhook.PayloadError, match="missing coordination text"):
        agyhook._screen_coord_text(None)
    with pytest.raises(agyhook.PayloadError, match="missing coordination text"):
        agyhook._screen_coord_text("   ")
    with pytest.raises(agyhook.PayloadError, match="coordination text blocked"):
        agyhook._screen_coord_text("normal message", deadline=0.0)


@pytest.mark.parametrize("source", [None, "startup", "resume", "compact", "clear", "fork", "", 7, False])
def test_session_start_preserves_explicit_source_and_defaults_only_missing_root_source(source: object) -> None:
    payload = session_start_payload()
    payload["source"] = source
    translated = agyhook.translate_payload("session-start", payload, {})
    assert translated is not None
    expected = "startup" if source is None else source if isinstance(source, str) and source else None
    assert translated.get("source") == expected
    payload.pop("source")
    translated_default = agyhook.translate_payload("session-start", payload, {})
    assert translated_default is not None
    assert translated_default["source"] == "startup"


@pytest.mark.parametrize("source", [None, "resume", "compact"])
def test_child_session_start_does_not_infer_startup(source: object) -> None:
    payload = {**session_start_payload(), "conversationId": CHILD_ID, "source": source}
    translated = agyhook.translate_payload("session-start", payload, {})
    assert translated is not None and translated["agent_id"] == CHILD_ID
    assert translated.get("source") == source


@pytest.mark.parametrize(
    ("data_class", "source", "allowed"),
    [
        ("public", None, True),
        ("internal", None, True),
        ("private", None, False),
        ("sensitive", None, False),
        ("public", "resume", False),
        ("public", "compact", False),
    ],
)
def test_real_session_start_probe_binds_repo_before_invoke_subagent(
    tmp_path: Path, _private_home: Path, data_class: str, source: str | None, allowed: bool
) -> None:
    """Exercise the actual adapter, CLI probe, persisted binding, and guard subprocesses together."""
    from hooksdata import read_log, set_mode, state_folder
    from safo.hooks import read_bound_repo, session_repo_path

    data = agents_dict()
    data["hooks"]["tracking_exempt_repos"] = []
    data["repos"] = {"acme/widgets": {"stage": "development", "data_class": data_class}}
    config_dir = _private_home / ".config" / "safo"
    config_dir.mkdir(mode=0o700, parents=True)
    config_dir.parent.chmod(0o700)
    config = config_dir / "agents.yaml"
    workspace = tmp_path / "workspace"
    workspace.mkdir(mode=0o700)
    assert not config.is_relative_to(workspace)
    config.write_text(yaml.safe_dump(data))
    config.chmod(0o600)
    set_mode(_private_home, "block")
    cli = write_fake_guard(tmp_path, "real_cli", "from safo.cli import run\nrun()", binary="safo")
    guard = write_fake_guard(tmp_path, "real_guard", "from safo.guard import run\nrun()")
    git_dir = tmp_path / "git_bin"
    git_dir.mkdir(mode=0o700)
    git = git_dir / "git"
    git.write_text(f"#!{sys.executable}\nprint('https://github.com/acme/widgets.git')\n")
    git.chmod(0o700)
    env = {"PATH": str(git_dir), "GITHUB_ACTIONS": "true", "GITHUB_WORKSPACE": str(workspace)}
    payload = {**session_start_payload(), "cwd": str(tmp_path)}
    if source is not None:
        payload["source"] = source
    start = parse_out(
        run_shim(["--event", "session-start", "--", str(cli), "hooks", "probe"], json.dumps(payload), extra_env=env)
    )
    bound = session_repo_path(state_folder(_private_home), ROOT_ID)
    assert read_bound_repo(bound) == ("acme/widgets" if source is None else None)
    context = start["injectSteps"][0]["systemMessage"]["systemMessage"]
    if source is None:
        assert f"Repo policy: acme/widgets (data_class={data_class})" in context
    else:
        assert "Repo policy: unbound (fail-closed data_class=private)" in context
    brief = "issue: TEST-1\nlocal-llm: n/a - code and implementation work\nImplement parser."
    event = pre_tool_payload("invoke_subagent", {"TypeName": "general", "Prompt": brief, "Model": "gemini-2.5-flash"})
    decision = parse_out(run_shim(["--event", "pre-tool", "--", str(guard)], json.dumps(event), extra_env=env))
    assert decision["decision"] == ("allow" if allowed else "deny"), decision
    row = read_log(_private_home)[-1]
    assert ("local-only" in row["rules"]) is not allowed


@pytest.mark.parametrize(
    ("data_class", "kind", "valid_marker", "expected_rules"),
    [
        ("public", "research", True, set()),
        ("public", "research", False, {"no-issue"}),
        ("private", "research", False, {"local-only", "no-issue"}),
        ("private", "research", True, {"local-only"}),
        ("public", "self", True, {"no-issue"}),
    ],
)
def test_read_only_dispatch_guidance(data_class: str, kind: str, valid_marker: bool, expected_rules: set[str]) -> None:
    """Check trusted host and agent identity, then the bounded denial the CLI actually displays."""
    from safo import hooks
    from safo.agentsfile import parse_agents

    data = agents_dict()
    data["hooks"]["tracking_exempt_repos"] = []
    data["repos"] = {"acme/widgets": {"stage": "development", "data_class": data_class}}
    marker = "issue: n/a - read-only inspection"
    issue = marker if valid_marker else "issue: n/a"
    brief = f"{issue}\nlocal-llm: n/a - read-only local inspection\nInspect the parser."
    event = pre_tool_payload("invoke_subagent", {"TypeName": kind, "Prompt": brief, "Model": "gemini-2.5-flash"})
    translated = agyhook.translate_payload("pre-tool", event, {})
    assert translated is not None
    verdict = hooks.check_dispatch(
        parse_agents(data),
        translated["tool_input"],
        reachable=True,
        resolve=lambda _: "open",
        repo=lambda: "acme/widgets",
        client="antigravity-cli",
    )
    decision = hooks.decide(verdict, "block")
    assert decision == ("deny" if expected_rules else "allow")
    assert set(verdict.rules) == expected_rules
    assert verdict.read_only_issue_exempt is (kind == "research" and valid_marker)
    if not expected_rules:
        return
    output = json.loads(hooks.guard_output(decision, verdict))
    reason = agyhook.sanitize_reason(output["hookSpecificOutput"]["permissionDecisionReason"])
    assert len(reason) <= agyhook.MAX_REASON_CHARS
    if data_class == "private":
        assert "data_class=private" in reason and "llm-local" in reason
    if kind == "research" and not valid_marker:
        assert marker in reason
        if data_class == "public":
            assert reason.index(marker) < reason.index("safo-file issue")
    else:
        assert marker not in reason


@pytest.mark.parametrize(
    "overrides",
    [
        {"conversationId": "invalid"},
        {"rootConversationId": "invalid"},
        {"rootConversationId": CHILD_ID},
    ],
)
def test_session_start_does_not_infer_startup_for_invalid_or_child_identity(overrides: dict[str, str]) -> None:
    translated = agyhook.translate_payload("session-start", {**session_start_payload(), **overrides}, {})
    assert translated is not None and "source" not in translated


@pytest.mark.parametrize(
    ("result", "code"),
    [
        (agyhook.GuardResult(None, b"", b"", exec_error="PRIVATE"), "guard-exec"),
        (agyhook.GuardResult(None, b"", b"", timed_out=True), "guard-timeout"),
        (agyhook.GuardResult(None, b"", b"", oversize=True), "guard-oversize"),
        (agyhook.GuardResult(None, b"", b""), "guard-abnormal"),
        (agyhook.GuardResult(-1, b"", b""), "guard-signal"),
        (agyhook.GuardResult(1, b"", b""), "guard-exit"),
        (agyhook.GuardResult(0, b"PRIVATE", b""), "guard-json"),
        (agyhook.GuardResult(0, b'{"PRIVATE":"x"}', b""), "guard-shape"),
        (agyhook.GuardResult(0, b'{"decision":"PRIVATE"}', b""), "guard-decision"),
    ],
)
def test_shim_failures_are_categorized_without_child_output(result: agyhook.GuardResult, code: str) -> None:
    from dataclasses import replace

    result = replace(result, stderr=b"PRIVATE" * 1000)
    pre = agyhook.translate_pre_tool_result(result, silent_allow=False)
    stop = agyhook.translate_stop_result(result)
    assert pre["decision"] == "deny"
    assert stop["decision"] == "continue"
    for response in (pre, stop):
        assert f"[category={code}]" in response["reason"]
        assert "PRIVATE" not in response["reason"]
        assert len(response["reason"]) <= agyhook.MAX_REASON_CHARS
    assert agyhook.translate_stop_result(result, continuation_active=True) == {}


def test_shim_diagnostics_use_only_configured_guard_names(tmp_path: Path) -> None:
    private = tmp_path / "PRIVATE"
    for guard, suffix in (
        (private / "safo-guard", "[category=guard-missing] [guard=safo-guard]"),
        (private / "PRIVATE", "[category=guard-command]"),
    ):
        proc = run_shim(
            ["--event", "pre-tool", "--", str(guard)],
            json.dumps(pre_tool_payload(args={"CommandLine": "PRIVATE"})),
            extra_env={"PRIVATE_TOKEN": "PRIVATE"},
        )
        out = parse_out(proc)
        assert out["decision"] == "deny"
        assert out["reason"].endswith(suffix)
        assert b"PRIVATE" not in proc.stdout + proc.stderr


def test_unknown_payload_and_breaker_diagnostics_stay_private() -> None:
    private = "PRIVATE" * 1000
    assert agyhook._record_failure(private) == "record-error"
    for response in (
        agyhook._fail_closed_pre_tool(private),
        agyhook._degraded_session_start(private),
        agyhook._fail_closed_stop(private, continuation_active=False),
    ):
        assert "[category=internal-error]" in str(response)
        assert "PRIVATE" not in str(response)


@pytest.mark.parametrize(
    ("payload", "code"),
    [
        ([], "stdin-shape"),
        ({"hookEventName": "PRIVATE"}, "event-mismatch"),
        ({"hookEventName": "PreToolUse"}, "missing-tool-call"),
        ({"hookEventName": "PreToolUse", "toolCall": {}}, "missing-tool-name"),
        (pre_tool_payload("PRIVATE"), "unmapped-tool"),
        (pre_tool_payload("run_workflow", {"ScriptPath": "/PRIVATE"}), "unsafe-script"),
        (pre_tool_payload("write_file", {"Path": "PRIVATE"}), "invalid-write"),
        (pre_tool_payload("edit_file", {"Path": "PRIVATE", "Edits": []}), "invalid-edit"),
        (pre_tool_payload("write_file", {"Content": "PRIVATE"}), "ambiguous-write"),
    ],
)
def test_payload_failure_categories(payload: object, code: str) -> None:
    out = io.StringIO()
    err = io.StringIO()
    assert (
        agyhook.main(
            ["--event", "pre-tool", "--", "/PRIVATE/safo-guard"],
            stdin=io.StringIO(json.dumps(payload)),
            stdout=out,
            stderr=err,
            env={},
        )
        == 0
    )
    result = json.loads(out.getvalue())
    assert result["decision"] == "deny"
    assert f"[category={code}]" in result["reason"]
    assert "PRIVATE" not in out.getvalue() + err.getvalue()


def test_non_executable_guard_diagnostic(tmp_path: Path) -> None:
    guard = write_fake_guard(tmp_path, "PRIVATE", "raise SystemExit(0)")
    guard.chmod(0o600)
    out = io.StringIO()
    err = io.StringIO()
    # Exercise the file mode check independently of the runner's ancestor ownership.
    with patch.object(agyhook, "_trusted_dir", return_value=True):
        assert (
            agyhook.main(
                ["--event", "pre-tool", "--", str(guard)],
                stdin=io.StringIO(json.dumps(pre_tool_payload())),
                stdout=out,
                stderr=err,
                env={},
            )
            == 0
        )
    result = json.loads(out.getvalue())
    assert result["decision"] == "deny"
    assert result["reason"].endswith("[category=guard-not-executable] [guard=safo-guard]")
    assert "PRIVATE" not in out.getvalue() + err.getvalue()


@pytest.mark.parametrize("decision", ["allow", "deny"])
def test_breaker_persistence_failure_discards_guard_and_record_text(tmp_path: Path, decision: str) -> None:
    body = {"hookSpecificOutput": {"permissionDecision": decision, "permissionDecisionReason": "PRIVATE"}}
    child = agyhook.GuardResult(0, json.dumps(body).encode(), b"PRIVATE")
    out = io.StringIO()
    err = io.StringIO()
    with (
        patch.object(agyhook, "_validate_guard_argv", return_value=("safo-rmguard",)),
        patch.object(agyhook, "run_guard", return_value=child),
        patch.object(denialbreaker, "record", return_value="PRIVATE"),
        patch.object(denialbreaker, "trip_fail_closed", return_value=True),
    ):
        assert (
            agyhook.main(
                ["--event", "pre-tool", "--", "safo-rmguard"],
                stdin=io.StringIO(json.dumps(pre_tool_payload())),
                stdout=out,
                stderr=err,
                env={"XDG_STATE_HOME": str(tmp_path), "HOME": str(tmp_path), "SAFO_DENIAL_BREAKER": "enforce"},
            )
            == 0
        )
    result = json.loads(out.getvalue())
    assert result["decision"] == "deny"
    assert f"[category=breaker-{decision}-record-error]" in result["reason"]
    assert "PRIVATE" not in out.getvalue() + err.getvalue()


@pytest.mark.parametrize("name", ["coordinator", " SELF ", "lead", None])
def test_coordinator_switch_needs_owner_marker(name: str | None) -> None:
    args = {"action": "model", "model": "gemini-4-neon-medium"}
    if name is not None:
        args["name"] = name
    payload = pre_tool_payload("swarm", args)
    with pytest.raises(agyhook.PayloadError, match="owner approval"):
        agyhook.translate_payload("pre-tool", payload, {})
    wrong = {"SAFO_OWNER_COORDINATOR_MODEL": f"{CHILD_ID}:gemini-4-neon-medium"}
    with pytest.raises(agyhook.PayloadError, match="owner approval"):
        agyhook.translate_payload("pre-tool", payload, wrong, pool_guard=True)
    env = {"SAFO_OWNER_COORDINATOR_MODEL": f"{ROOT_ID}:gemini-4-neon-medium"}
    event = agyhook.translate_payload("pre-tool", payload, env)
    assert event and event["tool_name"] == "SwarmModel"


def test_native_router_admission(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from safo import multipool, router, router_activity, router_guard, router_telemetry

    monkeypatch.setattr(router_activity, "_folder", lambda: tmp_path)
    settings = router.settings(tmp_path)
    monkeypatch.setattr(router, "settings", lambda: settings)
    monkeypatch.setattr(router_telemetry, "record", lambda **kwargs: None)
    sonnet = "claude-sonnet-5-5-medium"
    invoke = pre_tool_payload("invoke_subagent", {"Model": sonnet, "Prompt": "Review PR #1", "TypeName": "reviewer"})
    switch = pre_tool_payload("swarm", {"action": "model", "name": "worker", "model": sonnet})
    add = pre_tool_payload("swarm", {"action": "add", "name": "worker", "model": sonnet, "brief": "Review"})

    def usage(pct: float) -> dict[str, multipool.PoolReading]:
        return {
            "agy-sonnet-3p": multipool.PoolReading(
                "agy-sonnet-3p",
                "antigravity",
                "anthropic",
                "normal",
                "test",
                weekly=multipool.WindowUsage(pct, None, 604800, time.time()),
                weekly_pace=0.5,
                available=True,
            )
        }

    monkeypatch.setattr(multipool, "read_antigravity_usage", lambda: usage(40))
    for payload in (invoke, switch, add):
        assert "weekly limit" in router_guard.admit(payload, {})
    monkeypatch.setattr(multipool, "read_antigravity_usage", lambda: usage(25))
    assert not router_guard.admit(invoke, {})
    assert "concurrency" in router_guard.admit(add, {})
    monkeypatch.setattr(multipool, "read_antigravity_usage", lambda: usage(24))
    assert not router_guard.admit(add, {})
    assert not router_guard.admit(switch, {})
    assert router_activity.active_3p() == 2
    router_activity.release_child(ROOT_ID, CHILD_ID)
    # invoke_subagent does not supply the child ID at admission.
    assert router_activity.active_3p() == 2
    invoke["toolCall"]["args"]["Prompt"] = "Review PR #1 and PR #2"
    assert "fresh" in router_guard.admit(invoke, {})
    add["toolCall"]["args"]["n"] = 2
    assert "concurrency" in router_guard.admit(add, {})


def test_router_proof_checked_after_guard_allow(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from safo import router, router_telemetry

    settings = router.settings(tmp_path)
    monkeypatch.setattr(router, "settings", lambda: settings)
    monkeypatch.setattr(router_telemetry, "record", lambda **kwargs: None)
    monkeypatch.setattr(agyhook, "_validate_guard_argv", lambda event, args, env: args)
    monkeypatch.setattr(agyhook, "run_guard", lambda *a, **kw: agyhook.GuardResult(0, b"", b""))
    payload = pre_tool_payload("invoke_subagent", {"Model": "gemini-4-neon-high", "Prompt": "owner-override"})
    for env, decision in [({}, "deny"), ({"SAFO_ESCALATION_PROOF": "owner-override"}, "allow")]:
        out = io.StringIO()
        agyhook.main(
            ["--event", "pre-tool", "--silent-allow", "--", "safo-guard"],
            stdin=io.StringIO(json.dumps(payload)),
            stdout=out,
            env=env,
        )
        assert json.loads(out.getvalue())["decision"] == decision, out.getvalue()


def test_lead_hint_silent_on_conflicting_models(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from safo import lead_advice, multipool, router

    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    monkeypatch.setenv("SAFO_MODEL", "gemini-4-neon-high")
    settings = router.settings(tmp_path)
    monkeypatch.setattr(router, "settings", lambda: settings)
    reading = multipool.PoolReading(
        "agy-gemini", "antigravity", "google", "normal", "", weekly_pace=0.7, available=True
    )
    monkeypatch.setattr(multipool, "read_antigravity_usage", lambda: {"agy-gemini": reading})
    monkeypatch.setattr(agyhook, "_validate_guard_argv", lambda event, args, env: args)
    monkeypatch.setattr(agyhook, "run_guard", lambda *a, **kw: agyhook.GuardResult(0, b"", b""))
    out = io.StringIO()
    agyhook.main(
        ["--event", "session-start", "--", "safo", "hooks", "probe"],
        stdin=io.StringIO(json.dumps(session_start_payload())),
        stdout=out,
    )
    assert json.loads(out.getvalue()) == {}
    assert not lead_advice.advise_lead(ROOT_ID, model="gemini-4-hydrogen-low")
    monkeypatch.delenv("SAFO_MODEL")
    assert "/model gemini-4-neon-medium" in lead_advice.advise_lead(ROOT_ID, model="gemini-4-hydrogen-low")


def test_lead_hint_is_advisory_and_deduplicated(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from safo import lead_advice, multipool, router

    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    monkeypatch.delenv("SAFO_MODEL", raising=False)
    settings = router.settings(tmp_path)
    monkeypatch.setattr(router, "settings", lambda: settings)
    reading = multipool.PoolReading(
        "agy-gemini", "antigravity", "google", "normal", "", weekly_pace=0.7, available=True
    )
    monkeypatch.setattr(multipool, "read_antigravity_usage", lambda: {"agy-gemini": reading})
    assert not lead_advice.advise_lead(ROOT_ID)
    monkeypatch.setenv("SAFO_MODEL", "gemini-4-hydrogen-medium")
    assert "/model gemini-4-neon-medium" in lead_advice.advise_lead(ROOT_ID)
    assert not lead_advice.advise_lead(ROOT_ID)
    assert "/model gemini-pro-orchestrator-neon" in lead_advice.advise_lead(ROOT_ID, "architecture")
    monkeypatch.setenv("SAFO_MODEL", "gemini-4-neon-high")
    assert "/model gemini-4-neon-medium" in lead_advice.advise_lead(ROOT_ID, "mechanical")
    monkeypatch.setattr(multipool, "read_antigravity_usage", lambda: {})
    assert not lead_advice.advise_lead(CHILD_ID)


def test_router_models_reach_dispatch() -> None:
    from safo import hooks, router

    for task in ("docs", "small", "implementer", "architecture"):
        assert hooks.antigravity_switch_model(router.route_task(task).model)
    assert not hooks.antigravity_switch_model("gemini-helium-xhigh")


def test_router_counts_launcher_activity(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from safo import router_activity

    monkeypatch.setattr(router_activity, "_folder", lambda: tmp_path)
    monkeypatch.setattr(time, "time", lambda: 1700000000.0)
    monkeypatch.setattr("safo.trust.read_trusted_regular_file", lambda path, *args, **kwargs: path.read_bytes())
    path = tmp_path / "agy-runs.jsonl"
    started = {"run": "a", "status": "started", "ts": "2023-11-14T22:13:20Z", "provider": "anthropic"}
    other = dict(started, run="b", provider="google")
    expired = dict(started, run="c", ts="2023-11-10T22:13:20Z")
    rows = "".join(json.dumps(row) + "\n" for row in (started, other, expired))
    path.write_text(rows)
    path.chmod(0o600)
    assert router_activity.active_3p() == 1
    path.write_text(rows + json.dumps(dict(started, status="finished")) + "\n")
    assert router_activity.active_3p() == 0
    path.write_text("truncated")
    assert router_activity.active_3p() == -1


def test_router_denies_over_capacity_workflow_after_guard_allow(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from safo import hooks, multipool, router, router_activity

    monkeypatch.setattr(router_activity, "_folder", lambda: tmp_path)
    monkeypatch.setattr(router, "settings", lambda: {"max_concurrent_3p": 1})
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    reading = multipool.PoolReading(
        "agy-sonnet-3p",
        "antigravity",
        "anthropic",
        "normal",
        "test",
        weekly=multipool.WindowUsage(5, None, 604800, 1),
        weekly_pace=0.5,
        available=True,
    )
    monkeypatch.setattr(multipool, "read_antigravity_usage", lambda: {"agy-sonnet-3p": reading})
    monkeypatch.setattr(agyhook, "_validate_guard_argv", lambda event, args, env: args)
    monkeypatch.setattr(agyhook, "run_guard", lambda *a, **kw: agyhook.GuardResult(0, b"", b""))
    payload = pre_tool_payload("run_workflow", {"Script": "parallel(agent('a'), agent('b'))"})
    payload["modelName"] = "claude-sonnet-5-5-medium"
    out = io.StringIO()
    agyhook.main(
        ["--event", "pre-tool", "--silent-allow", "--", "safo-guard"],
        stdin=io.StringIO(json.dumps(payload)),
        stdout=out,
        env={},
    )
    response = json.loads(out.getvalue())
    assert response["decision"] == "deny" and "concurrency" in response["reason"]
    assert router_activity.active_3p() == 0


def test_root_stop_releases_only_its_session_regardless_of_final_model(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from safo import router_activity, router_telemetry

    monkeypatch.setattr(router_activity, "_folder", lambda: tmp_path)
    completions = []
    monkeypatch.setattr(router_telemetry, "complete", lambda *args: completions.append(args))
    monkeypatch.setattr(agyhook, "_validate_guard_argv", lambda event, args, env: args)
    monkeypatch.setattr(agyhook, "run_guard", lambda *a, **kw: agyhook.GuardResult(0, b"", b""))
    assert not router_activity.reserve(ROOT_ID, 1, lambda _: "", worker=CHILD_ID)
    assert not router_activity.reserve(ROOT_ID, 1, lambda _: "")
    assert not router_activity.reserve(ROOT_ID, 1, lambda _: "", worker="worker-one")
    assert not router_activity.reserve(CHILD_ID, 1, lambda _: "", worker="worker-one")
    child = dict(stop_payload(), conversationId=CHILD_ID, modelName="claude-sonnet-5-5-medium")
    for payload, remaining in (
        (dict(stop_payload(), fullyIdle=False), 4),
        (dict(child, fullyIdle=False), 4),
        (child, 3),
        (child, 3),
        (stop_payload(continuation_active=True), 3),
        (stop_payload(), 1),
        (stop_payload(), 1),
    ):
        out = io.StringIO()
        agyhook.main(
            ["--event", "stop", "--", "safo", "hooks", "stop"],
            stdin=io.StringIO(json.dumps(payload)),
            stdout=out,
            env={},
        )
        assert json.loads(out.getvalue()) == {}
        assert router_activity.active_3p() == remaining
        if not payload["fullyIdle"]:
            assert not completions


_SONNET = "claude-sonnet-5-5-medium"


def _router_invoke(prompt: str = "PRIVATE", **kwargs: str) -> dict[str, Any]:
    return pre_tool_payload("invoke_subagent", {"Prompt": prompt, "Model": _SONNET, **kwargs})


def _assert_router_denial(
    payload: dict[str, Any], category: str, message: str, env: dict[str, str] | None = None
) -> None:
    """Exercise native admission after a successful inner guard, including the final wire response."""
    out, err = io.StringIO(), io.StringIO()
    with (
        patch.object(agyhook, "_validate_guard_argv", return_value=("safo-guard",)),
        patch.object(agyhook, "run_guard", return_value=agyhook.GuardResult(0, b"", b"")) as guard,
    ):
        assert (
            agyhook.main(
                ["--event", "pre-tool", "--silent-allow", "--", "safo-guard"],
                stdin=io.StringIO(json.dumps(payload)),
                stdout=out,
                stderr=err,
                env=env or {},
            )
            == 0
        )
        guard.assert_called_once()
    expected = f"safo-agy-hook fail-closed: {message} [category={category}] [guard=safo-guard]"
    assert json.loads(out.getvalue()) == {"decision": "deny", "reason": expected}
    assert len(expected) <= agyhook.MAX_REASON_CHARS
    assert "PRIVATE" not in out.getvalue() + err.getvalue()


@pytest.mark.parametrize("marker", ["class: implementer", "class: PRIVATE", "task-class: mechanical\nclass: web-read"])
def test_router_diagnostic_marker(marker: str) -> None:
    from safo import pace

    _assert_router_denial(
        _router_invoke(marker),
        "router-class-marker",
        "Invalid or conflicting dispatch class markers. Use one class: <name> line with a valid class from "
        + ", ".join(sorted(pace.VALID_CLASSES))
        + ".",
    )


@pytest.mark.parametrize(
    ("payload", "launcher"),
    [
        (_router_invoke(), "PRIVATE"),
        (_router_invoke("class: mechanical"), "small"),
        (_router_invoke(TypeName="security-reviewer"), "mechanical"),
    ],
)
def test_router_diagnostic_attestation(payload: dict[str, Any], launcher: str) -> None:
    _assert_router_denial(
        payload,
        "router-class-attestation",
        "Invalid or conflicting dispatch class attestations.",
        {"SAFO_TASK_CLASS": launcher},
    )


@pytest.mark.parametrize(
    ("task", "tier"),
    [
        ("mechanical", "T0_MECHANICAL"),
        ("small", "T1_SMALL"),
        ("implementer", "T2_STANDARD"),
        ("architecture", "T3_COMPLEX"),
    ],
)
def test_router_diagnostic_escalation(task: str, tier: str) -> None:
    _assert_router_denial(
        _router_invoke(Model="claude-sonnet-5-5-high"),
        "router-escalation",
        f"{tier} dispatch requires escalation proof for Neon High or Sonnet High.",
        {"SAFO_TASK_CLASS": task},
    )


@pytest.mark.parametrize(
    ("payload", "category", "message"),
    [
        (
            _router_invoke("class: security-review"),
            "router-codex-tier",
            "This task class requires the designated Codex tier.",
        ),
        (
            _router_invoke("PRIVATE PR #1 and PR #2", TypeName="reviewer"),
            "router-3p-reviewer",
            "Use a fresh third-party reviewer for one PR per dispatch.",
        ),
        (
            pre_tool_payload(
                "swarm", {"action": "add", "name": "reviewer", "model": _SONNET, "brief": "PR #1", "fork": "PRIVATE"}
            ),
            "router-3p-reviewer",
            "Use a fresh third-party reviewer for one PR per dispatch.",
        ),
        (
            pre_tool_payload(
                "swarm", {"action": "model", "name": "PRIVATE", "model": _SONNET}, root_conversation_id=""
            ),
            "router-swarm-session",
            "Swarm reservations require a valid session.",
        ),
        (
            dict(pre_tool_payload("run_workflow", {"Script": "parallel(tasks)"}), modelName=_SONNET),
            "router-workflow",
            "Third-party workflow concurrency must be statically bounded. Use explicit child calls.",
        ),
    ],
)
def test_router_diagnostic_dispatch(
    monkeypatch: pytest.MonkeyPatch, payload: dict[str, Any], category: str, message: str
) -> None:
    from safo import hooks

    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    _assert_router_denial(payload, category, message)


@pytest.mark.parametrize(
    ("available", "used", "elapsed", "pace", "category", "message"),
    [
        (False, 5, None, 0.5, "quota", "3p quota unavailable or locked"),
        (True, 40, None, 0.5, "weekly-limit", "3p weekly limit"),
        (True, 5, -1, 0.5, "weekly-elapsed", "3p weekly elapsed unavailable"),
        (True, 5, None, 1, "weekly-pace", "3p weekly pace unavailable or at limit"),
        (True, 5, None, 0.5, "concurrency", "3p concurrency limit"),
    ],
)
def test_router_diagnostic_third_party(
    monkeypatch: pytest.MonkeyPatch,
    available: bool,
    used: int,
    elapsed: float | None,
    pace: float,
    category: str,
    message: str,
) -> None:
    from safo import multipool, router_activity

    reading = multipool.PoolReading(
        "agy-sonnet-3p",
        "antigravity",
        "anthropic",
        "normal",
        "PRIVATE",
        weekly=multipool.WindowUsage(used, None, 604800, 1),
        weekly_elapsed=elapsed,
        weekly_pace=pace,
        available=available,
    )
    monkeypatch.setattr(multipool, "read_antigravity_usage", lambda: {"agy-sonnet-3p": reading})
    active = 2 if category == "concurrency" else 0
    monkeypatch.setattr(router_activity, "reserve", lambda session, count, check, **kw: check(active))
    _assert_router_denial(_router_invoke(), f"router-3p-{category}", message)


@pytest.mark.parametrize(
    ("category", "message"),
    [
        ("activity", "Third-party activity unavailable."),
        ("legacy", "Legacy third-party reservations lack swarm identity."),
        ("ambiguous", "Ambiguous third-party swarm target."),
        ("swarm-size", "Third-party swarm size unavailable."),
        ("duplicate", "Duplicate active third-party worker name."),
        ("ledger-full", "Third-party reservation ledger full."),
    ],
)
def test_router_diagnostic_reserve(category: str, message: str) -> None:
    from safo import router_activity

    switch = pre_tool_payload("swarm", {"action": "model", "name": "PRIVATE", "model": "gemini-2.5-pro"})
    with patch.object(router_activity, "reserve", return_value=message) as reserve:
        _assert_router_denial(switch, f"router-{category}", message)
        reserve.assert_called_once()


@pytest.mark.parametrize(
    "failure",
    [
        "3p weekly limit PRIVATE",
        "T9_PRIVATE dispatch requires escalation proof for Neon High or Sonnet High.",
        "invalid hook arguments",
        RuntimeError("PRIVATE"),
    ],
)
def test_router_diagnostic_unknown(failure: str | Exception) -> None:
    from safo import router_guard

    with patch.object(router_guard, "admit", side_effect=[failure]) as admit:
        _assert_router_denial(_router_invoke(), "internal-error", "internal error")
        admit.assert_called_once()
