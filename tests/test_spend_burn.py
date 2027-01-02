# SPDX-License-Identifier: Apache-2.0
"""Tests for counts-only reasoning share, tool/MCP payload buckets, and retry/denial burn (#1280)."""

from __future__ import annotations

import datetime as dt
import json
import os
import signal
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from localcli import cli
from safo import spend_burn, spend_burn_fs, spend_burn_scan
from safo.errors import ConfigError
from safo.modes.spend import Clock

WEEK = "2026-W41"  # 2026-10-05 to 2026-10-11
MON = "2026-10-05T10:00:00.000Z"
TUE = "2026-10-06T10:00:00.000Z"
TUE_EPOCH = int(dt.datetime(2026, 10, 6, 10, 0, 0, tzinfo=dt.UTC).timestamp())
PREV_EPOCH = int(dt.datetime(2026, 10, 1, 10, 0, 0, tzinfo=dt.UTC).timestamp())


def _canary(tag: str) -> str:
    """Build synthetic privacy canaries via runtime concatenation."""
    return "".join(["CANARY", "_", tag, "_", "99421", "_PRIVATE"])


def _put_jsonl(path: Path, rows: list[Any], tail: str = "") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r) + "\n" for r in rows) + tail, encoding="utf-8")
    return path


class BurnWorld:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.home = root / "home"
        self.claude = root / "claude"
        self.codex = root / "codex"
        self.agy = root / "agy"
        for folder in (self.home, self.claude, self.codex, self.agy):
            folder.mkdir(parents=True)

    def run(self, *argv: str, extra_env: dict[str, str] | None = None) -> tuple[int, str, str]:
        full = [
            "spend",
            "--claude",
            str(self.claude),
            "--codex",
            str(self.codex),
            "--antigravity",
            str(self.agy),
            *argv,
        ]
        return cli(*full, home=self.home, extra_env=extra_env)

    def report(self, *argv: str, extra_env: dict[str, str] | None = None) -> tuple[dict[str, Any], str]:
        out = self.root / f"report-{len(list(self.root.glob('report-*.json')))}.json"
        code, stdout, err = self.run("--json", str(out), *argv, extra_env=extra_env)
        assert code == 0, err
        data: dict[str, Any] = json.loads(out.read_text(encoding="utf-8"))
        return data, stdout


@pytest.fixture
def world(tmp_path: Path) -> BurnWorld:
    return BurnWorld(tmp_path)


@pytest.fixture(autouse=True)
def _clear_alarm() -> Iterator[None]:
    yield
    signal.alarm(0)


# --- 1. Reasoning/thinking token share -------------------------------------------------------------------------


def test_codex_reasoning_output_tokens_share(world: BurnWorld) -> None:
    _put_jsonl(
        world.codex / "2026" / "10" / "06" / "s1.jsonl",
        [
            {"type": "session_meta", "payload": {"timestamp": TUE}},
            {
                "type": "event_msg",
                "payload": {
                    "type": "token_count",
                    "info": {
                        "total_token_usage": {
                            "input_tokens": 1000,
                            "cached_input_tokens": 200,
                            "output_tokens": 400,
                            "reasoning_output_tokens": 300,
                        }
                    },
                },
            },
        ],
    )
    report, stdout = world.report("--week", WEEK)
    rs = report["burn_breakdown"]["reasoning_share"]
    assert rs["status"] == "available"
    codex_rs = rs["by_provider"]["codex"]
    assert codex_rs == {
        "status": "available",
        "records_with_field": 1,
        "reasoning_tokens": 300,
        "output_tokens": 400,
        "reasoning_to_output_ratio": 0.75,
    }
    assert rs["by_provider"]["antigravity"] == {"status": "unavailable"}
    assert rs["by_provider"]["claude"] == {"status": "unavailable"}
    assert "## Reasoning token share" in stdout
    assert "codex: reasoning 300, output 400, ratio 75.0%" in stdout


def test_missing_reasoning_fields_report_unavailable_never_zero(world: BurnWorld) -> None:
    _put_jsonl(
        world.codex / "2026" / "10" / "06" / "no-reason.jsonl",
        [
            {"type": "session_meta", "payload": {"timestamp": TUE}},
            {
                "type": "event_msg",
                "payload": {
                    "type": "token_count",
                    "info": {"total_token_usage": {"input_tokens": 500, "output_tokens": 100}},
                },
            },
        ],
    )
    report, stdout = world.report("--week", WEEK)
    burn = report["burn_breakdown"]
    assert burn["reasoning_share"]["status"] == "unavailable"
    assert burn["reasoning_share"]["by_provider"]["codex"] == {"status": "unavailable"}
    assert burn["tool_payload_buckets"] == {
        "status": "unavailable",
        "by_tool": "unavailable",
        "by_mcp_server": "unavailable",
    }
    assert burn["retry_and_denial_burn"] == {
        "status": "unavailable",
        "tool_retries": {"status": "unavailable"},
        "guard_denials": {"status": "unavailable"},
    }
    assert "reasoning/thinking token share: unavailable" in stdout
    assert "tool and MCP payload buckets: unavailable" in stdout
    assert "retry and denial burn: unavailable" in stdout


@pytest.mark.parametrize("bad_val", [True, False, -5, 1.5, 10**16, "100"])
def test_strict_count_rejects_bool_float_negative_overflow_and_string(bad_val: Any) -> None:
    with pytest.raises(ValueError):
        spend_burn.strict_count(bad_val)


def test_reasoning_ratio_unavailable_when_output_tokens_zero(world: BurnWorld) -> None:
    _put_jsonl(
        world.codex / "2026" / "10" / "06" / "zero-out.jsonl",
        [
            {"type": "session_meta", "payload": {"timestamp": TUE}},
            {
                "type": "event_msg",
                "payload": {
                    "type": "token_count",
                    "info": {
                        "total_token_usage": {
                            "input_tokens": 100,
                            "output_tokens": 0,
                            "reasoning_output_tokens": 50,
                        }
                    },
                },
            },
        ],
    )
    report, _ = world.report("--week", WEEK)
    codex_rs = report["burn_breakdown"]["reasoning_share"]["by_provider"]["codex"]
    assert codex_rs["status"] == "available"
    assert codex_rs["reasoning_to_output_ratio"] == "unavailable"


# --- 2. Tool & MCP payload buckets + Antigravity tool-call/error rows ------------------------------------------


def test_antigravity_tool_calls_mcp_buckets_and_error_retries(world: BurnWorld) -> None:
    conv = world.agy / "conv-1" / ".system_generated" / "logs"
    _put_jsonl(
        conv / "transcript_full.jsonl",
        [
            {
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "created_at": MON,
                "input_tokens": 500,
                "output_tokens": 120,
                "thinking_tokens": 60,
                "tool_calls": [
                    {"name": "read_file", "args": {"Path": "/tmp/a.py"}},
                    {"name": "mcp__github__list_issues", "args": {"repo": "org/repo", "limit": 50}},
                ],
            },
            {
                "step_index": 2,
                "type": "TOOL_RESULT",
                "created_at": MON,
                "tool_name": "mcp__github__list_issues",
                "status": "ERROR",
                "output": "HTTP 500 server error details",
            },
            {
                "step_index": 3,
                "type": "PLANNER_RESPONSE",
                "created_at": MON,
                "input_tokens": 700,
                "output_tokens": 90,
                "thinking_tokens": 30,
                "tool_calls": [
                    {"name": "mcp__github__list_issues", "args": {"repo": "org/repo", "limit": 10}},
                ],
            },
            {
                "step_index": 4,
                "type": "TOOL_RESULT",
                "created_at": MON,
                "tool_name": "mcp:postgres:query",
                "status": "DONE",
                "output": "x" * 70,
            },
        ],
    )
    report, stdout = world.report("--week", WEEK)
    burn = report["burn_breakdown"]

    # Reasoning share from Antigravity thinking_tokens
    agy_rs = burn["reasoning_share"]["by_provider"]["antigravity"]
    assert agy_rs["status"] == "available"
    assert agy_rs["reasoning_tokens"] == 90
    assert agy_rs["output_tokens"] == 210
    assert agy_rs["reasoning_to_output_ratio"] == pytest.approx(90 / 210, abs=1e-4)

    # Tool & MCP buckets
    tb = burn["tool_payload_buckets"]
    assert tb["status"] == "available"
    assert tb["total_calls"] == 3
    assert tb["by_tool"]["mcp__github__list_issues"]["calls"] == 2
    assert tb["by_tool"]["mcp__github__list_issues"]["errors"] == 1
    assert tb["by_tool"]["read_file"]["calls"] == 1
    assert tb["by_mcp_server"]["github"]["calls"] == 2
    assert tb["by_mcp_server"]["github"]["errors"] == 1
    assert tb["by_mcp_server"]["postgres"]["payload_bytes"] == 70

    # Tool error retries
    tr = burn["retry_and_denial_burn"]["tool_retries"]
    assert tr["status"] == "available"
    assert tr["tool_errors"] == 1
    assert tr["tool_error_retries"] == 1
    assert tr["retry_burn_tokens"] == 90
    assert tr["retry_burn_estimated_tokens"] > 0
    assert "## Tool and MCP payload buckets" in stdout
    assert "## Retry and denial burn" in stdout


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("read_file", "read_file"),
        ("mcp__github__list_issues", "mcp__github__list_issues"),
        ("mcp:postgres:query", "mcp:postgres:query"),
        ("bad name with spaces", "other"),
        ("/etc/passwd", "other"),
        ("a::b", "other"),
        ("x" * 65, "other"),
        ("tool\nnewline", "other"),
        ("caf\u00e9", "other"),
        (123, "other"),
        ("", "other"),
    ],
)
def test_sanitize_name_enforces_strict_ascii_allowlist(raw: Any, expected: str) -> None:
    assert spend_burn.sanitize_name(raw) == expected


# --- 3. Guard-denial bursts + denialbreaker soak log join ------------------------------------------------------


def test_guard_denial_bursts_and_soak_log_read_only(world: BurnWorld) -> None:
    hooks_log = _put_jsonl(
        world.root / "hooks.jsonl",
        [
            {"ts": "2026-10-06T09:00:00", "decision": "deny", "rules": ["no-issue"]},
            {"ts": "2026-10-06T09:00:10", "decision": "deny", "rules": ["no-issue"]},
            {"ts": "2026-10-06T09:00:20", "decision": "deny", "rules": ["denial-breaker"]},
            {"ts": "2026-10-06T09:01:00", "decision": "warn", "rules": ["no-local-step"]},
            {"ts": "2026-10-06T09:02:00", "decision": "allow", "rules": []},
        ],
    )
    soak_dir = world.home / ".local" / "state" / "safo" / "denial-breaker"
    _put_jsonl(
        soak_dir / "soak.jsonl",
        [
            {"ts": TUE_EPOCH, "session_hash": "abcd1234abcd1234", "event": "would-trip", "mode": "report"},
            {"ts": TUE_EPOCH + 10, "session_hash": "abcd1234abcd1234", "event": "state-corrupt", "mode": "report"},
            {"ts": PREV_EPOCH, "session_hash": "abcd1234abcd1234", "event": "would-trip", "mode": "report"},
        ],
    )
    report, stdout = world.report("--week", WEEK, "--hook-log", str(hooks_log))
    gd = report["burn_breakdown"]["retry_and_denial_burn"]["guard_denials"]
    assert gd == {
        "status": "available",
        "breaker_mode": "report",
        "guard_decisions": 5,
        "guard_denials": 3,
        "guard_warnings": 1,
        "breaker_rule_hits": 1,
        "breaker_streak_bursts": 1,
        "breaker_window_bursts": 0,
        "soak_would_trip": 1,
        "soak_state_corrupt": 1,
    }
    assert "breaker mode report" in stdout
    # Strictly read-only: no .lock or session state files created in denial-breaker folder
    assert sorted(p.name for p in soak_dir.iterdir()) == ["soak.jsonl"]


# --- 4. Revert-proof privacy canary test -----------------------------------------------------------------------


def test_privacy_canaries_never_appear_in_text_or_json(world: BurnWorld) -> None:
    c_arg = _canary("TOOL_ARG")
    c_prompt = _canary("PROMPT_TEXT")
    c_path = "/secret/dir/" + _canary("FILE_PATH") + "/key.pem"
    c_err = _canary("ERROR_PROSE")
    c_bad_tool = "evil/" + _canary("TOOL_NAME")
    c_workflow = "::error::" + _canary("WORKFLOW_CMD")
    canaries = (c_arg, c_prompt, c_path, c_err, c_bad_tool, c_workflow)

    # Codex fixture with canaries in arguments, output, and session cwd
    _put_jsonl(
        world.codex / "2026" / "10" / "06" / "c1.jsonl",
        [
            {"type": "session_meta", "payload": {"timestamp": TUE, "cwd": c_path}},
            {
                "type": "response_item",
                "payload": {
                    "type": "function_call",
                    "call_id": "call-1",
                    "name": c_bad_tool,
                    "arguments": json.dumps({"cmd": c_arg, "prompt": c_prompt}),
                },
            },
            {
                "type": "response_item",
                "payload": {"type": "function_call_output", "call_id": "call-1", "is_error": True, "output": c_err},
            },
        ],
    )
    # Antigravity fixture with canaries in tool args, error prose, and workflow-command tool name
    _put_jsonl(
        world.agy / "s-canary" / ".system_generated" / "logs" / "transcript_full.jsonl",
        [
            {
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "created_at": MON,
                "content": c_prompt,
                "output_tokens": 50,
                "thinking_tokens": 10,
                "tool_calls": [{"name": c_workflow, "args": {"Path": c_path, "body": c_arg}}],
            },
            {
                "step_index": 2,
                "type": "TOOL_RESULT",
                "created_at": MON,
                "tool_name": c_workflow,
                "status": "ERROR",
                "error": c_err,
                "output": c_err,
            },
        ],
    )
    # Claude fixture with canaries in tool_use input and tool_result content
    _put_jsonl(
        world.claude / "proj" / "s1.jsonl",
        [
            {
                "type": "assistant",
                "timestamp": MON,
                "message": {
                    "id": "m1",
                    "model": "claude-sonnet-5-5",
                    "usage": {"input_tokens": 10, "output_tokens": 20},
                    "content": [{"type": "tool_use", "id": "tu1", "name": "Bash", "input": {"command": c_arg}}],
                },
            },
            {
                "type": "user",
                "timestamp": MON,
                "message": {
                    "content": [{"type": "tool_result", "tool_use_id": "tu1", "is_error": True, "content": c_err}]
                },
            },
        ],
    )

    out_json = world.root / "privacy-out.json"
    code, stdout, stderr = world.run("--week", WEEK, "--json", str(out_json))
    assert code == 0, stderr
    raw_json = out_json.read_text(encoding="utf-8")

    # Verify tool buckets actually collected the calls (not vacuous!)
    parsed = json.loads(raw_json)
    assert parsed["burn_breakdown"]["tool_payload_buckets"]["total_calls"] == 3
    assert parsed["burn_breakdown"]["tool_payload_buckets"]["by_tool"]["other"]["calls"] == 2
    assert parsed["burn_breakdown"]["retry_and_denial_burn"]["tool_retries"]["tool_errors"] == 3

    # Revert-proof canary assertion: ZERO canary substrings anywhere in stdout, stderr, or JSON
    for canary in canaries:
        assert canary not in stdout
        assert canary not in stderr
        assert canary not in raw_json
    assert "::" not in stdout


# --- 5. Symlink, FIFO, oversize, corrupt, and duplicate-key refusal tests --------------------------------------


def test_soak_log_symlink_fifo_oversize_and_duplicate_keys_refused(
    world: BurnWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = _put_jsonl(
        world.root / "real-soak.jsonl",
        [{"ts": TUE_EPOCH, "session_hash": "a" * 16, "event": "would-trip", "mode": "report"}],
    )
    # Symlink refused
    link = world.root / "link-soak.jsonl"
    link.symlink_to(real)
    code, _, err = world.run("--week", WEEK, "--denial-soak", str(link))
    assert code != 0
    assert "symlink" in err

    # FIFO refused without hanging
    fifo = world.root / "fifo-soak.jsonl"
    os.mkfifo(fifo)
    signal.alarm(10)
    try:
        code, _, _ = world.run("--week", WEEK, "--denial-soak", str(fifo))
    finally:
        signal.alarm(0)
    assert code != 0

    # Oversize soak log refused
    monkeypatch.setattr(spend_burn_scan, "MAX_SOAK_LOG_BYTES", real.stat().st_size - 1)
    code, _, err = world.run("--week", WEEK, "--denial-soak", str(real))
    assert code != 0
    assert "size cap" in err


def test_corrupt_duplicate_key_symlink_and_fifo_in_transcripts_skipped_safely(tmp_path: Path) -> None:
    codex_dir = tmp_path / "codex"
    codex_dir.mkdir()
    good = json.dumps(
        {
            "type": "event_msg",
            "payload": {
                "type": "token_count",
                "info": {"total_token_usage": {"output_tokens": 200, "reasoning_output_tokens": 100}},
            },
        }
    )
    dup = '{"type": "event_msg", "type": "dup", "payload": {}}'
    bad_bool = json.dumps(
        {
            "type": "event_msg",
            "payload": {
                "type": "token_count",
                "info": {"total_token_usage": {"output_tokens": 200, "reasoning_output_tokens": True}},
            },
        }
    )
    _put_jsonl(
        codex_dir / "s1.jsonl",
        [{"type": "session_meta", "payload": {"timestamp": TUE}}],
        tail=f"{good}\n{dup}\nnot-json\n",
    )
    _put_jsonl(
        codex_dir / "s2.jsonl",
        [{"type": "session_meta", "payload": {"timestamp": TUE}}],
        tail=f"{bad_bool}\n",
    )
    secret = _put_jsonl(tmp_path / "outside.jsonl", [{"type": "session_meta", "payload": {"timestamp": TUE}}])
    (codex_dir / "link.jsonl").symlink_to(secret)
    os.mkfifo(codex_dir / "pipe.jsonl")

    summary = spend_burn.BurnSummary()
    signal.alarm(10)
    try:
        spend_burn.scan_codex_burn(codex_dir, WEEK, summary, Clock())
    finally:
        signal.alarm(0)
    assert summary.reasoning["codex"].reasoning_tokens == 100
    assert summary.reasoning["codex"].output_tokens == 200
    assert summary.skips.refused == 2  # symlink + FIFO
    assert summary.skips.malformed >= 3  # dup + not-json + bad_bool


def test_open_regular_nofollow_rejects_symlink_and_fifo(tmp_path: Path) -> None:
    target = tmp_path / "target.jsonl"
    target.write_text("{}\n", encoding="utf-8")
    link = tmp_path / "link.jsonl"
    link.symlink_to(target)
    with pytest.raises(OSError):
        spend_burn_fs.open_regular_nofollow(link)
    fifo = tmp_path / "fifo.jsonl"
    os.mkfifo(fifo)
    signal.alarm(10)
    try:
        with pytest.raises(OSError):
            spend_burn_fs.open_regular_nofollow(fifo)
    finally:
        signal.alarm(0)
    # Missing explicit soak log raises ConfigError
    with pytest.raises(ConfigError, match="not found"):
        spend_burn.scan_denial_burn(
            False, [], tmp_path / "missing.jsonl", True, {}, WEEK, spend_burn.BurnSummary(), Clock()
        )


def test_open_regular_nofollow_rejects_parent_directory_symlink(tmp_path: Path) -> None:
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    target = real_dir / "soak.jsonl"
    target.write_text("{}\n", encoding="utf-8")
    link_dir = tmp_path / "link_dir"
    link_dir.symlink_to(real_dir)
    with pytest.raises(OSError):
        spend_burn_fs.open_regular_nofollow(link_dir / "soak.jsonl")


def test_codex_and_antigravity_per_file_event_caps_fail_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(spend_burn_scan, "MAX_EVENTS_PER_FILE", 2)
    codex_dir = tmp_path / "codex"
    _put_jsonl(
        codex_dir / "c1.jsonl",
        [
            {"type": "session_meta", "payload": {"timestamp": TUE}},
            {"type": "response_item", "payload": {"type": "function_call", "name": "read_file", "arguments": "{}"}},
            {"type": "response_item", "payload": {"type": "function_call", "name": "read_file", "arguments": "{}"}},
            {"type": "response_item", "payload": {"type": "function_call", "name": "read_file", "arguments": "{}"}},
        ],
    )
    with pytest.raises(spend_burn.BurnBoundError, match="tool events"):
        spend_burn.scan_codex_burn(codex_dir, WEEK, spend_burn.BurnSummary(), Clock())

    agy_dir = tmp_path / "agy"
    _put_jsonl(
        agy_dir / "c1" / "transcript_full.jsonl",
        [
            {"step_index": 1, "created_at": MON, "output_tokens": 10, "thinking_tokens": 5},
            {"step_index": 2, "created_at": MON, "output_tokens": 10, "thinking_tokens": 5},
            {"step_index": 3, "created_at": MON, "output_tokens": 10, "thinking_tokens": 5},
        ],
    )
    with pytest.raises(spend_burn.BurnBoundError, match="reasoning records"):
        spend_burn.scan_antigravity_burn(agy_dir, WEEK, spend_burn.BurnSummary(), Clock())


def test_missing_tool_payload_fields_report_unavailable_never_zero(world: BurnWorld) -> None:
    _put_jsonl(
        world.codex / "2026" / "10" / "06" / "no-args.jsonl",
        [
            {"type": "session_meta", "payload": {"timestamp": TUE}},
            {"type": "response_item", "payload": {"type": "function_call", "call_id": "c1", "name": "read_file"}},
            {"type": "response_item", "payload": {"type": "function_call_output", "call_id": "c1"}},
            {
                "type": "response_item",
                "payload": {"type": "function_call", "call_id": "c2", "name": "read_file", "arguments": '{"a":1}'},
            },
        ],
    )
    report, stdout = world.report("--week", WEEK)
    tb = report["burn_breakdown"]["tool_payload_buckets"]
    assert tb["status"] == "available"
    assert tb["total_calls"] == 2
    assert tb["total_payload_bytes"] == "unavailable"
    assert tb["total_estimated_tokens"] == "unavailable"
    assert tb["by_tool"]["read_file"]["payload_bytes"] == "unavailable"
    assert tb["by_tool"]["read_file"]["estimated_tokens"] == "unavailable"
    assert "unavailable bytes" in stdout

    # Mixed valid and invalid Antigravity payload_bytes also marks bucket and total unavailable
    _put_jsonl(
        world.agy / "c-bad-bytes" / "transcript_full.jsonl",
        [
            {
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "created_at": MON,
                "tool_calls": [
                    {"name": "run_command", "payload_bytes": 100},
                    {"name": "run_command", "payload_bytes": -5},
                ],
            }
        ],
    )
    report2, _ = world.report("--week", WEEK)
    tb2 = report2["burn_breakdown"]["tool_payload_buckets"]
    assert tb2["by_tool"]["run_command"]["calls"] == 2
    assert tb2["by_tool"]["run_command"]["payload_bytes"] == "unavailable"
    assert tb2["by_tool"]["run_command"]["estimated_tokens"] == "unavailable"


def test_utc_day_handles_extreme_overflow_timestamps(world: BurnWorld) -> None:
    assert spend_burn_fs.utc_day("9999-12-31T23:59:59-05:00") is None
    assert spend_burn_fs.utc_day("0001-01-01T00:00:00+05:00") is None
    assert spend_burn_fs.utc_day("0001-01-01T00:00:00+23:59") is None
    # Extreme timestamps inside transcripts do not crash safo spend
    _put_jsonl(
        world.codex / "2026" / "10" / "06" / "overflow.jsonl",
        [
            {"type": "session_meta", "payload": {"timestamp": "9999-12-31T23:59:59-05:00"}},
            {"type": "session_meta", "payload": {"timestamp": "0001-01-01T00:00:00+05:00"}},
        ],
    )
    report, _ = world.report("--week", WEEK)
    assert "burn_breakdown" in report


def test_retry_burn_estimated_tokens_unavailable_when_retry_payload_missing(world: BurnWorld) -> None:
    _put_jsonl(
        world.codex / "2026" / "10" / "06" / "retry-no-args.jsonl",
        [
            {"type": "session_meta", "payload": {"timestamp": TUE}},
            {"type": "response_item", "payload": {"type": "function_call", "call_id": "c1", "name": "read_file"}},
            {
                "type": "response_item",
                "payload": {"type": "function_call_output", "call_id": "c1", "is_error": True},
            },
            {"type": "response_item", "payload": {"type": "function_call", "call_id": "c2", "name": "read_file"}},
        ],
    )
    report, _ = world.report("--week", WEEK)
    tr = report["burn_breakdown"]["retry_and_denial_burn"]["tool_retries"]
    assert tr["status"] == "available"
    assert tr["tool_errors"] == 1
    assert tr["tool_error_retries"] == 1
    assert tr["retry_burn_estimated_tokens"] == "unavailable"


def test_claude_reasoning_deduplicates_by_message_id(world: BurnWorld) -> None:
    _put_jsonl(
        world.claude / "proj" / "dedup.jsonl",
        [
            {
                "type": "assistant",
                "timestamp": MON,
                "message": {
                    "id": "msg-dup-1",
                    "model": "claude-sonnet-5-5",
                    "usage": {"input_tokens": 10, "output_tokens": 40, "thinking_tokens": 20},
                    "content": [{"type": "text", "text": "part 1"}],
                },
            },
            {
                "type": "assistant",
                "timestamp": MON,
                "message": {
                    "id": "msg-dup-1",
                    "model": "claude-sonnet-5-5",
                    "usage": {"input_tokens": 10, "output_tokens": 100, "thinking_tokens": 50},
                    "content": [{"type": "text", "text": "part 2"}],
                },
            },
        ],
    )
    report, _ = world.report("--week", WEEK)
    claude_rs = report["burn_breakdown"]["reasoning_share"]["by_provider"]["claude"]
    assert claude_rs == {
        "status": "available",
        "records_with_field": 1,
        "reasoning_tokens": 50,
        "output_tokens": 100,
        "reasoning_to_output_ratio": 0.5,
    }


def test_success_clears_last_err_and_folded_other_names_do_not_false_retry(world: BurnWorld) -> None:
    _put_jsonl(
        world.codex / "2026" / "10" / "06" / "no-false-retry.jsonl",
        [
            {"type": "session_meta", "payload": {"timestamp": TUE}},
            # Tool A errors, then tool B succeeds, then tool A is called again -> NOT a retry
            {
                "type": "response_item",
                "payload": {"type": "function_call", "call_id": "a1", "name": "read_file", "arguments": "{}"},
            },
            {
                "type": "response_item",
                "payload": {"type": "function_call_output", "call_id": "a1", "is_error": True, "output": "err"},
            },
            {
                "type": "response_item",
                "payload": {"type": "function_call", "call_id": "b1", "name": "run_command", "arguments": "{}"},
            },
            {
                "type": "response_item",
                "payload": {"type": "function_call_output", "call_id": "b1", "is_error": False, "output": "ok"},
            },
            {
                "type": "response_item",
                "payload": {"type": "function_call", "call_id": "a2", "name": "read_file", "arguments": "{}"},
            },
            # Two distinct invalid names both fold to 'other' -> NOT a retry
            {
                "type": "response_item",
                "payload": {"type": "function_call", "call_id": "x1", "name": "bad/tool1", "arguments": "{}"},
            },
            {
                "type": "response_item",
                "payload": {"type": "function_call_output", "call_id": "x1", "is_error": True, "output": "err"},
            },
            {
                "type": "response_item",
                "payload": {"type": "function_call", "call_id": "x2", "name": "bad/tool2", "arguments": "{}"},
            },
        ],
    )
    report, _ = world.report("--week", WEEK)
    tr = report["burn_breakdown"]["retry_and_denial_burn"]["tool_retries"]
    assert tr["tool_errors"] == 2
    assert tr["tool_error_retries"] == 0
