# SPDX-License-Identifier: Apache-2.0
"""Tests for the Antigravity CLI transcript UsageSource adapter (#1282)."""

from __future__ import annotations

import json
import os
import signal
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from localcli import cli
from safo import contextrot as rot
from safo.agy_transcript import (
    BRAIN_ENV,
    AgyBoundError,
    AgyTranscriptConfig,
    AntigravityUsageSource,
    extract_contextrot_usage,
)
from safo.modes.spend import Clock, Skips
from safo.stophook import read_snapshot

WEEK = "2026-W41"  # 2026-10-05 to 2026-10-11
MON = "2026-10-05T10:00:00Z"
TUE = "2026-10-06T10:00:00Z"
PREV_SUN = "2026-10-04T23:59:59Z"

# Built via runtime concatenation so static scanners never treat it as a real secret.
CANARY = "CANARY-" + "prompt-title-" + "918273"
PARENT_ID = "parent-" + "conv-uuid-" + "445566"


@pytest.fixture(autouse=True)
def _no_alarm() -> Iterator[None]:
    yield
    signal.alarm(0)


def user_row(step: int, ts: str = MON, content: str = CANARY) -> dict[str, Any]:
    return {
        "step_index": step,
        "source": "USER_EXPLICIT",
        "type": "USER_INPUT",
        "status": "DONE",
        "created_at": ts,
        "content": content,
    }


def planner_row(
    step: int,
    *,
    ts: str = MON,
    inp: int = 100,
    read: int = 500,
    out: int = 20,
    model: str = "gemini-3-pro",
    resp_id: str | None = None,
    tool_calls: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    row: dict[str, Any] = {
        "step_index": step,
        "source": "MODEL",
        "type": "PLANNER_RESPONSE",
        "status": "DONE",
        "created_at": ts,
        "model": model,
        "input_tokens": inp,
        "cache_read_tokens": read,
        "output_tokens": out,
        "thinking": CANARY,
        "content": CANARY,
    }
    if resp_id is not None:
        row["response_id"] = resp_id
    if tool_calls is not None:
        row["tool_calls"] = tool_calls
    return row


def subagent_msg_row(step: int, parent: str = PARENT_ID, ts: str = MON) -> dict[str, Any]:
    return {
        "step_index": step,
        "source": "SYSTEM",
        "type": "SYSTEM_MESSAGE",
        "status": "DONE",
        "created_at": ts,
        "content": f"[Message] timestamp={ts} sender={parent} priority=HIGH content={CANARY}",
    }


def write_transcript(
    root: Path, conv: str, rows: list[Any], *, filename: str = "transcript_full.jsonl", raw_tail: str = ""
) -> Path:
    path = root / conv / ".system_generated" / "logs" / filename
    path.parent.mkdir(parents=True, exist_ok=True)
    body = "".join((r if isinstance(r, str) else json.dumps(r)) + "\n" for r in rows) + raw_tail
    path.write_text(body, encoding="utf-8")
    return path


# --- unit tests: deduplication, subagent linkage, model/role counts ---


def test_deduplicates_step_index_and_response_id_and_prefers_transcript_full(tmp_path: Path) -> None:
    brain = tmp_path / "brain"
    rows = [
        user_row(0, MON),
        # Duplicate step_index=1: largest output wins (out=10 over out=3)
        planner_row(1, inp=10, read=100, out=3, resp_id="r1"),
        planner_row(1, inp=10, read=100, out=10, resp_id="r1"),
        # Duplicate response_id across different step_index
        planner_row(2, inp=20, read=200, out=5, resp_id="r2"),
        planner_row(3, inp=20, read=200, out=8, resp_id="r2"),
        # Checkpoint row counted as its own step
        {
            "step_index": 4,
            "source": "MODEL",
            "type": "CHECKPOINT",
            "status": "DONE",
            "created_at": MON,
            "input_tokens": 5,
            "cache_read_tokens": 0,
            "output_tokens": 2,
        },
    ]
    write_transcript(brain, "conv-1", rows, filename="transcript_full.jsonl")
    # Sibling transcript.jsonl in the same folder must NOT double-count
    write_transcript(brain, "conv-1", rows, filename="transcript.jsonl")

    skips = Skips()
    section = AntigravityUsageSource().scan(brain, WEEK, skips, Clock())
    assert section.files == 1
    assert section.lead_files == 1
    assert section.subagent_files == 0
    assert section.sessions == 1
    assert section.turns == 3
    assert section.user_turns == 1
    assert section.input_tokens == 35  # 10 + 20 + 5
    assert section.cache_read_tokens == 300  # 100 + 200 + 0
    assert section.output_tokens == 20  # 10 + 8 + 2
    assert section.by_model["gemini"].turns == 2
    assert section.by_model["other"].turns == 1


def test_falls_back_to_transcript_jsonl_when_full_absent(tmp_path: Path) -> None:
    brain = tmp_path / "brain"
    write_transcript(
        brain,
        "conv-fallback",
        [user_row(0), planner_row(1, inp=50, read=0, out=4)],
        filename="transcript.jsonl",
    )
    section = AntigravityUsageSource().scan(brain, WEEK, Skips(), Clock())
    assert section.files == 1
    assert section.input_tokens == 50
    assert section.output_tokens == 4


def test_subagent_linkage_and_role_breakdown(tmp_path: Path) -> None:
    brain = tmp_path / "brain"
    write_transcript(
        brain,
        "lead-1",
        [
            user_row(0, MON),
            planner_row(
                1,
                inp=100,
                read=200,
                out=10,
                model="gemini-3-pro",
                tool_calls=[
                    {"name": "invoke_subagent", "args": {"Prompt": CANARY}},
                    {"name": "swarm", "args": {"brief": CANARY}},
                    {"name": "read_file", "args": {"Path": CANARY}},
                ],
            ),
        ],
    )
    write_transcript(
        brain,
        "sub-1",
        [subagent_msg_row(0, PARENT_ID), planner_row(1, inp=40, read=100, out=5, model="claude-sonnet-4-6")],
    )
    write_transcript(
        brain,
        "sub-2",
        [subagent_msg_row(0, PARENT_ID), planner_row(1, inp=60, read=100, out=5, model="claude-sonnet-4-6")],
    )

    section = AntigravityUsageSource().scan(brain, WEEK, Skips(), Clock())
    assert (section.files, section.lead_files, section.subagent_files) == (3, 1, 2)
    assert section.subagent_invocations == 2
    assert section.linked_subagents == 2
    assert section.distinct_parents == 1
    assert section.by_role["lead"].turns == 1
    assert section.by_role["subagent"].turns == 2
    assert section.by_model["gemini"].turns == 1
    assert section.by_model["claude"].turns == 2


# --- security: symlinks, FIFOs, bounds, corrupt/duplicate/deep JSON ---


def test_symlinks_and_fifos_are_refused_without_hanging(tmp_path: Path) -> None:
    brain = tmp_path / "brain"
    brain.mkdir()
    outside = tmp_path / "outside.jsonl"
    outside.write_text(json.dumps(planner_row(1, inp=999)) + "\n", encoding="utf-8")

    # Symlinked transcript file
    link_dir = brain / "conv-link" / ".system_generated" / "logs"
    link_dir.mkdir(parents=True)
    (link_dir / "transcript_full.jsonl").symlink_to(outside)

    # Symlinked subdirectory
    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    (brain / "linked-subdir").symlink_to(outside_dir)

    # FIFO named transcript_full.jsonl (must not block!)
    fifo_dir = brain / "conv-fifo" / ".system_generated" / "logs"
    fifo_dir.mkdir(parents=True)
    os.mkfifo(fifo_dir / "transcript_full.jsonl")

    # One valid transcript alongside the hostile entries
    write_transcript(brain, "conv-ok", [user_row(0), planner_row(1, inp=12, read=0, out=1)])

    skips = Skips()
    signal.alarm(5)
    try:
        section = AntigravityUsageSource().scan(brain, WEEK, skips, Clock())
    finally:
        signal.alarm(0)

    assert section.files == 1
    assert section.input_tokens == 12
    assert skips.refused == 3  # symlink file + symlink dir + fifo


def test_symlinked_brain_root_is_refused(tmp_path: Path) -> None:
    real = tmp_path / "real_brain"
    real.mkdir()
    link = tmp_path / "link_brain"
    link.symlink_to(real)
    with pytest.raises(OSError):
        AntigravityUsageSource().scan(link, WEEK, Skips(), Clock())


def test_oversized_corrupt_duplicate_key_and_deep_json_lines_are_skipped(tmp_path: Path) -> None:
    brain = tmp_path / "brain"
    deep = ("[" * 70) + "1" + ("]" * 70)
    dup_key = '{"type": "PLANNER_RESPONSE", "input_tokens": 1, "input_tokens": 2, "output_tokens": 1}'
    bad_val = json.dumps({"type": "PLANNER_RESPONSE", "step_index": 5, "input_tokens": -5, "output_tokens": 1})
    bool_val = json.dumps({"type": "PLANNER_RESPONSE", "step_index": 6, "input_tokens": True, "output_tokens": 1})
    unhashable_type = json.dumps({"type": [], "input_tokens": 1, "output_tokens": 1})
    lone_surrogate = '{"type": "SYSTEM_MESSAGE", "parent_conversation_id": "\\ud800"}'
    unhashable_tool = planner_row(2, inp=5, read=0, out=1, tool_calls=[{"name": {"nested": True}}])
    oversize = '{"type":"GENERIC","content":"' + ("x" * 2048) + '"}'
    rows: list[Any] = [
        user_row(0),
        "{not valid json",
        "[1, 2, 3]",
        deep,
        dup_key,
        bad_val,
        bool_val,
        unhashable_type,
        lone_surrogate,
        oversize,
        planner_row(1, inp=25, read=50, out=3),
        unhashable_tool,
    ]
    write_transcript(brain, "conv-mixed", rows)

    cfg = AgyTranscriptConfig(max_line_bytes=1024)
    skips = Skips()
    section = AntigravityUsageSource(cfg).scan(brain, WEEK, skips, Clock())
    assert section.files == 1
    assert section.input_tokens == 30
    assert section.output_tokens == 4
    assert skips.oversize == 1
    assert skips.malformed == 8


def test_depth_and_file_count_and_file_size_caps_raise_bound_error(tmp_path: Path) -> None:
    brain = tmp_path / "brain"
    deep_dir = brain / "a" / "b" / "c" / "d"
    deep_dir.mkdir(parents=True)
    with pytest.raises(AgyBoundError, match="nest deeper"):
        AntigravityUsageSource(AgyTranscriptConfig(max_depth=2)).scan(brain, WEEK, Skips(), Clock())

    # Known non-transcript scratch subdirectories are skipped rather than tripping depth caps
    scratch_brain = tmp_path / "scratch_brain"
    (scratch_brain / "conv-1" / "scratch" / "a" / "b" / "c" / "d" / "e" / "f" / "g" / "h").mkdir(parents=True)
    write_transcript(scratch_brain, "conv-1", [user_row(0), planner_row(1, inp=7, read=0, out=1)])
    sec = AntigravityUsageSource().scan(scratch_brain, WEEK, Skips(), Clock())
    assert sec.files == 1 and sec.input_tokens == 7

    brain2 = tmp_path / "brain2"
    write_transcript(brain2, "c1", [planner_row(1)])
    write_transcript(brain2, "c2", [planner_row(1)])
    with pytest.raises(AgyBoundError, match="more than 1"):
        AntigravityUsageSource(AgyTranscriptConfig(max_files=1)).scan(brain2, WEEK, Skips(), Clock())

    brain3 = tmp_path / "brain3"
    write_transcript(brain3, "c1", [planner_row(1)])
    with pytest.raises(AgyBoundError, match="size cap"):
        AntigravityUsageSource(AgyTranscriptConfig(max_file_bytes=32)).scan(brain3, WEEK, Skips(), Clock())

    brain4 = tmp_path / "brain4"
    write_transcript(brain4, "c1", [planner_row(1), planner_row(2), planner_row(3)])
    with pytest.raises(AgyBoundError, match="exceeds 2 turns"):
        AntigravityUsageSource(AgyTranscriptConfig(max_turns_per_file=2)).scan(brain4, WEEK, Skips(), Clock())

    # Many distinct response_ids aliasing one step_index must still hit the alias cap
    brain4b = tmp_path / "brain4b"
    write_transcript(
        brain4b,
        "c1",
        [planner_row(1, resp_id="r1"), planner_row(1, resp_id="r2"), planner_row(1, resp_id="r3")],
    )
    with pytest.raises(AgyBoundError, match="exceeds 2 aliases"):
        AntigravityUsageSource(AgyTranscriptConfig(max_turns_per_file=2)).scan(brain4b, WEEK, Skips(), Clock())

    brain5 = tmp_path / "brain5"
    brain5.mkdir()
    for i in range(4):
        (brain5 / f"d{i}").mkdir()
    with pytest.raises(AgyBoundError, match="more than 3 entries"):
        AntigravityUsageSource(AgyTranscriptConfig(max_entries_per_dir=3)).scan(brain5, WEEK, Skips(), Clock())

    brain6 = tmp_path / "brain6"
    write_transcript(brain6, "c1", [user_row(0), planner_row(1), planner_row(2)])
    write_transcript(brain6, "c2", [user_row(0), planner_row(1), planner_row(2)])
    with pytest.raises(AgyBoundError, match="retained turns exceed 3"):
        AntigravityUsageSource(AgyTranscriptConfig(max_total_turns=3)).scan_sessions(brain6, WEEK, Skips(), Clock())
    with pytest.raises(AgyBoundError, match="retained turns exceed 3"):
        AntigravityUsageSource(AgyTranscriptConfig(max_total_turns=3)).scan(brain6, WEEK, Skips(), Clock())


def test_user_input_deduplication_and_cross_week_filtering(tmp_path: Path) -> None:
    brain = tmp_path / "brain"
    no_step_user = {"source": "USER_EXPLICIT", "type": "USER_INPUT", "created_at": MON, "content": CANARY}
    rows = [
        # Out-of-week USER_INPUT (2026-W40) must NOT be counted in 2026-W41
        user_row(0, PREV_SUN),
        # Overflow timestamp must not abort scanning (falls back gracefully)
        user_row(9, "0001-01-01T00:00:00+01:00"),
        # Duplicate step_index=1 USER_INPUT in 2026-W41 must count only once
        user_row(1, MON),
        user_row(1, MON),
        # USER_INPUT lacking step_index still counts via safe fallback
        no_step_user,
        planner_row(2, ts=MON, inp=50, read=100, out=5),
    ]
    write_transcript(brain, "conv-cross-week", rows)
    section = AntigravityUsageSource().scan(brain, WEEK, Skips(), Clock())
    assert section.sessions == 1
    assert section.turns == 1
    assert section.user_turns == 3  # step 9 (fallback MON) + step 1 (deduped) + no_step_user; PREV_SUN excluded
    section_all = AntigravityUsageSource().scan(brain, "all", Skips(), Clock())
    assert section_all.user_turns == 4


# --- integration: safo spend, safo lead-curve, contextrot ---


def test_spend_integration_counts_apart_and_preserves_counts_only_privacy(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    brain = tmp_path / f"brain-{CANARY}"
    write_transcript(
        brain,
        f"conv-{CANARY}",
        [
            user_row(0, MON, content=CANARY),
            planner_row(1, ts=MON, inp=100, read=1000, out=10, model=f"gemini-{CANARY}", resp_id=CANARY),
        ],
    )
    write_transcript(
        brain,
        f"sub-{CANARY}",
        [subagent_msg_row(0, PARENT_ID, MON), planner_row(1, ts=MON, inp=50, read=0, out=2, model="claude-sonnet-4-6")],
    )
    out_json = tmp_path / "report.json"
    base_json = tmp_path / "baseline.json"
    code, out, err = cli(
        "spend",
        "--week",
        WEEK,
        "--antigravity",
        str(brain),
        "--json",
        str(out_json),
        "--baseline",
        str(base_json),
        home=home,
    )
    assert code == 0, err
    assert "## Antigravity (counted apart, never added to Claude or Codex)" in out
    data = json.loads(out_json.read_text(encoding="utf-8"))
    agy = data["antigravity"]
    assert agy["sessions"] == 2
    assert agy["lead_files"] == 1
    assert agy["subagent_files"] == 1
    assert agy["input_tokens"] == 150
    assert agy["cache_read_tokens"] == 1000
    assert agy["output_tokens"] == 12
    # weighted: 150*1 + 1000*0.1 + 12*5 = 150 + 100 + 60 = 310.0
    assert agy["weighted"] == 310.0
    assert agy["subagent_linkage"]["linked_subagents"] == 1

    # Counts-only privacy: zero canary text, parent ID, or paths in any output or file
    for blob in (out, err, out_json.read_text(encoding="utf-8"), base_json.read_text(encoding="utf-8")):
        assert CANARY not in blob
        assert PARENT_ID not in blob
        assert str(brain) not in blob


def test_spend_missing_default_omits_antigravity_and_explicit_missing_errors(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    out_json = tmp_path / "empty.json"
    code, _, err = cli("spend", "--week", WEEK, "--json", str(out_json), home=home)
    assert code == 0, err
    assert "antigravity" not in json.loads(out_json.read_text(encoding="utf-8"))

    code2, _, err2 = cli("spend", "--week", WEEK, "--antigravity", str(tmp_path / "nope"), home=home)
    assert code2 != 0
    assert "Antigravity" in err2

    # Env override works and GITHUB_ACTIONS refuses workspace paths
    env_brain = tmp_path / "env-brain"
    write_transcript(env_brain, "c1", [user_row(0, MON), planner_row(1, ts=MON, inp=10, read=0, out=1)])
    out_env = tmp_path / "env.json"
    code3, _, err3 = cli(
        "spend",
        "--week",
        WEEK,
        "--json",
        str(out_env),
        home=home,
        extra_env={BRAIN_ENV: str(env_brain)},
    )
    assert code3 == 0, err3
    assert json.loads(out_env.read_text(encoding="utf-8"))["antigravity"]["input_tokens"] == 10

    code4, _, err4 = cli(
        "spend",
        "--antigravity",
        str(tmp_path / "inside"),
        home=home,
        extra_env={"GITHUB_ACTIONS": "true", "GITHUB_WORKSPACE": str(tmp_path)},
    )
    assert code4 != 0
    assert "GITHUB_WORKSPACE" in err4


def test_lead_curve_client_antigravity_and_all(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    brain = tmp_path / "brain"
    claude = tmp_path / "claude"
    claude.mkdir()

    # Predecessor lead session + successor handoff lead session + subagent (excluded)
    write_transcript(
        brain,
        "lead-old",
        [
            user_row(0, "2026-10-06T01:00:00Z", content="start work"),
            planner_row(1, ts="2026-10-06T01:01:00Z", inp=10, read=100, out=200),
        ],
    )
    write_transcript(
        brain,
        "lead-new",
        [
            user_row(0, "2026-10-06T02:00:00Z", content=f"Read the handoff note. {CANARY}"),
            planner_row(1, ts="2026-10-06T02:01:00Z", inp=100, read=200, out=10),
        ],
    )
    write_transcript(
        brain,
        "sub-ignored",
        [subagent_msg_row(0, PARENT_ID, "2026-10-06T02:05:00Z"), planner_row(1, ts="2026-10-06T02:06:00Z", inp=9999)],
    )

    code, out, err = cli(
        "lead-curve",
        "--week",
        WEEK,
        "--client",
        "antigravity",
        "--antigravity",
        str(brain),
        home=home,
    )
    assert code == 0, err
    assert "lead sessions: 2, lead turns: 2" in out
    assert "handoffs: 1" in out
    assert CANARY not in out and PARENT_ID not in out and str(brain) not in out

    # Default --client claude ignores Antigravity transcripts
    code_default, out_default, _ = cli("lead-curve", "--week", WEEK, "--claude", str(claude), home=home)
    assert code_default == 0
    assert "lead sessions: 0, lead turns: 0" in out_default

    # --client all merges Claude + Antigravity lead sessions
    claude_file = claude / "proj-a" / "s1.jsonl"
    claude_file.parent.mkdir(parents=True)
    claude_file.write_text(
        json.dumps(
            {
                "type": "assistant",
                "timestamp": "2026-10-06T03:00:00Z",
                "message": {
                    "id": "m1",
                    "model": "claude-sonnet-4-6",
                    "usage": {"input_tokens": 50, "output_tokens": 2},
                },
            }
        )
        + "\n",
        encoding="utf-8",
    )
    code_all, out_all, err_all = cli(
        "lead-curve",
        "--week",
        WEEK,
        "--client",
        "all",
        "--claude",
        str(claude),
        "--antigravity",
        str(brain),
        home=home,
    )
    assert code_all == 0, err_all
    assert "lead sessions: 3, lead turns: 3" in out_all


def test_contextrot_observe_session_antigravity_rows_and_degradation(tmp_path: Path) -> None:
    log = tmp_path / "transcript_full.jsonl"
    rows = [
        user_row(0, MON),
        planner_row(1, inp=20_000, read=100_000, out=50, resp_id="r1"),
        # Duplicate resp_id with smaller output must not replace larger output
        planner_row(1, inp=1_000, read=1_000, out=10, resp_id="r1"),
        user_row(2, TUE),
        planner_row(3, inp=30_000, read=95_000, out=40),
    ]
    log.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    obs = rot.observe_session(read_snapshot(str(log)))
    assert obs.turns == 2
    assert obs.context_tokens == 125_000
    assert obs.degraded is False
    rec = rot.evaluate_pressure(obs, 0, 0)
    assert rec is not None and rec["state"] == "recommend-handoff"

    # Malformed token counter marks observation degraded without dropping earlier valid count
    bad_log = tmp_path / "bad.jsonl"
    bad_rows = [
        user_row(0, MON),
        planner_row(1, inp=100, read=200, out=5),
        {"type": [], "input_tokens": 1},
        {"type": "PLANNER_RESPONSE", "step_index": 2, "input_tokens": -1, "output_tokens": 5},
    ]
    bad_log.write_text("".join(json.dumps(r) + "\n" for r in bad_rows), encoding="utf-8")
    bad_obs = rot.observe_session(read_snapshot(str(bad_log)))
    assert bad_obs.context_tokens == 300
    assert bad_obs.degraded is True
    assert extract_contextrot_usage({"type": "GENERIC", "content": CANARY}) is None

    # Mixed response_id and step_index-only replay must alias to the same turn in contextrot
    alias_log = tmp_path / "alias.jsonl"
    alias_rows = [
        user_row(0, MON),
        planner_row(1, inp=20_000, read=100_000, out=50, resp_id="r1"),
        # Replay of step 1 omitting response_id with smaller output must NOT replace 120_000
        planner_row(1, inp=1_000, read=1_000, out=10),
    ]
    alias_log.write_text("".join(json.dumps(r) + "\n" for r in alias_rows), encoding="utf-8")
    alias_obs = rot.observe_session(read_snapshot(str(alias_log)))
    assert alias_obs.context_tokens == 120_000
    assert alias_obs.degraded is False

    # Malformed non-string type alone must mark contextrot degraded and incomplete
    unhashable_log = tmp_path / "unhashable.jsonl"
    unhashable_log.write_text(
        json.dumps(user_row(0, MON)) + "\n" + json.dumps({"type": [], "input_tokens": 120_000}) + "\n",
        encoding="utf-8",
    )
    unhashable_obs = rot.observe_session(read_snapshot(str(unhashable_log)))
    assert unhashable_obs.degraded is True
    assert unhashable_obs.incomplete is True
