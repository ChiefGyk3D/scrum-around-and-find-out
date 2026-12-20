# SPDX-License-Identifier: Apache-2.0
"""Pressure measurements, persistence and advisory delivery through the local hook entry points."""

from __future__ import annotations

import datetime as dt
import io
import json
import os
import stat
from pathlib import Path
from typing import Any

import pytest

from hooksdata import agents_file, hooks
from meterdata import NOW
from safo import contextrot as rot
from safo.context import LocalContext
from safo.stophook import MAX_LINE_BYTES, TAIL_BYTES, read_snapshot

PROMPT = {"type": "user", "message": {"content": "private compact compaction /compact"}}
START = {"hook_event_name": "SessionStart", "session_id": "one", "source": "startup"}
STOP = {"hook_event_name": "Stop", "session_id": "one", "last_assistant_message": "private reply"}


def usage(tokens: Any, ident: str = "private-id", output: int = 1) -> dict[str, Any]:
    counts = {"input_tokens": tokens, "output_tokens": output}
    return {"type": "assistant", "message": {"id": ident, "usage": counts, "content": "private reply"}}


def append(path: Path, *rows: Any) -> None:
    with path.open("a") as stream:
        for row in rows:
            print(json.dumps(row), file=stream)


def context(home: Path, minutes: int = 0) -> LocalContext:
    return LocalContext(io.StringIO(), {"HOME": str(home)}, NOW + dt.timedelta(minutes=minutes))


def state(home: Path) -> Path:
    return home / ".local/state/safo/hooks/contextrot/one.json"


def stop(home: Path, path: Path, minutes: int = 0) -> str:
    return rot.stop_message(context(home, minutes), STOP, lambda: read_snapshot(str(path)))


def test_thresholds_and_handoff() -> None:
    assert rot.evaluate_pressure(rot.Observation(1, 119999), 0, 0) is None
    assert rot.evaluate_pressure(rot.Observation(119, None), 0, 99999) is None
    assert rot.evaluate_pressure(rot.Observation(120, None), 0, 239) is None
    assert rot.evaluate_pressure(rot.Observation(120, None), 0, 240)
    result = rot.evaluate_pressure(rot.Observation(1, 120000), 0, 0)
    assert result == {
        "state": "recommend-handoff",
        "reasons": ["120,000 context tokens"],
        "compactions": 0,
        "elapsed_minutes": 0,
        "context_tokens": 120000,
        "transcript_bytes": 0,
        "handoff_fields": ["issue", "completed", "remaining", "decisions", "verification", "next_action"],
    }
    text = rot.format_handoff(result)
    assert "fresh session" in text and "structured handoff" in text and "%" not in text and "\u2014" not in text
    assert rot.evaluate_pressure(rot.Observation(1, 69999), 0, 0, context_window=100000) is None
    ratio = rot.evaluate_pressure(rot.Observation(1, 70000), 0, 0, context_window=100000)
    assert ratio and "70%" in rot.format_handoff(ratio)
    assert rot.evaluate_pressure(rot.Observation(0, None, transcript_bytes=10_485_759), 0, 0) is None
    sized = rot.evaluate_pressure(rot.Observation(0, None, transcript_bytes=10_485_760), 0, 0)
    assert sized and "10,485,760 transcript bytes" in rot.format_handoff(sized)
    limits = rot.Thresholds.from_env({"SAFO_CONTEXT_TOKENS": "300", "SAFO_CONTEXT_TRANSCRIPT_BYTES": "4096"})
    assert rot.evaluate_pressure(rot.Observation(0, 300), 0, 0, limits=limits)
    assert rot.evaluate_pressure(rot.Observation(0, None, transcript_bytes=4096), 0, 0, limits=limits)


def test_stop_uses_configured_window_below_absolute_threshold(tmp_path: Path) -> None:
    path = tmp_path / "log"
    append(path, PROMPT, usage(70_000))
    event = json.dumps({**STOP, "transcript_path": str(path)})
    args = ("stop", "--agents", str(agents_file(tmp_path / "agents.yaml")))
    code, out, err = hooks(*args, home=tmp_path, stdin=event)
    assert (code, err) == (0, "")
    assert "fresh session" not in out
    code, out, err = hooks(*args, home=tmp_path, stdin=event, env={"SAFO_CONTEXT_WINDOW": "100000"})
    assert (code, err) == (0, "")
    assert "70% of context used" in json.loads(out)["systemMessage"]
    assert "fresh session" in out


@pytest.mark.parametrize("value", ["0", "-1", "unknown"])
def test_invalid_window_is_rejected(value: str) -> None:
    with pytest.raises(ValueError, match="invalid context threshold"):
        rot.Thresholds.from_env({"SAFO_CONTEXT_WINDOW": value})


def test_filtered_turns_and_latest_streamed_usage(tmp_path: Path) -> None:
    path = tmp_path / "log"
    last = usage(119990, "last", 10)
    last["message"]["usage"].update(cache_read_input_tokens=7, cache_creation_input_tokens=3)
    append(
        path,
        PROMPT,
        {"type": "user", "message": {"content": [{"type": "tool_result"}]}},
        *({**PROMPT, flag: True} for flag in ("isMeta", "isSidechain", "isSynthetic", "isCompactSummary")),
        usage(400000),
        usage(5, output=8),
        last,
        usage(4, "last", 1),
        {**usage(1, "side"), "isSidechain": True},
        {**usage(2, "meta"), "isMeta": True},
        {"type": "token_count", "total_token_usage": 4000000},
    )
    assert rot.observe_session(read_snapshot(str(path))) == rot.Observation(
        1, 120000, transcript_bytes=path.stat().st_size
    )


@pytest.mark.parametrize("bad", [True, -1, None, 0.5, "100", 2**65])
def test_invalid_usage_cannot_replace_valid_measurement(tmp_path: Path, bad: Any) -> None:
    path = tmp_path / "log"
    append(path, usage(3), usage(bad, "bad"))
    assert rot.observe_session(read_snapshot(str(path))) == rot.Observation(
        0, 3, True, transcript_bytes=path.stat().st_size
    )


def test_private_state_duplicate_stop_and_debounce(tmp_path: Path) -> None:
    path = tmp_path / "log"
    rot.record_start(context(tmp_path), START)
    append(path, PROMPT, usage(119999))
    assert stop(tmp_path, path) == ""
    append(path, usage(120000, "high"))
    assert "fresh session" in stop(tmp_path, path)
    saved = state(tmp_path)
    before = saved.read_bytes()
    assert stop(tmp_path, path) == "" and saved.read_bytes() == before
    append(path, *([PROMPT] * 19))
    assert stop(tmp_path, path) == ""
    append(path, PROMPT)
    assert "fresh session" in stop(tmp_path, path)
    assert stat.S_IMODE(saved.stat().st_mode) == 0o600
    assert stat.S_IMODE(saved.parent.stat().st_mode) == 0o700
    assert list(saved.parent.iterdir()) == [saved]
    assert "private" not in saved.read_text() and str(path) not in saved.read_text()
    data = json.loads(saved.read_text())
    assert data["compactions"] == 0 and data["turns"] == data["last_warning"] == 21


def test_verified_compaction_checkpoints(tmp_path: Path) -> None:
    path = tmp_path / "log"
    rot.record_start(context(tmp_path), START)
    event = {**START, "source": "compact", "transcript_path": str(path)}
    append(path, PROMPT, usage(120001))
    rot.record_start(context(tmp_path), {**event, "hook_event_name": "Stop"})
    rot.record_start(context(tmp_path), {**event, "source": "resume"})
    assert json.loads(state(tmp_path).read_text())["compactions"] == 0
    for minute in (2, 4):
        append(path, PROMPT)
        rot.record_start(context(tmp_path, minute), event)
        rot.record_start(context(tmp_path, minute), event)
    append(path, PROMPT, usage(50))
    assert stop(tmp_path, path, 239) == ""
    assert "2 compactions" in stop(tmp_path, path, 240)
    assert json.loads(state(tmp_path).read_text())["turns"] == 1


def test_stops_before_session_start_do_not_share_a_cursor(tmp_path: Path) -> None:
    path = tmp_path / "log"
    append(path, PROMPT, usage(4))
    assert stop(tmp_path, path) == ""
    path.write_bytes(b"")
    append(path, PROMPT)
    assert stop(tmp_path, path) == ""
    assert not state(tmp_path).exists()


@pytest.mark.parametrize("fault", ["rotate", "truncate", "partial", "corrupt", "fifo", "link"])
def test_bad_transcript_visible_and_nonblocking(tmp_path: Path, fault: str) -> None:
    rot.record_start(context(tmp_path), START)
    path = tmp_path / "log"
    append(path, PROMPT, usage(4))
    assert stop(tmp_path, path) == ""
    if fault == "truncate":
        path.write_bytes(b"")
    elif fault in ("partial", "corrupt"):
        with path.open("ab") as stream:
            stream.write(b'{"private":' + (b"\n" if fault == "corrupt" else b""))
    else:
        old = path.rename(tmp_path / "old")
        if fault == "link":
            path.symlink_to(old)
        elif fault == "fifo":
            os.mkfifo(path)
        else:
            append(path, PROMPT, usage(150000))
    event = json.dumps({**STOP, "transcript_path": str(path)})
    code, out, _ = hooks("stop", "--agents", str(tmp_path / "missing"), home=tmp_path, stdin=event)
    assert code == 0 and set(json.loads(out)) == {"systemMessage"}
    assert "context" in out and "degraded" in out and "private" not in out and "fresh session" not in out


@pytest.mark.parametrize("fault", ["duplicate", "oversize", "link", "fifo", "mode", "extra"])
def test_reject_bad_state_without_replacing_it(tmp_path: Path, fault: str) -> None:
    rot.record_start(context(tmp_path), START)
    saved = state(tmp_path)
    if fault in ("link", "fifo"):
        old = saved.rename(tmp_path / "old")
        if fault == "link":
            saved.symlink_to(old)
        else:
            os.mkfifo(saved)
    elif fault == "mode":
        saved.chmod(0o644)
    elif fault == "extra":
        saved.write_text(json.dumps({**json.loads(saved.read_text()), "prompt": "private"}))
    elif fault == "duplicate":
        saved.write_text('{"turns":0,' + saved.read_text()[1:])
    else:
        saved.write_bytes(b" " * (rot.STATE_LIMIT + 1))
    before = saved.lstat()
    with pytest.raises((ValueError, OSError)):
        rot.record_start(context(tmp_path), START)
    assert saved.lstat().st_ino == before.st_ino


def test_limits_and_incomplete_tail(tmp_path: Path) -> None:
    path = tmp_path / "log"
    path.write_bytes(b"x" * TAIL_BYTES + b"\n")
    append(path, *([PROMPT] * 2001))
    with path.open("ab") as stream:
        stream.write(json.dumps(usage(200000)).encode())
    snapshot = read_snapshot(str(path))
    assert snapshot.start >= snapshot.size - TAIL_BYTES
    observed = rot.observe_session(snapshot)
    assert observed.degraded and observed.turns <= 2000 and observed.context_tokens is None


def test_first_snapshot_lost_prefix_is_durably_incomplete_until_session_start(tmp_path: Path) -> None:
    path = tmp_path / "log"
    path.write_bytes(b"x" * TAIL_BYTES + b"\n")
    append(path, *([PROMPT] * 3))
    snapshot = read_snapshot(str(path))
    assert snapshot.start > 0
    seen = rot.observe_session(snapshot, 0)
    assert seen.degraded and seen.incomplete
    rot.record_start(context(tmp_path), START)
    assert "degraded" in stop(tmp_path, path)
    assert json.loads(state(tmp_path).read_text())["degraded"] is True
    append(path, PROMPT)
    assert "degraded" in stop(tmp_path, path)
    assert json.loads(state(tmp_path).read_text())["degraded"] is True
    rot.record_start(context(tmp_path), START)
    assert json.loads(state(tmp_path).read_text())["degraded"] is True
    append(path, PROMPT)
    assert "degraded" in stop(tmp_path, path)
    fresh = {**START, "session_id": "fresh-session"}
    rot.record_start(context(tmp_path), fresh)
    fresh_state = state(tmp_path).with_name("fresh-session.json")
    assert json.loads(fresh_state.read_text())["degraded"] is False
    clean_path = tmp_path / "clean"
    append(clean_path, PROMPT)
    clean = rot.stop_message(
        context(tmp_path), {**STOP, "session_id": "fresh-session"}, lambda: read_snapshot(str(clean_path))
    )
    assert clean == ""


def test_transcript_replacement_latches_degraded(tmp_path: Path) -> None:
    path = tmp_path / "log"
    append(path, PROMPT)
    rot.record_start(context(tmp_path), START)
    assert stop(tmp_path, path) == ""
    other = tmp_path / "other"
    append(other, PROMPT)
    other.replace(path)
    assert "degraded" in stop(tmp_path, path)
    assert json.loads(state(tmp_path).read_text())["degraded"] is True
    append(path, PROMPT)
    assert "degraded" in stop(tmp_path, path)
    assert json.loads(state(tmp_path).read_text())["degraded"] is True


def test_untracked_first_snapshot_at_zero_is_clean_and_stateless(tmp_path: Path) -> None:
    path = tmp_path / "log"
    append(path, PROMPT)
    snapshot = read_snapshot(str(path))
    assert snapshot.start == 0
    assert not rot.observe_session(snapshot, 0).incomplete
    assert stop(tmp_path, path) == "" and not state(tmp_path).exists()


def test_oversized_row_marks_incomplete_and_persists(tmp_path: Path) -> None:
    path = tmp_path / "log"
    append(path, PROMPT)
    with path.open("ab") as stream:
        stream.write(b"x" * (MAX_LINE_BYTES + 1) + b"\n")
    append(path, PROMPT)
    seen = rot.observe_session(read_snapshot(str(path)))
    assert seen.degraded and seen.incomplete and seen.turns == 2
    rot.record_start(context(tmp_path), START)
    assert "degraded" in stop(tmp_path, path)
    assert json.loads(state(tmp_path).read_text())["degraded"] is True
    append(path, PROMPT)
    assert "degraded" in stop(tmp_path, path)


def test_probe_failure_is_visible_and_stop_advice_survives_config_error(tmp_path: Path) -> None:
    args = ("--agents", str(tmp_path / "missing"))
    code, _, _ = hooks("probe", *args, home=tmp_path, stdin=json.dumps(START))
    assert code == 0 and state(tmp_path).exists()
    bad = json.dumps({**START, "session_id": "../bad"})
    code, out, _ = hooks("probe", *args, home=tmp_path, stdin=bad)
    assert code == 0 and "context tracking degraded" in json.loads(out)["systemMessage"]
    path = tmp_path / "log"
    append(path, PROMPT, usage(120000))
    event = json.dumps({**STOP, "transcript_path": str(path)})
    code, out, _ = hooks("stop", *args, home=tmp_path, stdin=event)
    assert code == 0 and set(json.loads(out)) == {"systemMessage"}
    assert "fresh session" in out and "degraded" in out and "private" not in out


def test_distinct_compact_events_without_a_transcript(tmp_path: Path) -> None:
    for event in ("a", "a", "b", "b"):
        rot.record_start(context(tmp_path), {**START, "source": "compact", "event_id": event})
    assert json.loads(state(tmp_path).read_text())["compactions"] == 2


def test_interleaved_streamed_usage_selects_latest_advancing_id(tmp_path: Path) -> None:
    path = tmp_path / "log"
    append(path, usage(120000, "a", 1), usage(1, "b", 1), usage(120000, "a", 2))
    assert rot.observe_session(read_snapshot(str(path))) == rot.Observation(
        0, 120000, transcript_bytes=path.stat().st_size
    )
    stale = tmp_path / "stale"
    append(stale, usage(120000, "a", 5), usage(1000, "b", 1), usage(120000, "a", 2))
    assert rot.observe_session(read_snapshot(str(stale))) == rot.Observation(
        0, 1000, transcript_bytes=stale.stat().st_size
    )
    dup = tmp_path / "dup"
    append(dup, usage(1, "a", 1), usage(120000, "b", 1), usage(1, "a", 1))
    assert rot.observe_session(read_snapshot(str(dup))) == rot.Observation(
        0, 120000, transcript_bytes=dup.stat().st_size
    )
    corrected = tmp_path / "corrected"
    append(corrected, usage(1, "a", 1), usage(120000, "a", 1), usage(50, "a", 1))
    assert rot.observe_session(read_snapshot(str(corrected))) == rot.Observation(
        0, 120000, transcript_bytes=corrected.stat().st_size
    )


def test_antigravity_user_input_turns_and_transcript_bytes_trigger_handoff(tmp_path: Path) -> None:
    path = tmp_path / "agy.jsonl"
    rot.record_start(context(tmp_path), START)
    append(
        path,
        {"type": "USER_INPUT", "content": "private question"},
        {"type": "PLANNER_RESPONSE", "content": "private answer"},
        {"type": "TOOL_CALL", "name": "read_file"},
        {"type": "USER_INPUT", "isMeta": True},
        {"type": "USER_INPUT", "isSynthetic": True},
        {"type": "USER_INPUT", "content": "private follow-up"},
        {"type": "PLANNER_RESPONSE", "content": "private reply"},
    )
    seen = rot.observe_session(read_snapshot(str(path)))
    assert seen == rot.Observation(2, None, False, transcript_bytes=path.stat().st_size)
    ctx_turn = LocalContext(
        io.StringIO(),
        {"HOME": str(tmp_path), "SAFO_CONTEXT_TURNS": "2", "SAFO_CONTEXT_MINUTES": "1"},
        NOW + dt.timedelta(minutes=1),
    )
    notice = rot.stop_message(ctx_turn, STOP, lambda: read_snapshot(str(path)))
    assert "2 turns since session start or compaction" in notice and "fresh session" in notice
    assert "private" not in notice
    # Debounced on repeat Stop without enough new turns.
    assert rot.stop_message(ctx_turn, STOP, lambda: read_snapshot(str(path))) == ""


def test_transcript_bytes_threshold_triggers_debounces_and_resets_after_compaction(tmp_path: Path) -> None:
    path = tmp_path / "sized.jsonl"
    rot.record_start(context(tmp_path), START)
    append(path, {"type": "USER_INPUT", "content": "x" * 200}, {"type": "PLANNER_RESPONSE", "content": "y" * 200})
    env = {"HOME": str(tmp_path), "SAFO_CONTEXT_TRANSCRIPT_BYTES": "400", "SAFO_CONTEXT_DEBOUNCE": "2"}
    ctx = LocalContext(io.StringIO(), env, NOW)
    notice = rot.stop_message(ctx, STOP, lambda: read_snapshot(str(path)))
    assert "transcript bytes" in notice and "fresh session" in notice
    # Debounced until 2 more turns elapse.
    append(path, {"type": "USER_INPUT", "content": "z"})
    assert rot.stop_message(ctx, STOP, lambda: read_snapshot(str(path))) == ""
    append(path, {"type": "USER_INPUT", "content": "z"})
    assert "transcript bytes" in rot.stop_message(ctx, STOP, lambda: read_snapshot(str(path)))
    # Compaction resets transcript_bytes relative to compact_offset.
    rot.record_start(ctx, {**START, "source": "compact", "transcript_path": str(path)})
    append(path, {"type": "USER_INPUT", "content": "ok"}, {"type": "USER_INPUT", "content": "ok"})
    assert rot.stop_message(ctx, STOP, lambda: read_snapshot(str(path))) == ""


def test_corrupt_complete_row_latches_degraded_across_clean_stops(tmp_path: Path) -> None:
    path = tmp_path / "log"
    rot.record_start(context(tmp_path), START)
    with path.open("wb") as stream:
        stream.write(b"{corrupt\n")
    append(path, PROMPT, usage(100, "ok", 1))
    seen = rot.observe_session(read_snapshot(str(path)))
    assert seen.degraded and seen.incomplete
    assert "degraded" in stop(tmp_path, path)
    assert json.loads(state(tmp_path).read_text())["degraded"] is True
    # Scroll the corrupt row behind TAIL_BYTES in two bounded steps without losing prefix or exceeding MAX_LINES.
    pad = (json.dumps({"type": "assistant", "message": {"role": "assistant", "content": "a" * 2400}}) + "\n").encode()
    for _ in range(2):
        with path.open("ab") as stream:
            stream.write(pad * 250)
        assert "degraded" in stop(tmp_path, path)
    last_offset = json.loads(state(tmp_path).read_text())["last_observation"]["offset"]
    clean_seen = rot.observe_session(read_snapshot(str(path)), last_offset)
    assert not clean_seen.degraded and not clean_seen.incomplete
    assert "degraded" in stop(tmp_path, path)
    assert json.loads(state(tmp_path).read_text())["degraded"] is True


def test_compact_without_event_id_or_transcript_dedupes_at_same_cursor(tmp_path: Path) -> None:
    rot.record_start(context(tmp_path), START)
    compact = {**START, "source": "compact"}
    rot.record_start(context(tmp_path, 1), compact)
    rot.record_start(context(tmp_path, 2), compact)
    assert json.loads(state(tmp_path).read_text())["compactions"] == 1
    path = tmp_path / "log"
    append(path, PROMPT)
    assert stop(tmp_path, path, 3) == ""
    rot.record_start(context(tmp_path, 4), compact)
    assert json.loads(state(tmp_path).read_text())["compactions"] == 2


def test_symlinked_state_directory_is_never_used(tmp_path: Path) -> None:
    target = tmp_path / "other"
    target.mkdir(mode=0o700)
    folder = state(tmp_path).parent
    folder.parent.mkdir(parents=True)
    folder.symlink_to(target)
    with pytest.raises(OSError):
        rot.record_start(context(tmp_path), START)
    assert list(target.iterdir()) == []


def test_shared_snapshot_and_real_research_finding(tmp_path: Path) -> None:
    from safo import stophook
    from safo.agentsfile import Research

    path = tmp_path / "log"
    append(path, PROMPT, usage(120000))
    event = {**STOP, "last_assistant_message": "No statement found from the vendor.", "transcript_path": str(path)}
    read = stophook.transcript_reader(event)
    findings = stophook.evaluate(event, Research(), read=read)
    messages = [finding.text for finding in findings]
    assert len(messages) == 1 and "research-lead" in messages[0]
    path.rename(tmp_path / "moved")
    stophook.append_context_notice(messages, context(tmp_path), event, read)
    assert len(messages) == 2 and "fresh session" in messages[1]
    state(tmp_path).write_bytes(b"bad")
    stophook.append_context_notice(messages, context(tmp_path), event, read)
    assert "research-lead" in messages[0] and "degraded" in messages[-1]
