# SPDX-License-Identifier: Apache-2.0
"""Local usage audit counts only trustworthy records."""

import datetime as dt
import json
import os
import time
from pathlib import Path

import pytest

from safo.localusage import local_usage

TODAY = dt.date(2026, 12, 7)
DAY = "2026-12-06"


def records(tmp_path: Path, calls: list[dict[str, object]], writes: list[dict[str, object]]) -> dict[str, str]:
    paths = [tmp_path / "calls", tmp_path / "writes"]
    for path, rows in zip(paths, (calls, writes), strict=True):
        path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    return {"HOME": str(tmp_path), "SAFO_LOCAL_CALLS_LOG": str(paths[0]), "SAFO_TEXT_GUARD_LOG": str(paths[1])}


def call(caller: object = "lead", timestamp: str = "2026-12-06T12:00:00") -> dict[str, object]:
    return {"ts": timestamp, "caller": caller, "status": "ok"}


def write(**kwargs: object) -> dict[str, object]:
    return {"epoch": 1796558400.0, "decision": "allow", "kind": "gh issue create", "sidechain": False, **kwargs}


def test_threshold_and_call_attribution(tmp_path: Path) -> None:
    env = records(tmp_path, [], [write()] * 10)
    finding: tuple[list[str], list[str]] = ([f"LOCALFIRST {DAY}: 10 lead text writes and no lead llm-local calls"], [])
    assert local_usage(env, TODAY) == finding
    assert local_usage(records(tmp_path, [call()], [write()] * 10), TODAY) == (
        [],
        ["local-first-usage: ok (counts only)"],
    )
    assert local_usage(records(tmp_path, [call("analyst")], [write()] * 10), TODAY) == finding
    assert local_usage(records(tmp_path, [], [write()] * 9), TODAY)[0] == []
    assert (
        local_usage(records(tmp_path, [], [write()] * 9 + [write(sidechain=True), write(decision="deny")]), TODAY)[0]
        == []
    )


def test_bad_logs_fail_closed(tmp_path: Path) -> None:
    env = records(tmp_path, [], [write()] * 10)
    path = Path(env["SAFO_LOCAL_CALLS_LOG"])
    for content in ('{"ts":', json.dumps({"ts": 123, "caller": "lead", "status": "ok"}) + "\n"):
        path.write_text(content)
        assert local_usage(env, TODAY) == ([], ["local-first-usage: no data"])
    path.write_text("")
    path.chmod(0o620)
    assert local_usage(env, TODAY) == ([], ["local-first-usage: no data"])
    path.chmod(0o600)
    link = tmp_path / "link"
    link.symlink_to(path)
    env["SAFO_LOCAL_CALLS_LOG"] = str(link)
    assert local_usage(env, TODAY) == ([], ["local-first-usage: no data"])


def test_local_timestamp_converts_to_utc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    previous = os.environ.get("TZ")
    try:
        monkeypatch.setenv("TZ", "America/New_York")
        time.tzset()
        env = records(tmp_path, [call(timestamp="2026-12-05T23:30:00")], [write()] * 10)
        assert local_usage(env, TODAY) == ([], ["local-first-usage: ok (counts only)"])
    finally:
        if previous is None:
            monkeypatch.delenv("TZ", raising=False)
        else:
            monkeypatch.setenv("TZ", previous)
        time.tzset()


def test_output_does_not_include_input(tmp_path: Path) -> None:
    env = records(tmp_path, [], [write(prompt="secret prompt")] * 10)
    output = str(local_usage(env, TODAY))
    assert "secret prompt" not in output and str(tmp_path) not in output


def test_legacy_rows_and_local_guard_days(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    previous = os.environ.get("TZ")
    try:
        monkeypatch.setenv("TZ", "America/New_York")
        time.tzset()
        legacy_call: dict[str, object] = {"ts": "2026-12-06T22:30:00", "status": "ok"}
        legacy_write: dict[str, object] = {"ts": "2026-12-06T22:30:00", "decision": "allow", "kind": "gh issue create"}
        ok: tuple[list[str], list[str]] = ([], ["local-first-usage: ok (counts only)"])
        assert local_usage(records(tmp_path, [legacy_call], [legacy_write]), TODAY) == ok
        assert local_usage(records(tmp_path, [legacy_call], [legacy_write] * 10), TODAY) == (
            [],
            ["local-first-usage: 1 day(s) skipped, calls before caller attribution"],
        )
        assert local_usage(records(tmp_path, [call(timestamp="2026-12-06T22:30:00")], [legacy_write] * 10), TODAY) == ok
        assert local_usage(records(tmp_path, [], [{**legacy_write, "epoch": 1796558400.0}] * 10), TODAY)[0] == [
            f"LOCALFIRST {DAY}: 10 lead text writes and no lead llm-local calls"
        ]
    finally:
        if previous is None:
            monkeypatch.delenv("TZ", raising=False)
        else:
            monkeypatch.setenv("TZ", previous)
        time.tzset()


def test_legacy_invalid_fields_fail_closed(tmp_path: Path) -> None:
    no_data: tuple[list[str], list[str]] = ([], ["local-first-usage: no data"])
    calls: list[dict[str, object]] = [
        {"status": "ok"},
        {"ts": 1, "status": "ok"},
        {"ts": "2026-12-06T12:00:00", "status": "ok", "caller": 1},
    ]
    for row in calls:
        assert local_usage(records(tmp_path, [row], []), TODAY) == no_data
    writes: list[dict[str, object]] = [
        {},
        {"ts": 1},
        {"ts": "2026-12-06T12:00:00+00:00"},
        {"epoch": True},
        {"epoch": 1, "decision": None},
        {"epoch": 1, "kind": 1},
        {"epoch": 1, "sidechain": None},
    ]
    for row in writes:
        assert local_usage(records(tmp_path, [], [row]), TODAY) == no_data
    assert local_usage(records(tmp_path, [call(None)], [{"epoch": 1}]), TODAY) == (
        [],
        ["local-first-usage: ok (counts only)"],
    )


def test_calls_without_status_are_legacy(tmp_path: Path) -> None:
    timestamp = "2026-12-06T12:00:00"
    assert local_usage(records(tmp_path, [{"ts": timestamp, "task": "example"}], [{"ts": timestamp}]), TODAY) == (
        [],
        ["local-first-usage: ok (counts only)"],
    )
    assert local_usage(records(tmp_path, [{"ts": timestamp, "caller": "lead"}], [write()] * 10), TODAY) == (
        [f"LOCALFIRST {DAY}: 10 lead text writes and no lead llm-local calls"],
        [],
    )
    assert local_usage(records(tmp_path, [{"ts": timestamp, "status": None}], []), TODAY) == (
        [],
        ["local-first-usage: no data"],
    )


def test_unattributable_calls_skip_only_candidate_days(tmp_path: Path) -> None:
    legacy: dict[str, object] = {"ts": "2026-12-06T12:00:00", "prompt": "private row text"}
    note = "local-first-usage: 1 day(s) skipped, calls before caller attribution"
    assert local_usage(records(tmp_path, [legacy], [write()] * 10), TODAY) == ([], [note])
    assert local_usage(records(tmp_path, [call("analyst")], [write()] * 10), TODAY)[0] == [
        f"LOCALFIRST {DAY}: 10 lead text writes and no lead llm-local calls"
    ]
    second: dict[str, object] = {"ts": "2026-12-05T12:00:00", "prompt": "private row text"}
    writes = [write()] * 10 + [write(epoch=1796472000.0)] * 10
    output = local_usage(records(tmp_path, [legacy, second], writes), TODAY)
    assert output == ([], ["local-first-usage: 2 day(s) skipped, calls before caller attribution"])
    assert str(tmp_path) not in str(output) and "private row text" not in str(output)
    output = local_usage(records(tmp_path, [legacy], writes), TODAY)
    assert len(output[0]) == 1 and output[1] == [note]
