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
