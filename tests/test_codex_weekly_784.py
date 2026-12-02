import datetime as dt
import json
import os
from pathlib import Path

import pytest

from safo.meters.codex import CodexUsage, read_codex_usage

NOW = dt.datetime(2026, 12, 1, tzinfo=dt.UTC)


def session(home: Path, window: object, *, age: int = 0) -> Path:
    path = home / ".codex/sessions/2026/12/01/session.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    row = {
        "timestamp": (NOW - dt.timedelta(seconds=age)).isoformat(),
        "payload": {"type": "token_count", "rate_limits": {"plan_type": "pro", "primary": window, "secondary": None}},
    }
    path.write_text(json.dumps(row) + "\n")
    os.utime(path, (NOW.timestamp(), NOW.timestamp()))
    return path


def read(home: Path) -> CodexUsage:
    return read_codex_usage(home, NOW - dt.timedelta(days=7), NOW)


def test_primary_weekly(tmp_path: Path) -> None:
    session(tmp_path, {"window_minutes": 10080, "used_percent": 83, "resets_at": NOW.timestamp() + 3600})
    usage = read(tmp_path)
    assert usage.weekly_percent == 83 and usage.weekly_resets_at == int(NOW.timestamp() + 3600)
    assert usage.weekly_reason is None


@pytest.mark.parametrize(
    "window,age,reason",
    [
        ({"window_minutes": 10080, "used_percent": 20, "resets_at": 1800000000}, 1801, "stale"),
        ({"window_minutes": 10080, "used_percent": 101, "resets_at": 1800000000}, 0, "invalid"),
        ({"window_minutes": 300, "used_percent": 20, "resets_at": 1800000000}, 0, "weekly"),
    ],
)
def test_bad_readings(tmp_path: Path, window: object, age: int, reason: str) -> None:
    session(tmp_path, window, age=age)
    usage = read(tmp_path)
    assert usage.weekly_percent is None and reason in usage.weekly_reason


def test_missing_garbage_and_symlink(tmp_path: Path) -> None:
    assert read(tmp_path).weekly_reason
    path = session(tmp_path, {})
    path.write_text("garbage\n")
    assert read(tmp_path).weekly_reason
    path.unlink()
    path.symlink_to("/dev/null")
    assert read(tmp_path).weekly_reason
