# SPDX-License-Identifier: Apache-2.0
"""Pins for pace routing log rows and status; existing guard status pins remain in place."""

import datetime as dt
import json
from pathlib import Path

import pytest

from safo import guardlog, hooks, pace


def test_conservative_detach_diagnostic_allowlist(tmp_path: Path) -> None:
    row = hooks.log_record(
        "2026-11-30T12:00:00", "warn", "block", None, False, "degraded", "detached-parse-conservative"
    )
    path = tmp_path / "log.jsonl"
    hooks.append_log(path, row)
    assert guardlog.read_log(path)[0]["diagnostic"] == "detached-parse-conservative"
    with pytest.raises(ValueError, match="invalid or oversized record"):
        hooks.append_log(path, {**row, "diagnostic": "detached-parse-unknown"})


def test_schema_and_writer() -> None:
    old = hooks.log_record("2026-11-30T12:00:00", "allow", "warn", None, True)
    assert guardlog.valid_record(old)
    verdict = hooks.Verdict((), (), "", False, False, "security-review", "hard", "D", "a valid override reason")
    row = hooks.log_record(old["ts"], "allow", "warn", verdict, True)
    assert guardlog.valid_record(row)
    assert (row["class"], row["pace_mode"], row["route"], row["override"]) == ("security-review", "hard", "D", True)
    assert not guardlog.valid_record({**row, "class": "invalid"})
    assert not guardlog.valid_record({**row, "pace_mode": "invalid"})
    assert "class" not in hooks.log_record(old["ts"], "allow", "warn", hooks.Verdict((), (), "", False, False), True)


def test_status(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(guardlog, "state_dir", lambda env: tmp_path)
    monkeypatch.setattr(pace, "read_decision", lambda *args, **kwargs: pace.Decision("hard", "ok", 1.4, 70, 50))
    now = dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%S")
    rows = []
    for decision, override in [("deny", None), ("warn", None), ("allow", "valid override reason")]:
        verdict = hooks.Verdict(
            ("pace-route",) if not override else (), (), "", False, False, "text-local", "hard", "L", override
        )
        rows.append(hooks.log_record(now, decision, "block", verdict, True))
    (tmp_path / guardlog.LOG_NAME).write_text("".join(json.dumps(r) + "\n" for r in rows))
    lines = guardlog.guard_lines({})
    assert "  pace: mode=hard pace=1.40x used=70 elapsed=50.0" in lines
    assert "  pace-route: 1 denied, 1 overrides, 1 warned" in lines
    assert "  pace-route last 7 days: text-local:L=3" in lines
    monkeypatch.setattr(pace, "read_decision", lambda *args, **kwargs: pace.Decision("unknown", "no-cache"))
    assert "  pace: UNKNOWN (no-cache), routing hot" in guardlog.guard_lines({})


def test_legacy_status_has_no_pace_lines(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(guardlog, "state_dir", lambda env: tmp_path)
    row = hooks.log_record("2026-11-30T12:00:00", "allow", "warn", None, True)
    (tmp_path / guardlog.LOG_NAME).write_text(json.dumps(row) + "\n")
    lines = guardlog.guard_lines({})
    assert not any("pace" in line for line in lines)


def test_routing_error_is_logged_and_counted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(guardlog, "state_dir", lambda env: tmp_path)
    monkeypatch.setattr(pace, "read_decision", lambda *args, **kwargs: pace.Decision("unknown", "error"))
    verdict = hooks.Verdict(("pace-route",), (), "", False, False, pace_route_error=True)
    row = hooks.log_record("2026-11-30T12:00:00", "deny", "block", verdict, True)
    assert row["diagnostic"] == "pace_route_error"
    assert guardlog.valid_record(row)
    (tmp_path / guardlog.LOG_NAME).write_text(json.dumps(row) + "\n")
    assert "  pace routing check errors: 1" in guardlog.guard_lines({})


def test_status_uses_explicit_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(guardlog, "state_dir", lambda env: tmp_path)
    row = hooks.log_record(
        "2026-11-30T12:00:00", "allow", "warn", hooks.Verdict((), (), "", False, False, "text-local", "hard", "L"), True
    )
    (tmp_path / guardlog.LOG_NAME).write_text(json.dumps(row) + "\n")
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "other"))
    assert "  pace: UNKNOWN (no-cache), routing hot" in guardlog.guard_lines({"HOME": str(tmp_path / "empty")})
