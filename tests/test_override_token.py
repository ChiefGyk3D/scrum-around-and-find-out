# SPDX-License-Identifier: Apache-2.0
"""Regression tests for the route override token and audit fields."""

import datetime as dt
import hashlib
import json
from dataclasses import replace
from pathlib import Path

import pytest

from agentsdata import agents_dict
from safo import guardlog, hooks, paceroute
from safo.agentsfile import parse_agents

TOKEN = "test-approval-marker"
REASON = "A justified exception"


def verdict(prompt: str) -> hooks.Verdict:
    doc = parse_agents(agents_dict())
    doc = replace(doc, hooks=replace(doc.hooks, approval_token=TOKEN))
    return hooks.check_dispatch(doc, {"prompt": prompt, "model": "sonnet"}, False, pace_mode_override="hard")


def test_override_needs_token() -> None:
    v = verdict(f"class: text-local\nroute-override: {REASON}")
    assert paceroute.PACE_ROUTE in v.rules
    assert "approval token" in " ".join(v.reasons)
    assert "speed bump" in " ".join(v.reasons)
    assert v.pace_override is None
    assert paceroute.route_findings(f"class: text-local\nroute-override: {REASON}", True, "hard")


def test_approved_override_audit(tmp_path: Path) -> None:
    # Opus checks the whole lowered prompt, including fenced blocks; match it.
    v = verdict(f"class: text-local\nroute-override: {REASON}\n```\n{TOKEN}\n```")
    assert paceroute.PACE_ROUTE not in v.rules
    assert v.pace_override == REASON
    assert v.override_digest == hashlib.sha256(REASON.lower().strip().encode()).hexdigest()[:12]
    assert v.override_len == len(REASON)
    row = hooks.log_record("2026-11-30T12:00:00", "allow", "block", v, False)
    assert row["override"] is True
    assert row["override_digest"] == hashlib.sha256(REASON.lower().strip().encode()).hexdigest()[:12]
    assert row["override_len"] == len(REASON)
    path = tmp_path / "log.jsonl"
    hooks.append_log(path, row)
    raw = path.read_text()
    assert REASON not in raw and TOKEN not in raw
    assert guardlog.valid_record(row)
    assert not guardlog.valid_record({**row, "override_digest": "INVALID"})
    assert not guardlog.valid_record({**row, "override_len": True})


def test_short_reason_with_token_is_denied() -> None:
    v = verdict(f"class: text-local\nroute-override: short\n{TOKEN}")
    assert paceroute.PACE_ROUTE in v.rules
    assert v.pace_override is None


def test_token_alone_does_not_override() -> None:
    v = verdict(f"class: text-local\n{TOKEN}")
    assert paceroute.PACE_ROUTE in v.rules
    assert v.pace_override is None


def test_status_override_threshold(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(guardlog, "state_dir", lambda env: tmp_path)
    v = verdict(f"class: text-local\nroute-override: {REASON}\n{TOKEN}")
    now = dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%S")
    row = hooks.log_record(now, "allow", "block", v, False)
    path = tmp_path / guardlog.LOG_NAME
    path.write_text((json.dumps(row) + "\n") * 5)
    assert not any("MANY OVERRIDES" in line for line in guardlog.guard_lines({}))
    path.write_text((json.dumps(row) + "\n") * 6)
    lines = guardlog.guard_lines({})
    assert "  pace-route: MANY OVERRIDES (6 in 24h)" in lines
    assert "  pace-route overrides last 7 days: 6" in lines
