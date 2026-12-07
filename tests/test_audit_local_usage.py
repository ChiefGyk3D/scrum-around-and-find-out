# SPDX-License-Identifier: Apache-2.0
"""Audit does not infer lead usage from unrelated records."""

import json
from pathlib import Path

from safo.modes.audit import local_usage


def test_usage_reports_no_data_for_unattributable_records(tmp_path: Path) -> None:
    guard = tmp_path / ".local/state/safo/hooks/log.jsonl"
    guard.parent.mkdir(parents=True)
    row = {
        "ts": "2026-12-06T12:00:00",
        "decision": "allow",
        "mode": "warn",
        "model": "sonnet",
        "local_reachable": True,
        "local_step": True,
        "na": False,
        "rules": [],
        "health": "healthy",
        "diagnostic": "",
        "class": "text-local",
    }
    guard.write_text((json.dumps(row) + "\n") * 10)
    calls = tmp_path / ".local/share/llm-local/calls.jsonl"
    calls.parent.mkdir(parents=True)
    calls.write_text(
        json.dumps({"ts": "2026-12-06T12:00:00", "kind": "call", "status": "ok", "task": "triage", "model": "model"})
        + "\n"
    )
    # Even an invented log and caller field must not create a finding.
    invented = tmp_path / ".local/state/lead-text-guard/log.jsonl"
    invented.parent.mkdir(parents=True)
    invented.write_text(
        (json.dumps({"ts": row["ts"], "kind": "gh issue create", "decision": "allow", "sidechain": False}) + "\n") * 10
    )
    assert local_usage({"HOME": str(tmp_path)}) == ([], ["local-first-usage: no data"])
