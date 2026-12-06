# SPDX-License-Identifier: Apache-2.0
"""Audit the measured lead usage floor."""

import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from safo.modes.audit import local_usage


def put(home: Path, parts: str, rows: Sequence[object]) -> None:
    path = home / parts
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))


def test_usage_floor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TZ", "UTC")
    import time

    time.tzset()
    env = {"HOME": str(tmp_path)}
    write = {"ts": "2026-12-06T12:00:00", "kind": "gh issue create", "decision": "allow", "sidechain": False}
    calls = ".local/share/llm-local/calls.jsonl"
    guard = ".local/state/lead-text-guard/log.jsonl"
    assert local_usage(env) == ([], ["local-first-usage: no data"])
    put(tmp_path, calls, [])
    put(tmp_path, guard, [write] * 9)
    assert local_usage(env)[0] == []
    put(tmp_path, guard, [write] * 10)
    assert local_usage(env)[0] == ["local-first-usage: 10 writes, 0 calls"]
    put(tmp_path, calls, [{"ts": "2026-12-06T12:00:00", "kind": "call", "caller": "lead"}])
    assert local_usage(env)[0] == []
    put(tmp_path, calls, ["hostile", {"ts": "bad", "kind": "call", "caller": "lead"}])
    put(tmp_path, guard, [write] * 10 + [{**write, "sidechain": True}, {**write, "decision": "deny"}])
    assert local_usage(env)[0] == ["local-first-usage: 10 writes, 0 calls"]
