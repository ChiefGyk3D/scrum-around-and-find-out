# SPDX-License-Identifier: Apache-2.0
"""Native dispatch, Stop and FAFO outcome accounting."""

import io
import json
import os
import time
from pathlib import Path

import pytest

from safo import agy_quota, agyhook, pace, router, router_guard, router_telemetry

ROOT = "11111111-1111-4111-8111-111111111111"
CHILD = "22222222-2222-4222-8222-222222222222"
MODEL = "gemini-4-hydrogen-low"


@pytest.fixture
def isolated_log(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Exercise the real lock, parser and append logic with a test-owned directory descriptor."""
    monkeypatch.setattr(router_telemetry, "_path", lambda: tmp_path / "telemetry.jsonl")
    monkeypatch.setattr(agy_quota, "_ensure_private_dir", lambda path: os.open(tmp_path, os.O_DIRECTORY))
    monkeypatch.setattr(agy_quota, "_read_trusted_file", lambda path, **kw: (path.read_bytes(), path.stat().st_mtime))


@pytest.mark.usefixtures("isolated_log")
def test_child_stop_outcome(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    monkeypatch.setattr(router, "settings", lambda: {})
    snapshot = tmp_path / "snapshot.json"
    monkeypatch.setattr(agy_quota, "default_fafo_snapshot_paths", lambda env: (snapshot,))
    now = time.time()

    def update(pct: float, stamp: float) -> None:
        bucket = {"used_pct": pct, "captured_at": stamp, "resets_at": now + 3600}
        snapshot.write_text(json.dumps({"antigravity": {"gemini_weekly": bucket}}))
        snapshot.chmod(0o600)

    update(2, now - 60)
    base = {"rootConversationId": ROOT, "modelName": MODEL, "cwd": "/workspace/demo"}
    args = {"Model": MODEL, "Prompt": "private brief", "TypeName": "worker"}
    tool = {"name": "invoke_subagent", "args": args, "id": "call_1"}
    assert not router_guard.admit({**base, "conversationId": ROOT, "toolCall": tool, "hookEventName": "PreToolUse"}, {})
    update(2.75, now)
    monkeypatch.setattr(agyhook, "_validate_guard_argv", lambda event, args, env: args)
    monkeypatch.setattr(agyhook, "run_guard", lambda *a, **kw: agyhook.GuardResult(0, b"", b""))
    payload = {**base, "conversationId": CHILD, "hookEventName": "Stop", "fullyIdle": True, "continuationActive": False}
    for _ in range(2):
        out = io.StringIO()
        agyhook.main(
            ["--event", "stop", "--", "safo", "hooks", "stop"],
            stdin=io.StringIO(json.dumps(payload)),
            stdout=out,
            env={},
        )
        assert json.loads(out.getvalue()) == {}
    (group,) = router_telemetry.report()
    assert group["count"] == group["completions"] == 1
    assert group["outcomes"] == 0 and group["pass_rate"] is None
    assert group["quota_pct_delta"] == 0.75
    log = router_telemetry._path().read_text()
    assert all(value not in log for value in (ROOT, CHILD, "private brief"))


@pytest.mark.usefixtures("isolated_log")
@pytest.mark.parametrize("after", [None, [3, 2, 5], [1, 3, 5], [3, 3, 6], [3, 6, 5], [3, 3, None]])
def test_unknown_delta(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, after: list[int | None] | None) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    snapshots = iter([[2, 2, 5], after])
    monkeypatch.setattr(router_telemetry, "_weekly", lambda model: next(snapshots))
    router_telemetry.record(deterministic_tier="T1_SMALL", model=MODEL, effort="S", escalated=False, session=ROOT)
    router_telemetry.complete(ROOT, CHILD, "another-model")
    router_telemetry.complete(ROOT, CHILD, MODEL)
    (group,) = router_telemetry.report()
    assert group["completions"] == 1
    assert group["quota_pct_delta"] is None


@pytest.mark.usefixtures("isolated_log")
def test_repeated_dispatches(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(router_telemetry, "_weekly", lambda model: None)

    def dispatch() -> None:
        router_telemetry.record(deterministic_tier="T1_SMALL", model=MODEL, effort="S", escalated=False, session=ROOT)

    dispatch()
    router_telemetry.complete(ROOT, CHILD, MODEL)
    dispatch()
    router_telemetry.complete(ROOT, CHILD, MODEL)
    assert router_telemetry.report()[0]["completions"] == 1
    router_telemetry.complete(ROOT, "child2", MODEL)
    dispatch()
    dispatch()
    router_telemetry.complete(ROOT, "child3", MODEL)
    assert pace.run(["--record-outcome", "--tier", "T1_SMALL", "--model", MODEL, "--effort", "S", "--rounds", "1"]) == 0
    capsys.readouterr()
    assert pace.run(["--report", "--json"]) == 0
    (group,) = json.loads(capsys.readouterr().out)["groups"]
    assert (group["count"], group["completions"], group["outcomes"], group["pass_rate"]) == (5, 2, 1, 1)
