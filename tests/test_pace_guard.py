# SPDX-License-Identifier: Apache-2.0
import io
import json
import stat
from itertools import product
from pathlib import Path

import pytest

from safo import pace, pace_guard


def invoke(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str], mode: str, prompt: str
) -> tuple[str, str]:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    monkeypatch.setattr(pace, "current_decision", lambda: pace.Decision(mode, "ok", 1.25))
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({"tool_name": "Agent", "tool_input": {"prompt": prompt}})))
    assert pace_guard.main() == 0
    captured = capsys.readouterr()
    return captured.out, captured.err


@pytest.mark.parametrize(
    "mode,task", list(product(pace.MODES, ("implementer", "copy", "review", "security-review", "design-judgment", "")))
)
def test_replay(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str], mode: str, task: str
) -> None:
    out, err = invoke(monkeypatch, tmp_path, capsys, mode, f"task-class: {task}\nsynthetic brief")
    warned = mode in {"shift", "lean", "hard", "lockdown"} and task in {"implementer", "copy", "review"}
    assert bool(out) == bool(err) == warned
    if out:
        hook = json.loads(out)["hookSpecificOutput"]
        assert "permissionDecision" not in hook
        assert "1.25x" in hook["additionalContext"] and mode in hook["additionalContext"]


def test_protected_classes_never_warn_for_arbitrary_input(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for mode, task, extra in product(
        pace.MODES, ("security-review", "design-judgment", None), ("", "x" * 1000, "\u0000\nother: review")
    ):
        prompt = extra if task is None else f"task-class: {task}\n{extra}"
        assert invoke(monkeypatch, tmp_path, capsys, mode, prompt) == ("", "")


def test_error_is_silent(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO('{"tool_name":"Agent","tool_input":{"prompt":"task-class: copy"}}'))

    def fail() -> None:
        raise RuntimeError("secret")

    monkeypatch.setattr(pace, "current_decision", fail)
    assert pace_guard.main() == 0
    assert capsys.readouterr() == ("", "")


def test_normal_is_silent_and_log_private(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert invoke(monkeypatch, tmp_path, capsys, "normal", "task-class: copy\nprivate brief") == ("", "")
    path = tmp_path / ".local/state/safo/pace-guard.jsonl"
    raw = path.read_text()
    row = json.loads(raw)
    assert set(row) == {"ts", "mode", "class", "warned"}
    assert row["mode"] == "normal" and row["class"] == "copy" and row["warned"] is False
    assert "private brief" not in raw
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
