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
    monkeypatch.setattr(pace, "current_decision", lambda **kwargs: pace.Decision(mode, "ok", 1.25))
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

    def fail(**kwargs: object) -> None:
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


def test_decision_is_read_only(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    calls: list[dict[str, object]] = []
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)

    def decision(**kw: object) -> pace.Decision:
        calls.append(kw)
        return pace.Decision("normal", "ok", 1)

    monkeypatch.setattr(pace, "current_decision", decision)
    monkeypatch.setattr("sys.stdin", io.StringIO('{"tool_name":"Agent","tool_input":{"prompt":"task-class: copy"}}'))
    assert pace_guard.main() == 0
    assert calls == [{"read_only": True}]


@pytest.mark.parametrize("which", ["base", "safo"])
def test_symlinked_state_directory_is_not_written(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, which: str) -> None:
    target = tmp_path / "target"
    target.mkdir()
    base = tmp_path / "state"
    if which == "base":
        base.symlink_to(target, target_is_directory=True)
    else:
        base.mkdir()
        (base / "safo").symlink_to(target, target_is_directory=True)
    monkeypatch.setenv("XDG_STATE_HOME", str(base))
    with pytest.raises(OSError):
        pace_guard.append_decision("normal", "copy", False)
    assert list(target.iterdir()) == []


@pytest.mark.parametrize(
    "raw",
    [
        '{"tool_name":"Agent","tool_name":"Agent"}',
        '{"tool_name":"Agent","tool_input":{"prompt":"task-class: copy","x":NaN}}',
        '{"tool_name":"Agent","tool_input":{"prompt":"task-class: copy","x":"' + "x" * 1_048_576 + '"}}',
    ],
)
def test_bad_input_is_silent(monkeypatch: pytest.MonkeyPatch, raw: str) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO(raw))
    monkeypatch.setattr(pace, "current_decision", lambda **kw: pytest.fail("must not read pace"))
    assert pace_guard.main() == 0


@pytest.mark.parametrize("field,value", [("model", "gemini-2.5-pro"), ("subagent_type", "gpt-6-sol")])
def test_other_model_is_not_warned(monkeypatch: pytest.MonkeyPatch, field: str, value: str) -> None:
    event = {"tool_name": "Agent", "tool_input": {"prompt": "task-class: copy", field: value}}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(event)))
    monkeypatch.setattr(pace, "current_decision", lambda **kw: pytest.fail("must not read pace"))
    assert pace_guard.main() == 0
