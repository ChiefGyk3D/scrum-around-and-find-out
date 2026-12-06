import io
import json
import time
from pathlib import Path

import pytest

from safo import detachguard, guardlog


@pytest.mark.parametrize(
    ("command", "denied"),
    [
        ("nohup pytest &", True),
        ("setsid pytest", True),
        ("chain.sh a b &", True),
        ("a && b", False),
        ('echo "x & y" pytest', False),
        ("pytest 2>&1", False),
        ("pytest &> f", False),
        ("cat <<EOF\npytest &\nEOF\n", False),
        ("pytest # &\n", False),
        ("pytest tests -n 4", False),
        ("( pytest ) &", True),
        ("pytest & echo ok", True),
        ("echo $(pytest &)", True),
        ("coproc pytest", True),
    ],
)
def test_shapes(command, denied):
    assert detachguard.check(command) == denied


def invoke(monkeypatch, tmp_path, capsys, command, background=False):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    event = {"tool_name": "Bash", "tool_input": {"command": command, "run_in_background": background}}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(event)))
    assert detachguard.main() == 0
    return capsys.readouterr().out


@pytest.mark.parametrize("command", ["nohup pytest &", "setsid pytest", "chain.sh a b &"])
def test_background_allowed(monkeypatch, tmp_path, capsys, command):
    assert invoke(monkeypatch, tmp_path, capsys, command, True) == ""


def test_denial_log_and_message(monkeypatch, tmp_path, capsys):
    result = json.loads(invoke(monkeypatch, tmp_path, capsys, "nohup pytest &"))
    assert result["hookSpecificOutput"]["permissionDecisionReason"] == (
        "A detached job never wakes the lead. Relaunch it as a Bash call with "
        "run_in_background true whose command is itself the job."
    )
    rows = guardlog.read_log(tmp_path / "safo/hooks/log.jsonl")
    assert len(rows) == 1 and rows[0]["decision"] == "deny" and rows[0]["rules"] == ["detached-launch"]


def test_parse_warning(monkeypatch, tmp_path, capsys):
    assert invoke(monkeypatch, tmp_path, capsys, "pytest '&") == ""
    assert guardlog.read_log(tmp_path / "safo/hooks/log.jsonl")[0]["diagnostic"] == "detached-parse"


def test_large_fails_open(monkeypatch, tmp_path, capsys):
    start = time.monotonic()
    assert invoke(monkeypatch, tmp_path, capsys, "pytest & " + "x" * 1_000_000) == ""
    assert time.monotonic() - start < 2
    assert guardlog.read_log(tmp_path / "safo/hooks/log.jsonl")[0]["diagnostic"] == "detached-parse"


def test_entrypoint():
    import tomllib

    data = tomllib.loads(Path("pyproject.toml").read_text())
    assert data["project"]["scripts"]["safo-detachguard"] == "safo.detachguard:run"
