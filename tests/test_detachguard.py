# SPDX-License-Identifier: Apache-2.0
import io
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from safo import detachguard, guardlog, hooks, idlecheck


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
        ('echo "$(nohup chain.sh a &)"', True),
        ('echo "`setsid pytest &`"', True),
        ('echo "$(echo "$(nohup chain.sh a &)")"', True),
        ('echo "pytest &"', False),
    ],
)
def test_shapes(command: str, denied: bool) -> None:
    assert detachguard.check(command) == denied


@pytest.mark.parametrize(
    "command",
    [
        "cat <<EOF\npytest &\nEOF",
        "cat <<'EOF'\npytest &\nEOF",
        "cat <<-EOF\npytest &\n\tEOF",
        "cat <<A <<'B'\npytest &\nA\nnohup pytest\nB",
    ],
)
def test_heredoc_final_delimiter_without_newline(command: str) -> None:
    assert not detachguard.check(command)


@pytest.mark.parametrize(
    "command",
    [
        "echo $((a & b))",
        "echo $((pytest & 1))",
        "echo $(((pytest | 1) & (2 + 3)))",
        "echo $((pytest & 'x)'))",
        "echo $(echo $((pytest & 1)))",
    ],
)
def test_arithmetic_is_atomic(command: str) -> None:
    assert not detachguard.check(command)


@pytest.mark.parametrize(
    "command",
    [
        "echo $(( $(pytest &) + 0 ))",
        "echo $(( `pytest &` + 0 ))",
        "echo $(( 1 + $(( $(pytest &) + 0 )) ))",
        "echo $(echo $(( `pytest &` + 0 )))",
    ],
)
def test_arithmetic_executed_substitutions(command: str) -> None:
    assert detachguard.check(command)


def invoke(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    command: str,
    background: bool = False,
) -> str:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    event = {"tool_name": "Bash", "tool_input": {"command": command, "run_in_background": background}}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(event)))
    assert detachguard.main() == 0
    return capsys.readouterr().out


@pytest.mark.parametrize("command", ["nohup pytest &", "setsid pytest", "chain.sh a b &"])
def test_background_allowed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str], command: str
) -> None:
    assert invoke(monkeypatch, tmp_path, capsys, command, True) == ""


def test_denial_log_and_message(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    result = json.loads(invoke(monkeypatch, tmp_path, capsys, "nohup pytest &"))
    assert result["hookSpecificOutput"]["permissionDecisionReason"] == (
        "A detached job never wakes the lead. Relaunch it as a Bash call with "
        "run_in_background true whose command is itself the job."
    )
    rows = guardlog.read_log(tmp_path / "safo/hooks/log.jsonl")
    assert len(rows) == 1 and rows[0]["decision"] == "deny" and rows[0]["rules"] == ["detached-launch"]


@pytest.mark.parametrize("failure", ["append", "lock", "symlink"])
def test_denial_survives_log_failure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str], failure: str
) -> None:
    if failure == "symlink":
        folder = tmp_path / "safo/hooks"
        folder.mkdir(parents=True)
        (folder / "log.jsonl").symlink_to(tmp_path / "target")
    elif failure == "lock":

        def fail_lock(*args: object, **kwargs: object) -> None:
            raise TimeoutError("lock timeout")

        monkeypatch.setattr(hooks, "file_lock", fail_lock)
    else:

        def fail_append(*args: object, **kwargs: object) -> None:
            raise OSError("append failure")

        monkeypatch.setattr(hooks, "append_log", fail_append)
    result = json.loads(invoke(monkeypatch, tmp_path, capsys, "pytest &"))
    assert result["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_parse_warning(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert (
        json.loads(invoke(monkeypatch, tmp_path, capsys, "pytest '&"))["hookSpecificOutput"]["permissionDecision"]
        == "deny"
    )
    row = guardlog.read_log(tmp_path / "safo/hooks/log.jsonl")[0]
    assert row["decision"] == "deny"
    assert row["rules"] == ["detached-launch"]
    assert row["diagnostic"] == "detached-parse-conservative"


def test_large_fails_open(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    start = time.monotonic()
    assert (
        json.loads(invoke(monkeypatch, tmp_path, capsys, "pytest & " + "x" * 65520))["hookSpecificOutput"][
            "permissionDecision"
        ]
        == "deny"
    )
    assert time.monotonic() - start < 2
    assert guardlog.read_log(tmp_path / "safo/hooks/log.jsonl")[0]["diagnostic"] == "detached-parse-conservative"


def test_entrypoint() -> None:
    import tomllib

    data = tomllib.loads(Path("pyproject.toml").read_text())
    assert data["project"]["scripts"]["safo-detachguard"] == "safo.detachguard:run"


def test_depth_cap_fails_open(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    command = "echo " + "$(echo " * (detachguard.MAX_DEPTH + 1) + "pytest &" + ")" * (detachguard.MAX_DEPTH + 1)
    assert (
        json.loads(invoke(monkeypatch, tmp_path, capsys, command))["hookSpecificOutput"]["permissionDecision"] == "deny"
    )
    assert guardlog.read_log(tmp_path / "safo/hooks/log.jsonl")[0]["diagnostic"] == "detached-parse-conservative"


def test_custom_config(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("SAFO_DETACH_LONG_JOBS", '["custom-job"]')
    assert (
        json.loads(invoke(monkeypatch, tmp_path, capsys, "custom-job &"))["hookSpecificOutput"]["permissionDecision"]
        == "deny"
    )


@pytest.mark.parametrize("value", ["[1]", '["' + "x" * 129 + '"]', json.dumps(["x"] * 129), "broken"])
def test_bad_config_defaults(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str], value: str
) -> None:
    monkeypatch.setenv("SAFO_DETACH_LONG_JOBS", value)
    assert (
        json.loads(invoke(monkeypatch, tmp_path, capsys, "pytest &"))["hookSpecificOutput"]["permissionDecision"]
        == "deny"
    )
    assert guardlog.read_log(tmp_path / "safo/hooks/log.jsonl")[0]["diagnostic"] == "detached-config"


def test_config_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    folder = tmp_path / ".config/safo"
    folder.mkdir(parents=True)
    (folder / "idle-check.json").write_text(json.dumps({"idle": {"long_jobs": ["x"]}}))
    result = json.loads(invoke(monkeypatch, tmp_path, capsys, 'echo "`setsid x &`"'))
    assert result["hookSpecificOutput"]["permissionDecision"] == "deny"


@pytest.mark.parametrize("home", [None, ""])
def test_missing_home_ignores_cwd_config(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str], home: str | None
) -> None:
    folder = tmp_path / ".config/safo"
    folder.mkdir(parents=True)
    (folder / "idle-check.json").write_text('{"long_jobs": []}')
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("SAFO_DETACH_LONG_JOBS", raising=False)
    if home is None:
        monkeypatch.delenv("HOME", raising=False)
    else:
        monkeypatch.setenv("HOME", home)
    result = json.loads(invoke(monkeypatch, tmp_path, capsys, "pytest &"))
    assert result["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert guardlog.read_log(tmp_path / "safo/hooks/log.jsonl")[0]["diagnostic"] == "detached-config"


@pytest.mark.parametrize(
    ("command", "denied"),
    [
        ("pytest <<< x &", True),
        ("pytest & <<< x", True),
        ("pytest <<< x", False),
        ("pytest <<-EOF &\n\tdata\n\tEOF\n", True),
        ("pytest <<'EOF' &\ndata\nEOF\n", True),
        ("pytest <&0", False),
        ("pytest >&1", False),
        ("pytest &> output", False),
        ("pytest |& cat", False),
    ],
)
def test_redirection_forms(command: str, denied: bool) -> None:
    assert detachguard.check(command) == denied


def test_scanner_exception_after_background_warns(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    def fail(*args: object) -> tuple[str, int]:
        raise RuntimeError("private details")

    monkeypatch.setattr(detachguard, "substitution", fail)
    assert (
        json.loads(invoke(monkeypatch, tmp_path, capsys, "pytest & $(x)"))["hookSpecificOutput"]["permissionDecision"]
        == "deny"
    )
    rows = guardlog.read_log(tmp_path / "safo/hooks/log.jsonl")
    assert rows[0]["diagnostic"] == "detached-parse-conservative"
    assert "private details" not in json.dumps(rows)


@pytest.mark.parametrize(
    ("command", "denied"),
    [
        ("$(echo pytest) &", True),
        ("$(which pytest) &", True),
        ("`echo pytest` &", True),
        ("grep nohup pytest", True),
        ("echo nohup", False),
        ("pytest; echo ok &", True),
        ("pytest & echo ok", True),
        ("nohup pytest", True),
        ("FOO=1 nohup chain.sh a", True),
        ("a | pytest &", True),
        ("(pytest) &", True),
        ("{ pytest; } &", True),
        ("pytest\necho ok &", True),
        ("echo ok\npytest &", True),
        ("pytest &&  echo", False),
        ("nohup; pytest", True),
        ("pytest; nohup", True),
        ("echo &; pytest", True),
        ("pytest; echo &", True),
        ("'nohup'; pytest", True),
        ("pytest; 'nohup'", True),
        ("echo nohup; echo", False),
        ("pytest; echo ok", False),
    ],
)
def test_cooccurrence_detachment(command: str, denied: bool) -> None:
    assert detachguard.check(command) == denied


@pytest.mark.parametrize(
    ("command", "denied"),
    [
        ("'nohup' pytest", True),
        ('no"h"up pytest', True),
        ("no\\hup pytest", True),
        ("nohu\\\np pytest", True),
        ('"nohu\\\np" pytest', True),
        ("'setsid' pytest", True),
        ("di's'own pytest", True),
        ("'coproc' pytest", False),
        ("co\\proc pytest", False),
        ("pytest '&'", False),
        ("pytest \\&", False),
        ("echo 'nohup'", False),
        ('echo "nohup pytest"', False),
    ],
)
def test_cooked_detach_words(command: str, denied: bool) -> None:
    assert detachguard.check(command) == denied


@pytest.mark.parametrize("launcher", ["/usr/bin/nohup", "/usr/bin/setsid"])
def test_path_qualified_detach_launcher(launcher: str) -> None:
    assert detachguard.check(f"{launcher} pytest")


@pytest.mark.parametrize(
    ("command", "denied"),
    [
        ('pytest ""# &', True),
        ('pytest a""#b &', True),
        ("pytest a #c &", False),
        ('echo "#" &', False),
        ("pytest $(echo ok)# &", True),
    ],
)
def test_comment_requires_new_word(command: str, denied: bool) -> None:
    assert detachguard.check(command) == denied


@pytest.mark.parametrize("kind", ["oversized", "symlink", "fifo"])
def test_unsafe_config_defaults_promptly(tmp_path: Path, kind: str) -> None:
    folder = tmp_path / ".config/safo"
    folder.mkdir(parents=True)
    path = folder / "idle-check.json"
    if kind == "oversized":
        with path.open("wb") as file:
            file.truncate(idlecheck.INPUT_CAP + 1)
    elif kind == "symlink":
        target = tmp_path / "target"
        target.write_text('{"long_jobs": []}')
        path.symlink_to(target)
    else:
        os.mkfifo(path)
    env = {**os.environ, "HOME": str(tmp_path), "XDG_STATE_HOME": str(tmp_path)}
    env.pop("SAFO_DETACH_LONG_JOBS", None)
    event = json.dumps({"tool_name": "Bash", "tool_input": {"command": "pytest &"}})
    result = subprocess.run(
        [sys.executable, "-c", "from safo.detachguard import run; run()"],
        input=event,
        text=True,
        capture_output=True,
        env=env,
        timeout=2,
        check=True,
    )
    assert json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert guardlog.read_log(tmp_path / "safo/hooks/log.jsonl")[0]["diagnostic"] == "detached-config"


def test_foreign_owner_defaults(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    folder = tmp_path / ".config/safo"
    folder.mkdir(parents=True)
    (folder / "idle-check.json").write_text('{"long_jobs": []}')
    monkeypatch.setattr(os, "getuid", lambda: os.stat(folder).st_uid + 1)
    assert (
        json.loads(invoke(monkeypatch, tmp_path, capsys, "pytest &"))["hookSpecificOutput"]["permissionDecision"]
        == "deny"
    )
    assert guardlog.read_log(tmp_path / "safo/hooks/log.jsonl")[0]["diagnostic"] == "detached-config"


def test_long_job_sequences() -> None:
    jobs = frozenset({"python -m pytest", "one two three four five six seven eight"})
    assert detachguard.check("python -m pytest &", jobs)
    assert detachguard.check("one two three four five six seven eight &", jobs)
    assert not detachguard.check("python -m other pytest &", jobs)
    assert not detachguard.check("python -m; pytest &", jobs)


@pytest.mark.parametrize(
    "entry", ["one  two", " one", "one ", "one\ttwo", "one two three four five six seven eight nine"]
)
def test_invalid_sequence_defaults(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str], entry: str
) -> None:
    monkeypatch.setenv("SAFO_DETACH_LONG_JOBS", json.dumps([entry]))
    assert (
        json.loads(invoke(monkeypatch, tmp_path, capsys, "pytest &"))["hookSpecificOutput"]["permissionDecision"]
        == "deny"
    )
    assert guardlog.read_log(tmp_path / "safo/hooks/log.jsonl")[0]["diagnostic"] == "detached-config"


def test_utf8_byte_cap_fails_open(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    command = "pytest & " + "😀" * (detachguard.MAX_COMMAND // 4)
    assert len(command) < detachguard.MAX_COMMAND
    assert (
        json.loads(invoke(monkeypatch, tmp_path, capsys, command))["hookSpecificOutput"]["permissionDecision"] == "deny"
    )
    assert guardlog.read_log(tmp_path / "safo/hooks/log.jsonl")[0]["diagnostic"] == "detached-parse-conservative"


@pytest.mark.parametrize(
    "command",
    [
        "pytest | cat &",
        "cat | pytest &",
        "if true; then pytest; fi &",
        "while false; do pytest; done &",
        "f(){ pytest; }; f &",
        "case x in x) pytest &;; esac",
        "env nohup pytest",
        "command nohup pytest",
        "exec nohup pytest",
        "sudo nohup pytest",
        "timeout 10 nohup pytest",
        "xargs nohup pytest",
        "(pytest) &",
        "{ pytest; } &",
        "$(echo pytest) &",
    ],
)
def test_whole_command_denied(command: str) -> None:
    assert detachguard.check(command)


@pytest.mark.parametrize(
    "command",
    [
        "pytest",
        "pytest && echo ok",
        'echo "nohup pytest"',
        "echo hi # nohup pytest",
        "cmd 2>&1",
        "cmd &> f",
        "pytest --help",
        "ls &",
        "nohup sleep 1 &",
    ],
)
def test_whole_command_allowed(command: str) -> None:
    assert not detachguard.check(command)


@pytest.mark.parametrize(
    "command",
    [
        "(" * 9000 + "x " * 9000 + ")" * 9000,
        "&" * 60000,
        "x " * 60000,
        "$(echo " * 100 + "x" + ")" * 100,
    ],
)
def test_work_budget_fails_open_promptly(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str], command: str
) -> None:
    start = time.monotonic()
    assert invoke(monkeypatch, tmp_path, capsys, command) == ""
    assert time.monotonic() - start < 2
    assert guardlog.read_log(tmp_path / "safo/hooks/log.jsonl")[0]["diagnostic"] == "detached-parse"


@pytest.mark.parametrize("body", [")", '"', "`", "$("])
def test_substitution_heredoc_detached(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str], body: str
) -> None:
    command = f"echo $(cat <<EOF\n{body}\nEOF\n) ; pytest &"
    assert detachguard.check(command)
    assert (
        json.loads(invoke(monkeypatch, tmp_path, capsys, command))["hookSpecificOutput"]["permissionDecision"] == "deny"
    )


@pytest.mark.parametrize("command", ["echo 'pytest", "echo '&"])
def test_parse_failure_one_marker_allows(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str], command: str
) -> None:
    assert invoke(monkeypatch, tmp_path, capsys, command) == ""
    assert guardlog.read_log(tmp_path / "safo/hooks/log.jsonl")[0]["diagnostic"] == "detached-parse"


def test_conservative_failure_denies_even_if_log_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    emitted: list[str] = []

    def fail_record(denied: bool, diagnostic: str = "detached-parse") -> None:
        emitted.append(capsys.readouterr().out)
        raise OSError

    monkeypatch.setattr(detachguard, "record", fail_record)
    invoke(monkeypatch, tmp_path, capsys, "pytest '&")
    assert len(emitted) == 1
    result = json.loads(emitted[0])
    assert result["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "could not be parsed" in result["hookSpecificOutput"]["permissionDecisionReason"]


@pytest.mark.parametrize("command", ['job="pytest"; "$job" &', 'launcher="nohup"; $launcher pytest'])
def test_variable_expansion_is_a_documented_gap(command: str) -> None:
    assert not detachguard.check(command)


@pytest.mark.parametrize("command", ['job=pytest; "$job" &', "launcher=nohup; $launcher pytest"])
def test_simple_literal_assignment_cooccurrence(command: str) -> None:
    assert detachguard.check(command)


@pytest.mark.parametrize(
    "command",
    ["echo $((0+" + "1" * 32750 + "))", "echo " + "$(echo " * 12 + "x" * 3000 + ")" * 12],
)
def test_nested_scan_work_budget(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str], command: str
) -> None:
    with pytest.raises(detachguard.ScanBudgetError):
        detachguard.check(command)
    assert invoke(monkeypatch, tmp_path, capsys, command) == ""
    assert guardlog.read_log(tmp_path / "safo/hooks/log.jsonl")[0]["diagnostic"] == "detached-parse"


def test_medium_scan_work_within_budget() -> None:
    assert not detachguard.check("echo $((0+" + "1" * 4000 + "))")


def test_detachguard_fast_path_defers_heavy_imports(tmp_path: Path) -> None:
    """Fast-path allow must not import safo.hooks, safo.idlecheck, board reconciler, or yaml."""
    code = (
        "import io, json, sys\n"
        "from safo import detachguard\n"
        "sys.stdin = io.StringIO(json.dumps({'tool_name': 'Bash', 'tool_input': {'command': 'echo ok'}}))\n"
        "assert detachguard.main() == 0\n"
        "heavy = sorted(\n"
        "    m for m in ('safo.hooks', 'safo.idlecheck', 'safo.modes.reconcile', 'yaml') if m in sys.modules\n"
        ")\n"
        "print(','.join(heavy))\n"
    )
    env = {
        **os.environ,
        "HOME": str(tmp_path),
        "XDG_STATE_HOME": str(tmp_path),
        "PYTHONPATH": str(Path(__file__).resolve().parent.parent / "src"),
    }
    proc = subprocess.run(  # noqa: S603 - literal python command
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
        check=True,
    )
    assert proc.stdout.strip() == ""
