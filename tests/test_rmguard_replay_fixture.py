# SPDX-License-Identifier: Apache-2.0
"""The replay tool against a committed, sanitized transcript fixture (#1019), so CI can replay without a home."""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]


def load_tool(name: str) -> Any:
    """tools/ is not a package: load a script by path."""
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rmguard_replay = load_tool("rmguard_replay")

FIXTURE_DIR = ROOT / "tests" / "data" / "rmguard_replay"
FAKE_HOME = "/home/dev"
FIXTURE_FLOOR = 8  # lines in the fixture; the same number is pinned in tools/guard_fix_gate.json

# Private-looking text that must never be committed in a fixture. Each entry is (name, pattern).
PRIVATE = {
    "a real home directory": re.compile(r"/home/(?!dev\b)[a-z][\w.-]*|/Users/(?!dev\b)\w+"),
    "a secret-looking token": re.compile(
        r"gh[pousr]_[A-Za-z0-9]{10,}|sk-[A-Za-z0-9]{10,}|AKIA[0-9A-Z]{8,}|eyJ[A-Za-z0-9_-]{10,}"
    ),
    "a private key block": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY"),
    "an address that is not a placeholder": re.compile(
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b|@(?!example\.(?:com|org))[\w-]+\.\w+"
    ),
    "a hostname": re.compile(r"\b[a-z0-9-]+\.(?:local|lan|internal|corp|home\.arpa)\b"),
}


def private_findings(text: str) -> list[str]:
    return [name for name, pattern in PRIVATE.items() if pattern.search(text)]


def fixture_files() -> list[Path]:
    return sorted(FIXTURE_DIR.glob("*/*.jsonl"))


def test_fixture_is_collected_and_holds_only_placeholders() -> None:
    files = fixture_files()
    assert files, "no fixture transcript was collected"
    lines = sum(len([x for x in f.read_text(encoding="utf-8").splitlines() if x.strip()]) for f in files)
    assert lines >= FIXTURE_FLOOR, "fixture entries were deleted"
    for path in files:
        assert private_findings(path.read_text(encoding="utf-8")) == [], path.name


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('{"cwd":"/home/alice/src/x"}', "a real home directory"),
        ('{"command":"echo ghp_abcdefghijklmnop"}', "a secret-looking token"),
        ('{"command":"ssh 192.0.2.7"}', "an address that is not a placeholder"),
        ('{"command":"ping nas.lan"}', "a hostname"),
        ('{"command":"mail bob@corp-mail.net"}', "an address that is not a placeholder"),
    ],
)
def test_the_sanitization_check_bites(text: str, expected: str) -> None:
    assert expected in private_findings(text)


def test_the_sanitization_check_passes_the_placeholders() -> None:
    assert private_findings('{"cwd":"/home/dev/work","command":"mail a@example.com"}') == []


def test_replay_counts_and_blocks_over_the_fixture(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("HOME", FAKE_HOME)
    assert rmguard_replay.main(["--projects", str(FIXTURE_DIR)]) == 0
    out = capsys.readouterr().out
    assert "total Bash commands: 5\n" in out
    assert "evaluated (a delete word, a character that can build one, or a zone): 3\n" in out
    assert "blocked: 2 (2 distinct)\n" in out
    assert "internal errors: 0 " in out
    assert "a glob inside a shared dev directory" in out
    assert "removal of a shared dev directory or one of its parents" in out


def test_replay_prints_no_unredacted_home(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("HOME", FAKE_HOME)
    rmguard_replay.main(["--projects", str(FIXTURE_DIR)])
    assert FAKE_HOME + "/" not in capsys.readouterr().out


def test_replay_over_an_empty_directory_reports_zero_not_a_pass_by_accident(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("HOME", FAKE_HOME)
    rmguard_replay.main(["--projects", str(tmp_path)])
    assert "total Bash commands: 0\n" in capsys.readouterr().out  # the counts test above would fail on this
