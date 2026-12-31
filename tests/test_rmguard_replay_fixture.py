# SPDX-License-Identifier: Apache-2.0
"""The replay tool against a committed, sanitized transcript fixture (#1019), so CI can replay without a home."""

from __future__ import annotations

import importlib.util
import os
import re
from pathlib import Path
from typing import Any

import pytest

import safo.rmguard as rmguard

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
FIXTURE_FLOOR = 25  # lines in the fixture; the same number is pinned in tools/guard_fix_gate.json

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
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # #1183 requires a real .git directory at the recorded cwd. Replay a copy under an isolated home.
    home = tmp_path.resolve()
    monkeypatch.setattr(rmguard, "SYSTEM_GITCONFIG", str(home / "etc-gitconfig"))
    monkeypatch.setenv("HOME", str(home))
    # Prefer /usr/bin:/bin when /usr/bin/python3 exists (avoids group-writable /usr/local/bin on Ubuntu/GHA);
    # fall back to /usr/local/bin:/usr/bin:/bin on slim Python containers where python3 lives in /usr/local/bin.
    safe_path = "/usr/bin:/bin" if os.path.exists("/usr/bin/python3") else "/usr/local/bin:/usr/bin:/bin"
    monkeypatch.setenv("PATH", safe_path)
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    for name in list(os.environ):
        if name.startswith(("GIT_", "PYTHON", "LD_")) or name in {"EDITOR", "VISUAL", "PAGER", "SSH_ASKPASS"}:
            monkeypatch.delenv(name)
    monkeypatch.setenv("GIT_PAGER", "cat")
    monkeypatch.setenv("PAGER", "cat")
    monkeypatch.setenv("GIT_EDITOR", "false")
    (home / ".local/share/example-dev/agents/worker-a/.git").mkdir(parents=True)
    nested_hooks = home / ".local/share/example-dev/agents/worker-d/repo/.git/hooks"
    nested_hooks.mkdir(parents=True)
    hook = nested_hooks / "pre-commit"
    hook.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    hook.chmod(0o755)
    (home / ".local/share/example-dev/agents/worker-d/repo/sub").mkdir(parents=True)
    projects = home / "projects"
    for path in fixture_files():
        copy = projects / path.relative_to(FIXTURE_DIR)
        copy.parent.mkdir(parents=True, exist_ok=True)
        copy.write_text(path.read_text(encoding="utf-8").replace(FAKE_HOME, str(home)), encoding="utf-8")

    assert rmguard_replay.main(["--projects", str(projects)]) == 0
    out = capsys.readouterr().out
    assert "total Bash commands: 22\n" in out
    assert "evaluated (a delete word, a character that can build one, or a zone): 20\n" in out
    assert "blocked: 10 (10 distinct)\n" in out
    assert "switch -c feat/test" not in out
    assert "worktree add -b feat/new" not in out
    assert "worktree add --no-track -b feat/no-track" not in out
    assert "diff --stat" not in out
    assert "json.loads" not in out
    assert "checkout main" not in out
    assert "merge --no-edit origin/main" not in out
    assert "cherry-pick abc1234" not in out
    assert "awk '{print" not in out
    assert "s/a/b/e" in out
    assert "cherry-pick --strategy=<redacted>" in out
    assert "cherry-pick --edit abc1234" in out
    assert "branch -D feat/old" in out
    assert "worktree add --no-track ~/.local/share/example-dev/agents/worker-f" in out
    assert "worktree remove" in out
    assert "gpg.ssh.defaultKeyCommand" in out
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
