# SPDX-License-Identifier: Apache-2.0
"""Round 4: shell syntax is detected structurally, before any command table (review findings F-14 to F-17).

Shell syntax on a line (process substitution, every redirection and here-string form, ANSI-C and quote splices in a
word at a command position) is refused whatever the first word is. The family table stays as the second layer for plain
commands. Fixtures are synthetic.
"""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from safo import localdraft
from test_localdraft import Env

REFUSED = [
    # F-14 process substitution
    "echo <(rm victim)",
    "cat >(rm victim)",
    "diff <(rm x) y",
    "echo hi <(sudo reboot)",
    "x=<(rm y)",
    "echo <(ls) <(ls)",
    # F-15 redirection forms, with and without an execution family
    "bash 2>&1",
    "bash &>>out.log",
    "bash >|out.log",
    "bash &>out",
    "sh >&2",
    "sh <&3",
    "bash > out",
    "bash 2>& 1",
    "Bash 2>&1",
    "/bin/sh 2>&1",
    "zsh >> log",
    "echo hi 2>&1",
    "echo hi >out",
    "echo hi >>out",
    "echo hi &>out",
    "echo <<<'x'",
    "cat <in",
    # F-16 splices and quoting in the first word
    "r$''m victim",
    'r$""m victim',
    "$'rm' victim",
    "r''m victim",
    'r""m victim',
    "r\\m victim",
    "\\rm victim",
    "'rm' victim",
    '"rm" victim',
    "r'm' victim",
    '"r"m victim',
    "rm{,} x",
    "rm${IFS}victim",
    "$HOME/bin/x victim",
    "$cmd victim",
    "${cmd} victim",
    "echo hi; r''m victim",
    "ls | r''m victim",
    # F-17 case-insensitive platforms
    "PowerShell Get-Process",
    "Pwsh Get-Process",
    "POWERSHELL Remove-Item x",
    "Cmd dir",
    "CMD /c dir",
    # (a) a leading greater-than marker with no space is read both ways
    ">rm victim",
    ">sudo reboot",
    ">>rm victim",
    "> sudo reboot",
    # (b) lexer first; an unparseable quoted first word is refused
    "'rm victim",
    '"rm victim',
    '"sudo" reboot',
    "\\sudo reboot",
]


@pytest.mark.parametrize("text", REFUSED)
def test_structure_is_refused(text: str) -> None:
    assert any(r.startswith("unsafe-command") for r in localdraft._unsafe_output_reasons(text)), text
    assert any(r.startswith("unsafe-command count=") for r in localdraft.check_draft("comment", None, text)), text


@pytest.mark.parametrize(
    "text",
    [
        "It's fixed.",
        "Don't panic.",
        "Alice's note is below.",
        '"Quoted" text starts this line.',
        "Cost is $5 per run.",
        "Use $HOME in the path.",
        "x -> y and a => b",
        "a >= b and c <= d",
        "Result was a > b in two cases.",
        "Quote:\n> The earlier text was clear.",
        "Latency rose -> 5.0 seconds.",
        "See (the section above) for details.",
        "Windows is supported; Linux too.",
        "PowerShell is supported.",
        "PowerShell 7 is supported.",
        "Cmd is the old shell.",
        "echo r!m",
        "Version 3.2 is out.",
    ],
)
def test_prose_still_passes(text: str) -> None:
    assert localdraft.check_draft("comment", None, text) == [], text


@pytest.mark.parametrize(
    "reply", ["echo <(rm victim)", "bash 2>&1", "r$''m victim", "PowerShell Get-Process", ">rm victim"]
)
def test_structure_refusal_is_withheld_end_to_end(tmp_path: Path, reply: str) -> None:
    env = Env(tmp_path, reply)
    code, out, err = env.run(["comment", "--repo", "o/r", "--number", "1", "--post-without-review", "draft"])
    assert code == localdraft.EXIT_REFUSED, reply
    assert "unsafe-command count=" in out and "withheld" in out
    assert "victim" not in out + err and env.read("gh.args") == ""


@pytest.mark.parametrize(
    "text",
    [
        "<(" * 8_000,
        "r$'' " * 3_000,
        "2>&1 " * 4_000,
        "&>>" * 6_000,
        ">|" * 9_000,
        "bash " * 3_000 + "2>&1",
        "'" * 19_000,
        "\\" * 19_000,
        "$" * 19_000,
        "a{" * 9_000,
        ">" * 19_000,
        "<<<" * 6_000,
    ],
)
def test_structure_patterns_run_in_bounded_time(text: str) -> None:
    start = time.monotonic()
    localdraft._unsafe_output_reasons(text)
    assert time.monotonic() - start < 5
