# SPDX-License-Identifier: Apache-2.0
"""Round 5 (review findings F-18 to F-21 and the batched automated-review items on the effective command word).

One effective-command-word walk serves the splice test and the unclosed-quote test; redirections, assignment prefixes
and wrappers are passed over the same way everywhere. Fixtures are synthetic.
"""

from __future__ import annotations

import time

import pytest

from safo import localdraft

REFUSED = [
    # F-18 a redirection written against a digit or a dash
    "echo <3",
    "echo <-x",
    "echo <3 <-x",
    "echo hi <9",
    # F-19 glob, bracket and tilde words at a command position
    "[r]m victim",
    "r? victim",
    "r* victim",
    "~ victim",
    "~/bin/x victim",
    "~root/x victim",
    "FOO=1 [r]m victim",
    "env [r]m victim",
    # F-20 executable suffixes
    "PowerShell.exe Get-Process",
    "PoWeRsHeLl.ExE Get-Process",
    "CMD.EXE /c dir",
    "cmd.exe /c dir",
    "C:\\Windows\\System32\\cmd.EXE /c dir",
    "pwsh.exe -Command x",
    "Python.exe -c x",
    "sudo PowerShell.exe Get-Process",
    # batched: the capitalized-shell prose exemption does not cover a cmdlet
    "PowerShell is Get-Process",
    "Cmd is Remove-Item",
    # batched: a redirection with its target attached does not swallow the command word
    ">&1 rm victim 'y",
    '2>&1 rm victim "y',
    ">out rm victim 'y",
    # batched: a digit-led word is not a redirection
    'timeout 5 rm victim "y',
    # batched: the word walk has no ten-word cap
    "FOO=1 " * 12 + "rm victim 'y",
    "env " + "A=1 " * 12 + "rm victim 'y",
    "nice -n 5 -n 5 -n 5 -n 5 -n 5 -n 5 rm victim 'y",
    # batched: a lone expansion is a command word too
    "$cmd",
    "${cmd}",
    "FOO=1 $cmd",
]


@pytest.mark.parametrize("text", REFUSED)
def test_round5_forms_are_refused(text: str) -> None:
    assert any(r.startswith("unsafe-command") for r in localdraft._unsafe_output_reasons(text)), text
    assert any(r.startswith("unsafe-command count=") for r in localdraft.check_draft("comment", None, text)), text


def test_title_and_body_combined_forms_are_checked_for_commands() -> None:
    # F-21: a command split across the title and the body is only one line when the two are joined
    for title, body in [("r\\", "m victim"), ("[r]", "m victim"), ("echo hi", ">out")]:
        why = localdraft.check_draft("issue", title, body + "\nEpic: #1")
        assert any("unsafe-command" in r for r in why), (title, body, why)
    why = localdraft.check_draft("comment", "r\\", "m victim")
    assert any("title and body combined" in r and "unsafe-command" in r for r in why), why


@pytest.mark.parametrize(
    "text",
    [
        "Use `$1` in the script.",
        "Cost: $5 per run.",
        "$12.50",
        "* a bullet about the build",
        "* Note: the build is green.",
        "**Note:** the build is green.",
        "Really? Yes it is.",
        "What? Nothing changed.",
        "The PowerShell module is supported.",
        "Pick a number from 1 to 5.",
        "It works in about ~5 minutes.",
        "Weather is fine today.",
    ],
)
def test_round5_prose_still_passes(text: str) -> None:
    assert localdraft.check_draft("comment", None, text) == [], text


@pytest.mark.parametrize(
    "text", ["[" * 5_000 + "x y", "* " * 9_000 + "r? x", "?" * 20_000 + " x", "A=1 " * 5_000 + "$x"]
)
def test_round5_checks_run_in_bounded_time(text: str) -> None:
    start = time.monotonic()
    localdraft._unsafe_output_reasons(text)
    assert time.monotonic() - start < 5


# round 6 (F-22 to F-24 and two automated-review items)
ROUND6_REFUSED = [
    # F-22: a backslash-newline joins a word, with no space inserted
    "c\\\np victim",
    "po\\\nwershell Get-Process",
    "cm\\\nd.exe /c dir",
    "en\\\nv rm x",
    "r\\\nm victim",
    # F-23: a Windows execution family with any operand is a command, prose word or not
    "PowerShell.exe is payload",
    "PoWeRsHeLl.ExE the payload",
    "CMD.EXE is payload",
    "Cscript.EXE is payload",
    "Wscript is payload",
    "PowerShell is supported",
    "Cmd is the old shell",
    # review item 1: quoted wrapper words and unclosed quotes keep the command table in force
    "'env' rm victim 'y",
    "sudo reboot '",
    'doas reboot "',
    "nohup x '",
    "xargs rm 'y",
    # review item 2: a glob in a path-qualified command word
    "/bin/r? victim",
    "/usr/b?n/rm victim",
    "./r* victim",
]


@pytest.mark.parametrize("text", ROUND6_REFUSED)
def test_round6_forms_are_refused(text: str) -> None:
    assert any(r.startswith("unsafe-command") for r in localdraft._unsafe_output_reasons(text)), text


def test_round6_split_word_is_one_line() -> None:
    from safo import draftscan

    assert draftscan.count_commands("c\\\np victim") == 1
    assert draftscan.count_commands("a long prose line \\\ncontinues here") == 0


# round 7 (F-25) and the allowlist redesign: every redirection form is refused whatever the command word is
ROUND7_REFUSED = [
    "evil<>input",
    "evil 123<>input",
    "evil <> input",
    "evil 3<>input",
    "evil>|out",
    "evil >& 2",
    "evil &> out",
    "evil 2>&1",
    "evil 0<&3",
    "evil <<EOF",
    "evil <<<x",
    "The <> out",
    "x $(y)",
    "The $(rm victim)",
    "The ${x}",
    "echo $'x'",
    "rm --flag value",
    "rm victim",
    "if rm victim; then",
    "FOO=1 rm victim",
    "env rm victim",
    "nice -n 5 rm victim",
    "true && rm victim",
    "The build is green; rm victim",
    "The build is green | rm victim",
]


@pytest.mark.parametrize("text", ROUND7_REFUSED)
def test_round7_forms_are_refused(text: str) -> None:
    assert any(r.startswith("unsafe-command") for r in localdraft._unsafe_output_reasons(text)), text


ROUND7_PROSE = [
    "Thanks for the review, I will update the branch.",
    "This PR fixes the flaky retry test.",
    "The build is green; the docs follow in the next change.",
    "We should not merge this before the release.",
    "It's fine, don't worry about the old behavior.",
    "Fixes #12",
    "Summary",
    "## Summary",
    "1. Open the settings page.".replace("Open", "See"),
    "3 files changed, 40 lines added",
    "Cost: $5 per run.",
    "Use `code` in the text.",
    "If the check fails, retry once.",
    "Time is short, so please review today.",
    "(See the notes above.)",
    "I think the tests pass.",
]


@pytest.mark.parametrize("text", ROUND7_PROSE)
def test_round7_ordinary_prose_passes(text: str) -> None:
    assert localdraft.check_draft("comment", None, text) == [], text


# documented over-blocks of the redirection rule (a redirection of any form is refused) and quote-aware clauses (F-24)
ROUND7_OVERBLOCK = ["a < b", "x<=y", "Result was a > b in two cases.", "Latency rose -> 5.0 seconds.", "a<1", "x -> y"]
ROUND7_QUOTED_PASS = ['The value is ">out".', 'The example is "ok; rm victim".', "Say 'a | b' to the shell."]


@pytest.mark.parametrize("text", ROUND7_OVERBLOCK)
def test_round7_comparisons_are_refused_as_redirections(text: str) -> None:
    assert any(r.startswith("unsafe-command") for r in localdraft._unsafe_output_reasons(text)), text


@pytest.mark.parametrize("text", ROUND7_QUOTED_PASS)
def test_round7_quoted_operators_are_literal(text: str) -> None:
    assert localdraft.check_draft("comment", None, text) == [], text


# round 8 (F-26 and two review items)
ROUND8_REFUSED = [
    # F-26: a tag-shaped word is still a redirection
    "evil <foo>bar",
    "evil<foo>bar",
    "evil <b>out",
    # a code span at a command position or attached to a word is read by the shell as a substitution
    "`rm victim` now",
    "x; `rm victim`",
    "echo x`rm victim`y",
    "The`rm victim`",
    "see `rm victim`x",
    # a backslash before a quote or an operator reads differently with and without the shell's escape rule
    "evil \\<in",
    "evil \\>out",
    "r\\'m' victim",
    'rm\\" victim',
    "C:\\Windows\\System32\\cmd.EXE /c dir",
    "\\rm victim",
    "echo \\'; rm victim; echo \\'",
    'echo \\"; rm victim; echo \\"',
    # a span whose own text is harmless can still be the command the shell runs
    "`evil` victim",
    "x; `evil` victim",
    "echo x`evil`y",
    "The`evil`",
]


@pytest.mark.parametrize("text", ROUND8_REFUSED)
def test_round8_forms_are_refused(text: str) -> None:
    assert any(r.startswith("unsafe-command") for r in localdraft._unsafe_output_reasons(text)), text


@pytest.mark.parametrize(
    "text", ["Use `code` in the text.", "The option `verbose` is new.", "The flag `--all` is new."]
)
def test_round8_prose_with_spans_still_passes(text: str) -> None:
    assert not any(r.startswith("unsafe-command") for r in localdraft._unsafe_output_reasons(text)), text
