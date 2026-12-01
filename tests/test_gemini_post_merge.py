# SPDX-License-Identifier: Apache-2.0
"""Regression cases for post-merge findings; existing behavior is pinned separately below."""

import pytest

import safo.geminibrief as gb
from test_gemini_constructs import _grows_linearly, rules

CASES = [
    "bash -c 'sa{f,}o --paid'",
    "sh -c 'sa{f,}o --paid'",
    "eval 'sa{f,}o --paid'",
    "sudo -u root sa{f,}o --paid",
    "xargs -n 1 sa{f,}o --paid",
    "timeout 10 sa{f,}o --paid",
    "nice -n 5 sa{f,}o --paid",
    "/usr/bin/env sa{f,}o --paid",
    "sa{f,\\\n}o --paid",
    "echo ok && \\\nsa{f,}o --paid",
    "sudo -u root \\\nsa{f,}o --paid",
]


@pytest.mark.parametrize("case", CASES)
def test_brace_risk_and_dollar_parity(case: str) -> None:
    assert gb.GEMINI_PAID in rules(case)
    assert gb.GEMINI_PAID in rules(case.replace("sa{f,\\\n}o", "$CMD").replace("sa{f,}o", "$CMD"))
    assert rules(case.replace(" --paid", "")) == []


def test_already_passing_pins() -> None:
    """These false-positive and dollar cases already pass before the fix."""
    assert rules("cp file file{,.bak}") == []
    assert rules("git show branch{1..3}") == []
    assert gb.GEMINI_PAID in rules("$CMD --paid")


def test_even_backslashes_do_not_join() -> None:
    assert gb._join("a\\\\\nb") == "a\\\\\nb"


def test_long_folded_line() -> None:
    assert gb.GEMINI_PAID in rules("x" * 3995 + "\\\n{a,b} --paid")


@pytest.mark.parametrize("text", ["x\\", "x\0", "$(broken", "'" + "(" * 100])
def test_unreadable_retry_terminates(monkeypatch: pytest.MonkeyPatch, text: str) -> None:
    monkeypatch.setattr(gb, "_lex", lambda _: None)
    assert gb._expansion_at_command(text) == gb._expansion_at_command(text)


def test_folding_linear() -> None:
    def work(size: int) -> None:
        gb._join(("abc\\\n" * size) + "end")

    assert _grows_linearly(work)
