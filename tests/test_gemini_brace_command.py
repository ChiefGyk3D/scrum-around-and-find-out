# SPDX-License-Identifier: Apache-2.0
"""Brace lists in command position are treated as built commands (#776)."""

import pytest

from safo.geminibrief import GEMINI_PAID, _expansion_at_command, findings
from test_gemini_constructs import _grows_linearly


def rules(text: str) -> list[str]:
    return [rule for rule, _ in findings(text, None, ())]


@pytest.mark.parametrize("prefix", ["", "echo ok; ", "env ", "X=1 command "])
def test_brace_command_matches_dollar_command(prefix: str) -> None:
    brace = prefix + "sa{f,}o gema{in,}i ask $(date) --paid\n"
    dollar = prefix + "$X $Y ask $(date) --paid\n"
    assert GEMINI_PAID in rules(dollar)
    assert rules(brace) == rules(dollar)
    assert _expansion_at_command(brace)


def test_partly_quoted_command() -> None:
    assert _expansion_at_command('"sa"{f,}o --paid')
    assert GEMINI_PAID in rules('"sa"{f,}o --paid\n')


@pytest.mark.parametrize("line", ["sa{f,}o --paid", '"sa"{f,}o --paid'])
def test_brace_command_with_paid_option(line: str) -> None:
    assert rules(line + "\n") == rules("$BIN --paid\n")
    assert GEMINI_PAID in rules(line + "\n")


def test_large_command_word_is_linear_and_deep_word_fails_closed() -> None:
    def work(size: int) -> None:
        assert _expansion_at_command("x{" + ",".join("abcdefghij" for _ in range(size)) + "} --paid")

    assert _grows_linearly(work)
    assert _expansion_at_command("x" + "{" * 65 + "a" + "}" * 65 + " --paid")


@pytest.mark.parametrize("prefix", ["env -u FOO ", "command -p ", "env FOO=bar ", "exec "])
def test_wrapped_brace_command(prefix: str) -> None:
    assert _expansion_at_command(prefix + "sa{f,}o --paid")
    assert GEMINI_PAID in rules(prefix + "sa{f,}o --paid\n")


def test_unreadable_brace_command() -> None:
    assert _expansion_at_command('sa{f,}o --paid "')
    assert GEMINI_PAID in rules('sa{f,}o --paid "\n')


def test_oversized_brace_command_is_linear() -> None:
    def work(size: int) -> None:
        assert GEMINI_PAID in rules("sa{f,}o --paid " + "x" * (4001 * size) + "\n")

    assert _grows_linearly(work)


@pytest.mark.parametrize("tail", ["foo", "", "--ordinary"])
def test_brace_without_risk_matches_dollar(tail: str) -> None:
    assert rules("{a,b} " + tail + "\n") == rules("$BIN " + tail + "\n") == []
