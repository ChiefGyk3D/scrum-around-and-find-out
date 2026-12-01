# SPDX-License-Identifier: Apache-2.0
"""These cases already pass before the #776 fix and pin existing behavior."""

import pytest

from safo.geminibrief import GEMINI_MATERIAL, GEMINI_PAID, _expansion_at_command, findings


@pytest.mark.parametrize("line", ["$BIN --paid", '"$BIN" --paid'])
def test_dollar_command_with_paid_option(line: str) -> None:
    assert {rule for rule, _ in findings(line + "\n", None, ())} == {GEMINI_MATERIAL, GEMINI_PAID}


@pytest.mark.parametrize(
    "line",
    ["echo {a,b}", "git diff {1..3}", "cp file file{,.bak}", "sa{f}o ask", '"sa{f,}o" ask'],
)
def test_literal_or_argument_braces_remain_unflagged(line: str) -> None:
    assert not _expansion_at_command(line)
    assert list(findings(line + "\n", None, ())) == []


@pytest.mark.parametrize("line", ["env FOO=bar $BIN --paid", "exec $BIN --paid", "command -p $BIN --paid"])
def test_wrapped_dollar_with_paid_option(line: str) -> None:
    assert GEMINI_PAID in {rule for rule, _ in findings(line + "\n", None, ())}
