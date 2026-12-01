# SPDX-License-Identifier: Apache-2.0
"""These false-positive and dollar cases already pass before the fix."""

import pytest

from safo.geminibrief import findings


@pytest.mark.parametrize(
    "line",
    ["ls {a,b}", "cp file{,.bak}", "git log HEAD~{1,2}", "echo --pa{i,}d", "safo {a,b}x", "--paid"],
)
def test_unrelated_braces_and_prose(line: str) -> None:
    assert list(findings(line + "\n", None, ())) == []


def test_a_brace_list_beside_a_longer_option_word_is_not_a_risk() -> None:
    """The brace rule's signal is an exact option token: `--paidly` and `--max-usd-extra` are not the paid options."""
    from safo import geminibrief

    for line in ("echo {a,b} --paidly", "echo {a,b} --max-usd-extra", "echo {a,b} --approvals", "echo {a,b} --jobs"):
        assert not geminibrief._risk_line(line, line.lower()), line
    for line in ("sa{f,}o --paid", "sa{f,}o --max-usd 5", "sa{f,}o --max-usd=5", "sa{f,}o --job 1"):
        assert geminibrief._risk_line(line, line.lower()), line
