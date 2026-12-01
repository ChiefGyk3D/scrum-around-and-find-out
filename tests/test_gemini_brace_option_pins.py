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
