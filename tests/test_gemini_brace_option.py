# SPDX-License-Identifier: Apache-2.0
"""Brace-expanded risk options are treated like dollar-expanded options."""

import pytest

from safo.geminibrief import GEMINI_PAID, findings


def rules(text: str) -> set[str]:
    return {rule for rule, _ in findings(text + "\n", None, ())}


@pytest.mark.parametrize(
    "template",
    [
        "safo {}",
        "sh -c 'safo {}'",
        "bash -c 'safo {}'",
        "true && safo {}",
        "sudo -u root safo {}",
        "xargs -n 1 safo {}",
        "timeout 10 safo {}",
        "/usr/bin/env safo {}",
        "echo $(safo {})",
        "echo `safo {}`",
    ],
)
@pytest.mark.parametrize("option", ["--pa{i,}d", "--p{a,}id", "--p{a,{a,}}id"])
def test_brace_option_and_dollar_parity(template: str, option: str) -> None:
    assert GEMINI_PAID in rules(template.format(option))
    assert rules(template.format("--pa$X")) == set()


def test_brace_option_scan_is_linear() -> None:
    from test_gemini_constructs import _grows_linearly

    def work(size: int) -> None:
        assert GEMINI_PAID in rules("safo --pa{" + ",".join(["i"] * size) + "}d")

    assert _grows_linearly(work)
