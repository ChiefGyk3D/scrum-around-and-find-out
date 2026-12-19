# SPDX-License-Identifier: Apache-2.0
"""#1177: anchored regex literals beside substitutions in dispatch prose."""

from time import perf_counter

import pytest

from safo.geminibrief import GEMINI_MATERIAL, GEMINI_PAID, LINE_CAP, TOTAL_CAP, findings, relevant

BUDGET_SECONDS = 2.0  # allows coverage tracing and xdist contention in CI; quadratic regressions take >30s
LITERALS = [r"-->\s*$", "-->$", "--[a-z]+$", "--[A-Za-z0-9_-]*$", r"--[^\n]*$", "--.*$"]


@pytest.mark.parametrize("literal", LITERALS)
@pytest.mark.parametrize("wrapper", ["{}", "`{}`", "`{}`,"])
def test_regex_in_prose_does_not_mask_a_paid_invocation(literal: str, wrapper: str) -> None:
    sentence = f"Match {wrapper.format(literal)} in the output of $(date)"
    assert findings(sentence, prose=True) == []
    assert not relevant(sentence, prose=True)
    assert GEMINI_PAID in dict(findings(sentence + "\nsafo gemini paid --prompt-file p.md", prose=True))


@pytest.mark.parametrize(
    "command",
    [
        "$BIN --$OPT",
        "$BIN --pa''id",
        r"$BIN --pa\id",
        'set -- --$OPT; "$BIN" "$@"',
        "$BIN --.*$OPT",
        "$BIN --[$OPT]+$",
        "$BIN --[a-z]+$suffix",
        "$BIN --[" + "a" * 65 + "]+$",
        "$BIN --[a-z]+$ --$OPT",
    ],
)
def test_constructed_options_stay_blocked(command: str) -> None:
    assert GEMINI_PAID in dict(findings(command, prose=True))


def test_free_ask_still_requires_material_disclosure() -> None:
    assert GEMINI_MATERIAL in dict(findings("safo gemini ask --prompt-file p.md", prose=True))


def test_overlong_prose_fails_closed_before_adjacency_scan() -> None:
    line = "a" * 16_000 + '""--[a-z]+$'
    start = perf_counter()
    is_relevant = relevant(line, prose=True)
    result = dict(findings(line, prose=True))
    elapsed = perf_counter() - start

    assert elapsed < BUDGET_SECONDS
    assert is_relevant
    assert f"longer than {LINE_CAP} characters" in result[GEMINI_PAID]


def test_repeated_full_length_prose_scans_within_budget() -> None:
    suffix = '""--[a-z]+$'
    line = "a" * (LINE_CAP - len(suffix)) + suffix
    prompt = "\n".join([line] * 20)
    start = perf_counter()
    is_relevant = relevant(prompt, prose=True)
    result = findings(prompt, prose=True)
    elapsed = perf_counter() - start

    assert elapsed < BUDGET_SECONDS
    assert not is_relevant
    assert result == []


def test_total_limit_fails_closed_on_short_lines() -> None:
    prompt = "a\n" * (TOTAL_CAP // 2) + "a"
    assert relevant(prompt, prose=True)
    assert set(dict(findings(prompt, prose=True))) == {GEMINI_PAID, GEMINI_MATERIAL}


def test_expired_deadline_fails_closed_in_prefilter() -> None:
    assert relevant("ordinary prose", prose=True, deadline=0)
    assert set(dict(findings("ordinary prose", prose=True, deadline=0))) == {GEMINI_PAID, GEMINI_MATERIAL}


def test_many_harmless_options_scan_in_linear_time() -> None:
    line = "$X " + "--foo " * ((LINE_CAP - 3) // 6)
    assert len(line) <= LINE_CAP
    start = perf_counter()
    result = findings(line, prose=True)
    elapsed = perf_counter() - start

    assert elapsed < BUDGET_SECONDS
    assert result == []


@pytest.mark.parametrize("tail", [".", ",", ";", ")", "]", ":"])
def test_anchored_regex_with_trailing_punctuation_is_prose(tail: str) -> None:
    sentence = f"Explain $HOME; regex --[a-z]${tail}"
    assert findings(sentence, prose=True) == []


@pytest.mark.parametrize(
    "command",
    [
        "Explain $BIN --model=$MODEL.",
        "Explain $BIN --flag=$X",
        "$BIN --[a-z]$?",
        "$BIN --[a-z]$!",
        "$BIN --[a-z]$X.",
        "$BIN --pa''id.",
    ],
)
def test_spliced_options_with_trailing_punctuation_stay_blocked(command: str) -> None:
    assert GEMINI_PAID in dict(findings(command, prose=True))


@pytest.mark.parametrize(
    "line",
    ["$(" * 1300 + ")", "$a " * 1000, "$a" * 1300, "$(" * 1999 + ")", "'" * 4000, '"$X"' * 1000, "${" * 1300 + "}"],
)
def test_adversarial_expansions_scan_in_linear_time(line: str) -> None:
    assert len(line) <= LINE_CAP
    start = perf_counter()
    relevant(line, prose=True)
    findings(line, prose=True)
    elapsed = perf_counter() - start

    assert elapsed < BUDGET_SECONDS


@pytest.mark.parametrize(
    "command",
    [
        "$(" * 600 + "approve" + ")" * 600,
        "$(" * 600 + "which x --paid" + ")" * 600,
        "$(" * 600 + ") approve",
        "$a" * 600 + "sk",
        "$(echo $(echo $(approve)))",
        "$BIN " * 300 + "paid",
    ],
)
def test_nested_expansion_bypasses_stay_blocked_when_deep(command: str) -> None:
    assert GEMINI_PAID in dict(findings(command, prose=True))
