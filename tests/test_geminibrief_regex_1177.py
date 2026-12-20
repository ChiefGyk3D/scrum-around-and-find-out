# SPDX-License-Identifier: Apache-2.0
"""#1177: anchored regex literals beside substitutions in dispatch prose."""

from time import perf_counter

import pytest

from safo.geminibrief import (
    GEMINI_MATERIAL,
    GEMINI_PAID,
    LINE_CAP,
    TOTAL_CAP,
    _built_spans,
    _collapsed,
    findings,
    relevant,
)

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


@pytest.mark.parametrize("command", ["$[1+2] --paid", "$[1+2] approve", "$[ --paid", "$[approve"])
def test_bracket_arithmetic_stays_blocked(command: str) -> None:
    assert relevant(command, prose=True)
    assert GEMINI_PAID in dict(findings(command, prose=True))


@pytest.mark.parametrize(
    ("expansion", "tail"),
    [
        ("$(echo $(date) x approve)", ""),
        ("$(echo $(date) x)", " --paid"),
        ("${outer:-${inner:-x}}", " --paid"),
        ("$[1+$[2+3]]", " approve"),
        ("$(echo (date) x approve)", ""),
    ],
)
def test_nested_expansion_keeps_outer_span(expansion: str, tail: str) -> None:
    command = expansion + tail
    spans = _built_spans(command)
    assert (0, 2, 1) in spans
    assert (0, len(expansion), 0) in spans
    assert GEMINI_PAID in dict(findings(command, prose=True))


@pytest.mark.parametrize(
    "command",
    [
        "$(case x in x) :; approve;; esac)",
        "$(case x in a) :;; x) echo $(date); approve;; esac)",
    ],
)
def test_case_pattern_keeps_action_inside_substitution(command: str) -> None:
    assert (0, len(command), 0) in _built_spans(command)
    assert relevant(command, prose=True)
    assert GEMINI_PAID in dict(findings(command, prose=True))


@pytest.mark.parametrize("tail", [" ')'", ' ")"', r" \)", "\n)", " $(date)"])
def test_only_extra_unquoted_closer_on_same_line_extends_span(tail: str) -> None:
    spans = _built_spans("$(echo $(x))" + tail)
    assert (7, 11, 0) in spans
    assert [end for start, end, kind in spans if start == kind == 0] == [12]


def test_deep_balanced_substitutions_scan_within_budget() -> None:
    depth = (LINE_CAP - 1) // 3
    line = "$(" * depth + "x" + ")" * depth
    start = perf_counter()
    assert not relevant(line, prose=True)
    assert findings(line, prose=True) == []
    assert perf_counter() - start < BUDGET_SECONDS


@pytest.mark.parametrize(
    "expansion",
    [
        "$(printf ')' && echo ok; approve)",
        r"$(printf \) && echo ok; approve)",
        '$(printf ")" && echo ok; approve)',
        "$(printf $'$( ) $(' && echo ok; approve)",
        r"$(printf $'it\'s )' && echo ok; approve)",
        """$(echo "$(printf ')') )" && echo ok; approve)""",
        """$(echo "${x:-')'} )" && echo ok; approve)""",
        "${x:-'}' approve}",
        r"${x:-\} approve}",
        "$[']' approve]",
        r"$[\] approve]",
    ],
)
def test_literal_closer_keeps_risk_inside_expansion(expansion: str) -> None:
    assert relevant(expansion, prose=True)
    assert GEMINI_PAID in dict(findings(expansion, prose=True))
    assert (0, len(expansion), 0) in _built_spans(expansion)
    assert (0, 2, 1) in _built_spans(expansion[:-1])


def test_collapsed_unmatched_openers_scale_linearly() -> None:
    def fastest(count: int) -> float:
        line = "$(" * count
        samples = []
        for _ in range(5):
            start = perf_counter()
            for _ in range(10):
                assert _collapsed(line) == line
            samples.append(perf_counter() - start)
        return min(samples)

    small = fastest(500)
    large = fastest(2000)
    # Four times the input takes about 4x for a scan and 16x for suffix retries.
    assert large < 8 * small
    assert large < BUDGET_SECONDS
