# SPDX-License-Identifier: Apache-2.0
"""#1115: a `--` option inside a Markdown code span (`agy --help`) is prose, not a spliced option. The closing
backtick of the span is not a splice. Two real briefs that never call Gemini were refused for it. A backtick inside
the option word, or an option built any other way, stays blocked.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from safo.geminibrief import GEMINI_MATERIAL, GEMINI_PAID, findings

DATA = Path(__file__).parent / "data"


def _rules(brief: str, prose: bool = True) -> set[str]:
    return {rule for rule, _ in findings(brief, prose=prose)}


@pytest.mark.parametrize("name", ["gemini_false_positive_codex_brief.txt", "gemini_false_positive_agy_brief.txt"])
def test_real_briefs_with_options_in_code_spans_are_allowed(name: str) -> None:
    rules = _rules((DATA / name).read_text())
    assert GEMINI_PAID not in rules
    assert GEMINI_MATERIAL not in rules


@pytest.mark.parametrize(
    "sentence",
    [
        "run `agy --version` and `agy --help` only, and read `.codex/hooks.json`",
        "No `--dangerously-*` flag anywhere; trust lives in `.codex/hooks.json`",
        "check `tool --help` then open `$HOME/notes.txt`",
        "$BIN `agy --help`, then `agy --version`. Read `$HOME/a.txt`;",  # punctuation after the span (PR 1116 review)
        "Emits `bwrap` argv: `--die-with-parent` (note: includes `--unshare-net`!), and [`--json`]",
        "Use `safo-mem` with (`--root`) and (`--zone`)",
    ],
)
def test_an_option_closed_by_a_code_span_backtick_is_prose(sentence: str) -> None:
    assert GEMINI_PAID not in _rules(sentence)


@pytest.mark.parametrize(
    "brief",
    [
        "$BIN `x` --pa`true`id job.md",  # a backtick inside the option word still splices it
        "run `$BIN --pa''id job.md`",  # a quote pair inside the option, inside a span
        "use `$(gemini) --pai\\d` now",  # a backslash inside the option
        "$BIN job.md --paid",  # a plain risk option after a built word
        "`$BIN --paid`",  # a plain risk option inside a span with a built word
        "echo \\`; $BIN --pa` x",  # an escaped backtick opens no span, so the backtick after --pa still splices
        "echo \\\\`true`; $BIN --pa` printf id`",  # an escaped backslash before a real backtick: fail closed
        "`x` $BIN --pa`id`, done",  # two backticks in the option word, even with punctuation after
        "`x` $BIN (--pa`id`)",  # two backticks inside parens still stays blocked
        "($BIN --pa`id)",  # letters after the backtick inside parens still stays blocked
        "(`$BIN --pa`)",  # real subshell command substitution with expansion inside parens still stays blocked
    ],
)
def test_spliced_or_risk_options_stay_blocked(brief: str) -> None:
    assert GEMINI_PAID in _rules(brief)
