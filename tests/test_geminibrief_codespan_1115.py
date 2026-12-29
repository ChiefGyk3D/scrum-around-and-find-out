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


@pytest.mark.parametrize("prose", [True, False])
@pytest.mark.parametrize(
    "sentence",
    [
        # Plan Section 0 item 8 exact failing patterns (#1261)
        (
            "3. `safo rmguard` (`rmguard.py`): allow benign ambient `GIT_PAGER=cat`/`PAGER=cat`/`GIT_EDITOR=false`, "
            "resolve nested repo root inside `agents/<name>`, skip `git_hooks_ok` only for read-only "
            "`status`/`diff`/`rev-parse`/`log`/`branch` without `-c`/`--ext-diff`/`--output`"
        ),
        (
            "4. `lead-text-guard`: bypass `gh --help`/`-h`/`help`; measure actual stdin heredoc length "
            "for `--body-file - <<'EOF'` instead of placeholder `401`"
        ),
        'Reproduce with `rmguard.py` set literal `{"", "cat"}` / `<<\'EOF\'` / `--help`/`-h`',
        'allow `{"", "cat"}` and `--help`/`-h`',
        'allow `{"", "cat"}` in `rmguard.py` (no `--ext-diff`/`--output`)',
        "strip quoted heredoc (`<<'EOF'`, `<<\"EOF\"`, `<<\\EOF`) on `--help`/`-h`",
        "Use `--help`/`-h` or `--version`/`-v`.",
        "check `--help`/`--version`, then `foo`",
        "check `foo --bar`/`baz --qux` and `x`",
        "check `a` and (`--foo`/`--bar`): done",
        'Read `$HOME/notes.txt`, allow `{"", "cat"}`, and support `--help`/`-h`',
    ],
)
def test_1261_slash_joined_codespan_options_are_prose(sentence: str, prose: bool) -> None:
    rules = _rules(sentence, prose=prose)
    assert GEMINI_PAID not in rules
    assert GEMINI_MATERIAL not in rules


@pytest.mark.parametrize(
    "brief",
    [
        # Spliced options, expansions, and wildcards inside slash-joined spans MUST stay blocked
        "`$BIN --pa`/`x`",
        "(`$BIN --pa`/`x`)",
        "allow `foo` and `$BIN --pa`/`-h`",
        "allow `foo` and `sa{f,}o --pa`/`-h`",
        "allow `foo` and `--help`/`--$OPT`",
        "allow `foo` and `--help`/`--paid`",
        "allow `foo` and `--help`/`--pa''id`",
        r"allow `foo` and `--help`/`--pa\id`",
        "allow `foo` and `--help`/`--pa{i,}d`",
        "allow `foo` and `--help`/`--pa'x'd`",
        'allow `foo` and `--help`/`--pa"x"d`',
        "allow `foo` and `--$OPT`/`-h`",
        "allow `foo` and `--pa''id`/`-h`",
        r"allow `foo` and `--pa\id`/`-h`",
        "allow `foo` and `--help`/`$(echo id)`",
        "allow `foo` and `bar --baz`/`$BIN --qux`",
        "allow `foo` and `bar --baz`/`qux --$OPT`",
        "allow `foo` and `--help`/`-h`id",
        "allow `foo` and `--help`/id",
        "allow `foo` and `--help`/`-h",  # unclosed trailing code span
        # D-1: multi-word 2nd span with glued paid suffix, 3rd span cmdsub, or glued non-punctuation suffix
        "allow `foo` and `--pa`/`foo bar`paid_opt",
        "allow `foo` and `--pa`/`foo bar`paid",
        "$BIN `--help`/`foo bar`--paid",
        "allow `foo` and `--help`/`foo bar`/`$(echo id)`",
        "$BIN `--help`/`foo bar`/`$(echo --paid)`",
        "allow `foo` and `--help`/`foo bar`id",
        "allow `foo` and `--help`/`foo bar`/id",
        # D-2: quote-spliced option in the first (head) span
        "allow `foo` and `--pa'x'd`/`-h`",
        'allow `foo` and `--pa"x"d`/`-h`',
        "allow `foo` and `--pa'i'd`/`-h`",
        "$BIN `--pa'i'd`/`-h`",
        "`x` $BIN --pa`/`id`",  # not opened before --pa
        r"echo \`; $BIN `--help`/`-h`",  # escaped backtick on line
        # Real Gemini invocations beside slash-joined spans stay blocked
        "allow `--help`/`-h` and run safo gemini paid --model m --prompt-file p.md\ngemini-material: public",
        "allow `--help`/`-h` and run safo-gemini ask --paid --model m\ngemini-material: public",
    ],
)
def test_1261_slash_codespan_bypasses_stay_blocked(brief: str) -> None:
    assert GEMINI_PAID in _rules(brief, prose=True)


def test_1261_free_gemini_without_public_material_stays_blocked_beside_slash_spans() -> None:
    brief = "allow `--help`/`-h` and run safo gemini ask --model m --prompt-file p.md"
    assert GEMINI_MATERIAL in _rules(brief, prose=True)
    assert GEMINI_MATERIAL in _rules(brief, prose=False)


@pytest.mark.parametrize("prose", [True, False])
@pytest.mark.parametrize("result_suffix", [";7 failed", ";7failed", "; 7 failed"])
def test_1297_quoted_ci_result_prose_is_not_a_gemini_step(result_suffix: str, prose: bool) -> None:
    evidence = (
        "CI evidence: type check command `mypy`, 7 errors; test command "
        "`COVERAGE_CORE=sysmon pytest -n auto --dist=worksteal --cov=safo --cov-report=xml`"
        f"{result_suffix}. These are recorded CI results."
    )
    rules = _rules(evidence, prose=prose)
    assert GEMINI_PAID not in rules
    assert GEMINI_MATERIAL not in rules


@pytest.mark.parametrize(
    "brief",
    [
        # Bypasses inside or beside ;<digits> suffixes MUST stay blocked
        "`$BIN --pa`;7failed",
        "$BIN `--bar`;7failed",
        "$BIN `cat --bar`;7failed",
        "echo --foo; `x`; `--bar`;7failed",
        "allow `foo` and `$BIN --pa`;7failed",
        "allow `foo` and `--pa''id`;7failed",
        "allow `foo` and `--pa'x'd`;7failed",
        'allow `foo` and `--pa"x"d`;7failed',
        r"allow `foo` and `--pa\id`;7failed",
        "allow `foo` and `--pa{i,}d`;7failed",
        "$BIN `--bar`;paid",
        "$BIN `--bar`;7`id`",
        "$BIN `--paid`;7failed",
        r"echo \`; $BIN `--bar`;7failed",
    ],
)
def test_1297_quoted_ci_result_bypasses_stay_blocked(brief: str) -> None:
    assert GEMINI_PAID in _rules(brief, prose=True)
