# SPDX-License-Identifier: Apache-2.0
"""#1059: the text of an Agent prompt is prose, so the one rule that reads shell shapes with no Gemini word on the page
is skipped for it (`prose=True`); a command (the default) keeps every rule. A real invocation inside a brief stays
blocked in both modes, and a denial in prose mode names the matched token.
"""

from __future__ import annotations

import pytest

from safo.geminibrief import GEMINI_MATERIAL, GEMINI_PAID, findings, relevant

PROSE = "\n".join(
    [
        "issue: owner/repo#1",
        "local-llm: n/a - code work",
        "Read the secrets manager dev config, don't print $HOME; then run `wrangler secret put NAME` and "
        "`openssl rand -base64 48` on stdin, approve the pattern (`^[a-z]{2,3}$`) and the `$(date)` stamp, and "
        "finish with `doppler secrets set NAME > /dev/null` and `gh workflow run build.yml`.",
    ]
)
SURFACELESS = "$BIN --paid --cap 1 job.md"  # a command built by an expansion that names no Gemini word


def _rules(brief: str, prose: bool = True) -> set[str]:
    return {rule for rule, _ in findings(brief, prose=prose)}


def test_prose_brief_without_an_invocation_is_allowed_as_prose() -> None:
    assert findings(PROSE, prose=True) == []
    assert not relevant(PROSE, prose=True)


def test_surfaceless_expansion_line_is_skipped_in_prose_and_blocked_as_a_command() -> None:
    assert findings(SURFACELESS, prose=True) == []
    assert not relevant(SURFACELESS, prose=True)
    assert GEMINI_PAID in _rules(SURFACELESS, prose=False)  # the default path is unchanged
    assert GEMINI_PAID in {rule for rule, _ in findings(SURFACELESS)}
    assert relevant(SURFACELESS)


@pytest.mark.parametrize("prose", [True, False])
@pytest.mark.parametrize(
    "brief",
    [
        "safo gemini paid --prompt-file p.md",  # the wrapper command, paid action
        "python3 -I -m safo.broker.client",  # the broker client module
        "gemini: paid cap=1.00",  # a declaration line, no approval
    ],
)
def test_real_invocation_stays_blocked(brief: str, prose: bool) -> None:
    assert GEMINI_PAID in _rules(brief, prose)


@pytest.mark.parametrize("prose", [True, False])
def test_real_invocation_inside_a_prose_brief_is_still_blocked(prose: bool) -> None:
    assert GEMINI_PAID in _rules(PROSE + "\nsafo gemini paid --prompt-file p.md", prose)


@pytest.mark.parametrize("prose", [True, False])
def test_free_ask_without_a_material_line_stays_blocked(prose: bool) -> None:
    assert GEMINI_MATERIAL in _rules("safo gemini ask --prompt-file p.md", prose)


def test_a_command_built_by_an_expansion_beside_a_gemini_word_stays_blocked_in_prose() -> None:
    assert GEMINI_PAID in _rules("F=safo; $F gemini ask --model m --prompt-file p", prose=True)


def test_prose_denial_names_the_matched_token_and_the_default_does_not() -> None:
    brief = "F=safo; $F gemini ask --model m --prompt-file p"
    named = dict(findings(brief, prose=True))[GEMINI_PAID]
    assert 'matched text "$F"' in named
    assert "line 1" in named
    plain = dict(findings(brief))[GEMINI_PAID]
    assert "matched text" not in plain  # the quoted-messages invariant (#264) holds for the default path
