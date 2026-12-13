# SPDX-License-Identifier: Apache-2.0
"""#1059: in the text of an Agent prompt a sentence line is read by command position, so `$HOME`, backticks and a regex
inside a sentence are not a command (`prose=True`). A line the brief may tell its reader to run (a command, a fenced
block, a here-document body, a run lead-in) is read exactly as on Bash, a real invocation stays blocked, and a denial
in prose mode shows only a strictly safe token.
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
SENTENCE = "it's fine to approve $RUNNER here"  # a risk word and an expansion in a sentence; lexer stopped by the quote


def _rules(brief: str, prose: bool = True) -> set[str]:
    return {rule for rule, _ in findings(brief, prose=prose)}


def test_prose_brief_without_an_invocation_is_allowed_as_prose() -> None:
    assert findings(PROSE, prose=True) == []
    assert not relevant(PROSE, prose=True)


def test_sentence_text_is_allowed_in_prose_and_blocked_as_a_command() -> None:
    assert findings(SENTENCE, prose=True) == []
    assert not relevant(SENTENCE, prose=True)
    assert GEMINI_PAID in _rules(SENTENCE, prose=False)  # the default path is unchanged
    assert relevant(SENTENCE)


@pytest.mark.parametrize("prose", [True, False])
@pytest.mark.parametrize(
    "brief",
    [
        SURFACELESS,  # the command itself, however it is written
        "Run this exact command:\n" + SURFACELESS,  # a run lead-in
        "Notes\n```\n" + SURFACELESS + "\n```",  # a fenced block
        "cat > go.sh <<'EOF'\n" + SURFACELESS + "\nEOF\nbash go.sh",  # a script written by here-document
        "Run " + SURFACELESS,  # the instruction on the same line
    ],
)
def test_a_surfaceless_command_the_brief_may_run_is_blocked_in_both_modes(brief: str, prose: bool) -> None:
    assert GEMINI_PAID in _rules(brief, prose)


@pytest.mark.parametrize(
    "brief",
    [
        "Notes\n```\n" + SENTENCE + "\n```",  # the same sentence inside a fenced block
        "cat > go.sh <<'EOF'\n" + SENTENCE + "\nEOF",  # inside a script written by here-document
        "Run this:\n" + SENTENCE,  # after a run lead-in
        "Execute: " + SENTENCE,  # a line that starts with the instruction
    ],
)
def test_a_sentence_in_an_executable_context_is_read_like_a_command(brief: str) -> None:
    assert GEMINI_PAID in _rules(brief, prose=True)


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


def test_prose_denial_shows_a_safe_token_and_the_default_does_not() -> None:
    named = dict(findings(SURFACELESS, prose=True))[GEMINI_PAID]
    assert 'matched text "--paid"' in named
    assert "line 1" in named
    brief = "F=safo; $F gemini ask --model m --prompt-file p"
    assert 'matched text "F"' in dict(findings(brief, prose=True))[GEMINI_PAID]  # $NAME is shown as NAME
    assert "matched text" not in dict(findings(brief))[GEMINI_PAID]  # the quoted-messages invariant (#264)


def test_prose_denial_never_repeats_brief_text_with_braces() -> None:
    brief = "A=(x) {PRIVATE_PASSWORD_123} safo gemini paid"
    reasons = " ".join(why for _, why in findings(brief, prose=True))
    assert "PRIVATE_PASSWORD_123" not in reasons
    assert "{" not in reasons
    assert "a token of 22 characters" in reasons


@pytest.mark.parametrize("brief", [SURFACELESS, "A=(x) {PRIVATE_PASSWORD_123} safo gemini paid"])
def test_a_prose_denial_fed_back_finds_nothing_new(brief: str) -> None:
    denials = findings(brief, prose=True)
    assert denials  # something was collected
    for _, why in denials:
        assert findings(why, prose=True) == []
        assert findings(why) == []
        assert findings(f"> rule gemini-paid: {why}") == []
