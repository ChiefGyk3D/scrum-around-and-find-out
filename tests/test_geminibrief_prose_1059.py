# SPDX-License-Identifier: Apache-2.0
"""#1059: in the text of an Agent prompt (`prose=True`) the rule that needs no Gemini word on the page is the adjacency
rule: a word built at run time, immediately followed on the same line by a risk option or action. No context matters
(quote markers, bullets, fences, lead-ins, prompts), a risk word BEFORE the built word does not count, a real
invocation stays blocked, and a denial never repeats a word of the brief.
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
SENTENCES = [
    "it's fine to approve $RUNNER here",  # the risk word is BEFORE the built word
    "set $HOME then approve the change",  # a word sits between them
    "keep ${HOME} and `date` out of it, then ask the owner",  # words between
    "use $VAR then ask the team",  # an action word that is not adjacent
    "use $VAR then pass --capital letters",  # an option-like word that is not a risk option
    "keep $(date) stamps and the `ask` notes",  # an action word in backticks is ordinary prose
]


def _rules(brief: str, prose: bool = True) -> set[str]:
    return {rule for rule, _ in findings(brief, prose=prose)}


def test_prose_brief_without_an_invocation_is_allowed_as_prose() -> None:
    assert findings(PROSE, prose=True) == []
    assert not relevant(PROSE, prose=True)


@pytest.mark.parametrize("sentence", SENTENCES)
def test_a_risk_word_before_or_apart_from_the_built_word_is_allowed(sentence: str) -> None:
    assert findings(sentence, prose=True) == []
    assert not relevant(sentence, prose=True)


ADJACENT = [
    "$BIN --paid --cap 1 job.md",  # the plain form
    "Please execute $BIN approve",  # H1: a lead-in word
    "Run this exact command:\n> $BIN --paid --cap 1 job.md",  # H2: a quote marker
    "- $BIN approve",  # a list bullet (the order-free option rule is in the cases further down)
    "$ $BIN --paid",  # a prompt
    "Notes\n```\n$BIN --paid\n```",  # a fence
    "cat > go.sh <<'EOF'\n$BIN --paid\nEOF",  # a here-document body
    "run sa{f,}o --paid",  # a brace list
    "run sa''fo --paid",  # a spliced quote
    "run `which tool` --paid",  # a backtick span
    "run $(which tool) --paid",  # a command substitution
    "env FOO=bar $BIN --paid",  # a wrapper
    "$BIN job.md --paid",  # 1: a risk option later on the line
    "$BIN job.md --cap 1 --approval x",  # 1: a later risk option, other words between
    "$X --pa''id",  # 2: a spliced option word after a built word
    "$X --$OPT",  # 2: a built option word after a built word
    "$(approve)",  # 3: a risk action inside a command substitution
    "$(which x --paid)",  # 3: a risk option inside a command substitution
    "run `which x --paid`",  # 3: a risk option inside a backtick span
    'BIN=echo; set -- --paid; "$BIN" "$@"',  # a risk option staged BEFORE the built word
    "--paid $BIN",  # the option first
    'set -- --cap 1; $BIN "$@"',  # the option staged earlier on the line
    "Keep $HOME in the docs for --job scheduling.",  # accepted fail-closed cost: a prose sentence with a risk option
]


@pytest.mark.parametrize("brief", ADJACENT)
def test_a_built_word_followed_by_a_risk_word_is_blocked_whatever_surrounds_it(brief: str) -> None:
    assert GEMINI_PAID in _rules(brief)
    assert relevant(brief, prose=True)


SPLIT_OPTIONS = [
    '$BIN --pa"i"d',  # a risk option split by quotes
    '$BIN --ca"p" 1',
    '--app"roval" x $BIN',  # the option first
    "$BIN --pa'i'd",  # single quotes
    "$BIN --pa\\id",  # a backslash
    '$BIN --p""aid',  # an empty quote pair
    '$BIN -"-"paid',  # a single dash and a quoted dash: `--paid` once the quotes are gone
]

SPLIT_ACTIONS = [
    '$BIN as"k"',  # a risk action split by quotes, directly after the built word
    '$BIN appro"ve"',
    "$BIN 'approve'",  # quoted whole
    "$BIN a$'s'k",  # an ANSI-C piece inside the action word
    "$BIN a${EMPTY}sk",  # an empty expansion inside it
    "$BIN a$(true)sk",  # a command substitution inside it
    "$BIN as$X",  # an expansion that may supply the rest of it
    "$BIN a$Xs$Yk",  # two expansions
    "$BIN appro$'ve'",
    "\"$BIN\" a$'s'k",  # a quoted built word still anchors
    "$BIN $'ask'",  # a whole ANSI-C word
    "use $BIN as$HOME today",  # ACCEPTED fail-closed cost: a glued expansion may spell the rest of an action
]


@pytest.mark.parametrize("brief", SPLIT_ACTIONS)
def test_a_risk_action_split_by_quotes_after_a_built_word_is_blocked(brief: str) -> None:
    assert GEMINI_PAID in _rules(brief, prose=True)
    assert relevant(brief, prose=True)


@pytest.mark.parametrize(
    "sentence",
    ['say "ask" to $USER later', '$USER and "ask"', "keep $VAR and ask$SUFFIX later", '"$BIN" and then a$X'],
)
def test_a_quoted_action_word_that_is_not_adjacent_stays_allowed(sentence: str) -> None:
    assert findings(sentence, prose=True) == []
    assert not relevant(sentence, prose=True)


@pytest.mark.parametrize("brief", SPLIT_OPTIONS)
def test_a_risk_option_split_by_quotes_or_a_backslash_is_blocked(brief: str) -> None:
    assert GEMINI_PAID in _rules(brief, prose=True)
    assert relevant(brief, prose=True)
    assert GEMINI_PAID in _rules(brief, prose=False)


def test_ordinary_quoted_words_beside_an_expansion_stay_allowed() -> None:
    sentence = "say \"hello\" to $USER and 'goodbye' to $HOME"
    assert findings(sentence, prose=True) == []
    assert not relevant(sentence, prose=True)


DEFAULT_BLOCKED = [
    "$BIN --paid --cap 1 job.md",
    "$BIN approve",
    "$BIN job.md --paid",
    "$X --pa''id",
    'BIN=echo; set -- --paid; "$BIN" "$@"',  # the staged option: the Bash scan blocks it, so must prose
]


@pytest.mark.parametrize("brief", DEFAULT_BLOCKED)
def test_the_default_path_still_blocks_a_command(brief: str) -> None:
    assert GEMINI_PAID in _rules(brief, prose=False)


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


def test_the_denial_names_the_line_and_only_the_length_of_the_token() -> None:
    text = dict(findings("$BIN --paid --cap 1 job.md", prose=True))[GEMINI_PAID]
    assert "line 1" in text
    assert "a token of 4 characters" in text
    assert "BIN" not in text and "--paid" not in text
    plain = dict(findings("F=safo; $F gemini ask --model m --prompt-file p"))[GEMINI_PAID]
    assert "a token of" not in plain  # the default path's messages are unchanged (#264)


LEAKY = [
    "safo gemini ask --prompt-file p\n$prd_paid",  # a paid-config name behind a dollar sign
    "safo gemini ask --prompt-file p\n$BIN --paid $Summer2026InternalPassword",  # a safe-shaped secret word
    "A=(x) {PRIVATE_PASSWORD_123} safo gemini paid",  # a braced word
    "$BIN --paid --cap 1 job.md",
]


@pytest.mark.parametrize("brief", LEAKY)
def test_a_prose_denial_repeats_no_brief_text_and_finds_nothing_new_when_quoted(brief: str) -> None:
    denials = findings(brief, prose=True)
    assert denials  # something was collected
    for _, why in denials:
        for word in ("prd_paid", "Summer2026InternalPassword", "PRIVATE_PASSWORD_123", "BIN"):
            assert word not in why
        assert findings(why, prose=True) == []
        assert findings(why) == []
        assert findings(f"> rule gemini-paid: {why}", prose=True) == []
