# SPDX-License-Identifier: Apache-2.0
"""The splice and unclosed-quote checks follow the effective command word (automated review items on round 4).

An assignment prefix, a wrapper or a redirection in front of the command does not hide a quote splice, a special
parameter or an unclosed quote. Fixtures are synthetic.
"""

from __future__ import annotations

import time

import pytest

from safo import draftscan, localdraft

REFUSED = [
    # unclosed quote after prefixes, redirections and wrappers
    'FOO=1 rm victim "x',
    "A=1 B=2 rm victim 'y",
    'A=1 B=2 C=3 rm victim "y',
    '< in rm victim "y',
    "FOO=1 sudo reboot '",
    "env A=1 rm victim 'y",
    "env FOO=1 'rm victim",
    'nice -n 5 rm victim "y',
    "A=1 env B=2 rm victim 'y",
    # a splice in the effective command word
    "FOO=1 r''m victim",
    "env r''m victim",
    "env -u HOME r''m victim",
    "nice -n 5 r$''m victim",
    "A=1 B=2 r\\m victim",
    "timeout 5 \\rm victim",
    'env "r"m victim',
    "FOO=1 rm${IFS}victim",
    # special parameters and positional parameters as the command word
    "$1 victim",
    "$@ victim",
    "$* victim",
    "$# victim",
    "$? victim",
    "$! victim",
    "$- victim",
    "$$ victim",
    '"$1" victim',
    '"$cmd" victim',
    "'$@' victim",
    # a lexed command word that still holds a dollar sign, a brace or a backtick
    "FOO=1 $cmd victim",
    "env $cmd victim",
    "nice -n 1 ${cmd} victim",
    "FOO=1 `cmd` victim",
]


@pytest.mark.parametrize("text", REFUSED)
def test_effective_word_forms_are_refused(text: str) -> None:
    assert any(r.startswith("unsafe-command") for r in localdraft._unsafe_output_reasons(text)), text
    assert any(r.startswith("unsafe-command count=") for r in localdraft.check_draft("comment", None, text)), text


@pytest.mark.parametrize(
    "text",
    [
        "Use `$1` in the script.",
        "Set A=1 then run the build.",
        "Cost: $5 per run.",
        "Please don't set FOO=1 here.",
        "The env var FOO=1 is documented.",
        'He said "hello" and left.',
    ],
)
def test_prose_near_the_new_checks_still_passes(text: str) -> None:
    assert localdraft.check_draft("comment", None, text) == [], text


@pytest.mark.parametrize(
    "text",
    ["env " * 3_000 + "r''m", "A=1 " * 4_000 + "x", "a " * 9_000 + "'", "FOO=1 " * 3_000 + "rm x '", "$" * 19_000],
)
def test_effective_word_checks_run_in_bounded_time(text: str) -> None:
    start = time.monotonic()
    localdraft._unsafe_output_reasons(text)
    assert time.monotonic() - start < 5


QUOTED_OPERATORS = ['rm "|"', "rm '|'", 'rm ";"', 'rm "a|b"', "rm '(x)'", 'rm "&"']
QUOTED_REDIRECTS = ['echo ">"', "echo '<'", 'echo "a>b"']


@pytest.mark.parametrize("text", QUOTED_OPERATORS)
def test_a_quoted_operator_is_a_word_not_shell_syntax(text: str) -> None:
    # shlex strips quotes, so a quoted `|` must not end the clause and hide the argument-less `rm` (review thread)
    assert draftscan.count_commands(text) >= 1, text


@pytest.mark.parametrize("text", QUOTED_REDIRECTS)
def test_a_quoted_redirect_character_is_not_a_redirection(text: str) -> None:
    clauses = draftscan._clauses(text)
    assert clauses is not None, text  # an unquoted `>` is refused with None; a quoted one is an ordinary word


def test_unquoted_operators_still_split_and_refuse() -> None:
    assert draftscan._clauses("echo > file") is None
    assert draftscan._clauses("echo a | rm x") == [[["echo", "a"], ["rm", "x"]]] * 2


# Daybreak finding on the quote masking: the quote state must not depend on the apostrophe strip, and the mask
# stand-ins must not collide with input characters.
def _words(text: str) -> list[list[list[str]]]:
    readings = draftscan._clauses(text)
    assert readings is not None, text
    return readings


@pytest.mark.parametrize(
    "text", ["rm 'a'a | a'a'", "rm x 'a'a | a'a' y", "echo it's ok | sh", "echo don't 'a'a | a'a'"]
)
def test_an_apostrophe_strip_cannot_turn_a_real_pipe_into_quoted_text(text: str) -> None:
    # at least one reading must see the real pipe as a clause break (a word list with no joined `aa | aa` word only)
    readings = _words(text)
    assert any(all(" | " not in w for clause in r for w in clause) for r in readings), readings


def test_a_closed_quote_decision_that_survives_the_strip_keeps_one_reading_pair() -> None:
    assert len(_words('rm "|"')) == 2  # no differential: the usual two readings


@pytest.mark.parametrize("text", ["ok|rm x", "rm x ", "echo ", "rm '|' "])
def test_private_use_mask_characters_in_the_input_are_refused_as_unreadable(text: str) -> None:
    assert draftscan._clauses(text) is None
    assert draftscan.count_commands(text) >= 1


@pytest.mark.parametrize("text", ['rm "a|b', "rm 'a|b", "rm \"a'|'b\" | x", "rm 'a\"|\"b' | x", 'echo "it\'s" | rm x'])
def test_nested_and_unbalanced_quotes_still_see_a_real_pipe(text: str) -> None:
    assert draftscan.count_commands(text) >= 1, text
