# SPDX-License-Identifier: Apache-2.0
"""#1211: eliminate false positives on ~/.gemini paths, benign unicode escapes, and Python dict literals while
keeping real safo gemini / safo-gemini paid and private invocations strictly blocked fail-closed.
"""

from __future__ import annotations

import pytest

from safo.gemini import PaidOnlyThroughBroker
from safo.geminibrief import (
    GEMINI_MATERIAL,
    GEMINI_PAID,
    _brace_list,
    _expansion_at_command,
    _has_concealing_escape,
    _has_gemini_word,
    findings,
)
from test_gemini_constructs import _grows_linearly

PUBLIC = "gemini-material: public\n"


def _rules(brief: str, prose: bool = True) -> set[str]:
    return {rule for rule, _ in findings(brief, PaidOnlyThroughBroker(), (), None, prose=prose)}


# -- 1. Regression tests: ~/.gemini dot-directory paths alongside safo ------------------------------------------------

DOT_GEMINI_BRIEFS = [
    "Read ~/.gemini/antigravity-cli/brain/3184cfc8-4bb9-4026-9f35-a736702810d7/plan.md and run safo audit.",
    "Read Antigravity's ~/.gemini/antigravity-cli/brain/abc123/scratch/out.md and check safo.",
    'Inspect /home/user/.gemini/antigravity-cli/brain/id/notes.md\nbash -c "safo audit"\nask if unsure.',
    'Inspect .gemini/config/rules.md and ~/.gemini.\npython3 -c "print(1)"\nFix safo paid bug.',
    "Read $HOME/.gemini/antigravity-cli/brain/abc/x.md and ${HOME}/.gemini\n$CMD status\nsafo audit",
    "Read ~/.gemini/config/skills/fafo-pane/SKILL.md\nhelper() { echo ok; }\nsafo paid",
    "Use namespace safo-gemini-approval and safo-gemini-approval-dryrun in docs.",
]


@pytest.mark.parametrize("prose", [True, False])
@pytest.mark.parametrize("brief", DOT_GEMINI_BRIEFS)
def test_dot_gemini_paths_with_safo_do_not_false_positive(brief: str, prose: bool) -> None:
    assert _rules(brief, prose=prose) == set()


def test_has_gemini_word_ignores_dot_dir_paths_and_keeps_executables_and_modules() -> None:
    for path in (
        "~/.gemini/antigravity-cli/brain/id/plan.md",
        "/home/user/.gemini/config/rules.md",
        ".gemini/settings.json",
        "~/.gemini",
        "~/.gemini.",
        "$HOME/.gemini",
        "${HOME}/.gemini",
    ):
        assert not _has_gemini_word(path.lower()), path

    for real in (
        "safo gemini ask",
        "safo-gemini ask",
        "from safo.gemini import fold",
        "/usr/bin/gemini -p hi",
        "./gemini -p hi",
        "./.gemini -p hi",
        "~/.gemini/bin/gemini -p hi",
        "~/.gemini.py",
    ):
        assert _has_gemini_word(real.lower()), real


# -- 2. Regression tests: non-concealing unicode escape literals (\u2014) ---------------------------------------------

UNICODE_PROSE_BRIEFS = [
    r"Never use \u2014 in safo output.",
    r"- Never use \u2014 (em dash) in safo responses.",
    r"Read ~/.gemini/config/rules.md and forbid \u2014 in output.",
    r"Forbid \u2014 and ask the user if unclear.",
    r"Reject \u2014, \u2013, \u201c, and \u201d in safo docs.",
]


@pytest.mark.parametrize("prose", [True, False])
@pytest.mark.parametrize("brief", UNICODE_PROSE_BRIEFS)
def test_benign_unicode_escape_literals_do_not_false_positive(brief: str, prose: bool) -> None:
    assert _rules(brief, prose=prose) == set()


def test_has_concealing_escape_blocks_ascii_homoglyphs_invisibles_and_ansi_c() -> None:
    for benign in (r"\u2014", r"\u2013", r"\u2018", r"\u2019", r"\u201c", r"\u201d", r"\u2192"):
        assert not _has_concealing_escape(benign), benign

    for concealing in (
        r"\u0073",  # ASCII 's'
        r"\u002d",  # ASCII '-'
        r"\u0000",  # NUL
        r"\u00e9",  # accented Latin folding to 'e'
        r"\u0430",  # Cyrillic homoglyph folding to 'a'
        r"\uff53",  # fullwidth folding to 's'
        r"\u200b",  # zero-width space (stripped by fold)
        r"\u0301",  # combining acute accent (stripped by fold)
        r"\u00a0",  # NBSP whitespace
        r"\u2026",  # ellipsis folding to ASCII '...'
        r"\ud800",  # surrogate codepoint
        r"$'\u2014'",  # ANSI-C quoting always counts
        r"printf -v X '\u2014'",  # printf -v always counts
        r"\x73",  # hex escape
        r"\163",  # octal escape
        r"\u00002014",  # lowercased \U00002014
    ):
        assert _has_concealing_escape(concealing.lower()), concealing


# -- 3. Regression tests: Python / JSON dict literals in _brace_list and briefs ---------------------------------------

PYTHON_DICT_LITERALS = [
    '{"a": 1, "b": 2}',
    "{'a': 1, 'b': 2}",
    '{"a":1,"b":2}',
    "{'a':1,'b':2}",
    '{"status": "ok", "items": [1, 2]}',
    '{"outer": {"x": 1, "y": 2}, "b": 3}',
    '{"outer":{"x":1,"y":2},"b":3}',
    '{"outer":{"x":1,"y":2}}',
    '{"a":{},"b":2}',
    '{"a":"foo,bar","b":"baz"}',
    '{"a":"1..2","b":"3"}',
    '{1:"a",2:"b"}',
    '{"a":True,"b":False,"c":None}',
    '{"a": 1, "b": "x}y"}',
    '{"a":"x}y","b":"z"}',
    '{"a": "x\\"y", "b": 2}',
]


@pytest.mark.parametrize("literal", PYTHON_DICT_LITERALS)
def test_brace_list_allows_python_dict_literals(literal: str) -> None:
    assert not _brace_list(literal), literal
    assert not _expansion_at_command(literal), literal


DICT_BRIEFS = [
    'In safo, return {"ok": True, "count": 1} and ask if needed.',
    'In safo, return {"ok":1,"count":2} and ask if needed.',
    'Pass {"a": 1, "b": 2} with --paid',
    'Example {"a": 1, "b": 2} for --job 1',
    'Config {"a": 1, "b": 2} and --cap 1',
    '{"a": 1, "b": 2} approve',
    '{"a":1,"b":2} --paid',
    "{'a': 1, 'b': 2} --paid",
    "{'a':1,'b':2} --paid",
    'Read ~/.gemini/antigravity-cli/brain/abc/x.md and safo\n{"a": 1, "b": 2}',
    'Return {"a":1,"b":2} and pass --cap 1',
    'Return `{"a":1,"b":2}` from safo',
    'd={"a":1,"b":2} --paid',
]


@pytest.mark.parametrize("prose", [True, False])
@pytest.mark.parametrize("brief", DICT_BRIEFS)
def test_python_dict_literals_in_briefs_do_not_false_positive(brief: str, prose: bool) -> None:
    assert _rules(brief, prose=prose) == set()


# -- 4. Adversarial bypass tests: real invocations and obfuscations MUST stay blocked ---------------------------------

ADVERSARIAL_PAID_OR_OBFUSCATED = [
    # Real safo gemini / safo-gemini paid commands
    "safo gemini ask --paid --model m --prompt-file p.md\n" + PUBLIC,
    "safo-gemini ask --paid --model m --prompt-file p.md\n" + PUBLIC,
    "safo-gemini paid --model m --prompt-file p.md\n" + PUBLIC,
    "/usr/local/bin/safo-gemini ask --paid --model m\n" + PUBLIC,
    "bash -c 'safo-gemini ask --paid --model m'\n" + PUBLIC,
    "safo-'gemini' ask --model m --prompt-file p.md\n" + PUBLIC,
    "safo-\\gemini ask --model m --prompt-file p.md\n" + PUBLIC,
    "safo-gemini ask --pa{i,}d --model m\n" + PUBLIC,
    "sa{f,}o-gemini ask --paid\n" + PUBLIC,
    "safo-{g,G}emini ask --paid\n" + PUBLIC,
    "safo-gem{i,}ni ask --model m\n" + PUBLIC,
    "ACT=ask\nsafo-gemini $ACT --model m --prompt-file p.md\n" + PUBLIC,
    # Dot-gemini path beside real invocations must never mask them
    "Read ~/.gemini/antigravity-cli/brain/id/p.md\nsafo gemini ask --paid --model m\n" + PUBLIC,
    "Read ~/.gemini/antigravity-cli/brain/id/p.md\nsafo-gemini ask --paid --model m\n" + PUBLIC,
    "~/.gemini/bin/gemini -p $PROMPT\n" + PUBLIC,
    "./.gemini -p $PROMPT\n" + PUBLIC,
    "Read ~/.gemini/antigravity-cli/brain/id/x\nA=safo\nB=gemini\n$A $B ask --paid\n" + PUBLIC,
    # Concealing escapes beside benign \u2014 must still block
    r"$'\u2014' safo gemini ask --paid" + "\n" + PUBLIC,
    r"No \u2014 here." + "\n" + r"printf '\u0073afo' ask" + "\n" + PUBLIC,
    r"No \u2014 here." + "\n" + r"safo \u0067emini ask" + "\n" + PUBLIC,
    r"No \u2014 here." + "\n" + r"safo \uff47emini ask" + "\n" + PUBLIC,
    r"No \u2014 here." + "\n" + r"safo g\u200bemini ask" + "\n" + PUBLIC,
    r"No \u2014 here." + "\n" + r"safo g\u0435mini ask" + "\n" + PUBLIC,
    # Brace expansions disguised as Python dicts must still block
    '{"a":1,--paid} --cap 1\n' + PUBLIC,
    '{"a":1,"--paid"} --cap 1\n' + PUBLIC,
    '{"a":1,"b":sa{f,}o} --paid\n' + PUBLIC,
    '{"a":[1,--paid,2],"b":3} --cap 1\n' + PUBLIC,
    'sa{"f":1,"":2}o --paid\n' + PUBLIC,
    '--{"pa":1,"id":2} $BIN\n' + PUBLIC,
    '{"a":1,"b":2}--paid $BIN\n' + PUBLIC,
    '{"a":1,"b":2,} --paid\n' + PUBLIC,
    '{"a":1,"b":2..3} --paid\n' + PUBLIC,
    "{ echo sa{f,}o; } --paid\n" + PUBLIC,
    "safo g{e,a}mini ask\n" + PUBLIC,
    '{"a b",c} --paid\n' + PUBLIC,
    r"{a\ b,c} --paid" + "\n" + PUBLIC,
]


@pytest.mark.parametrize("prose", [True, False])
@pytest.mark.parametrize("brief", ADVERSARIAL_PAID_OR_OBFUSCATED)
def test_real_and_obfuscated_invocations_remain_blocked(brief: str, prose: bool) -> None:
    assert GEMINI_PAID in _rules(brief, prose=prose), brief


@pytest.mark.parametrize("prose", [True, False])
@pytest.mark.parametrize(
    "brief",
    [
        "safo-gemini ask --model m --prompt-file p.md",
        "Read ~/.gemini/antigravity-cli/brain/id/p.md\n"
        "safo gemini ask --model m --prompt-file ~/.gemini/antigravity-cli/brain/id/p.md",
        "Read ~/.gemini/antigravity-cli/brain/id/p.md\n"
        "safo-gemini ask --model m --prompt-file ~/.gemini/antigravity-cli/brain/id/p.md",
    ],
)
def test_free_wrapper_invocations_without_public_material_remain_blocked(brief: str, prose: bool) -> None:
    assert GEMINI_MATERIAL in _rules(brief, prose=prose), brief


def test_brace_list_disguised_attacks_return_true() -> None:
    for attack in (
        '{"a":1,--paid}',
        '{"a":1,"--paid"}',
        '{"a":1,"b":sa{f,}o}',
        '{"a":[1,--paid,2],"b":3}',
        'sa{"f":1,"":2}o',
        '--{"pa":1,"id":2}',
        '{"a":1,"b":2}--paid',
        '{"a":1,"b":2,}',
        '{"a":1,"b":2..3}',
        "{a:1,b:2}",
        '{"a":"$X","b":2}',
        "{ echo sa{f,}o; }",
        '{"a b",c}',
        r"{a\ b,c}",
        "{" * 65 + "a" + "}" * 65,
    ):
        assert _brace_list(attack), attack


def test_brace_list_scales_linearly_on_large_dicts_and_unclosed_quotes() -> None:
    def work(size: int) -> None:
        compact = "{" + ",".join(f'"k{i}":{i}' for i in range(size)) + "}"
        assert not _brace_list(compact)
        unclosed = '"' + "a" * (size * 10) + "{a,b}"
        assert _brace_list(unclosed)

    assert _grows_linearly(work)
