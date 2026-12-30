# SPDX-License-Identifier: Apache-2.0
"""#1329: narrow two live dispatch-guard false positives without weakening shell-injection detection:
(a) Markdown inline code-span hyphen ranges (`ASI01`-`ASI10`, `F1`-`X1`, `v1`-`v2`) on prose lines;
(b) standalone English possessive/contraction apostrophes on prose lines naming paths/branches containing `gemini`.
"""

from __future__ import annotations

import pytest

from safo.gemini import PaidOnlyThroughBroker
from safo.geminibrief import GEMINI_MATERIAL, GEMINI_PAID, findings, relevant
from test_gemini_constructs import _grows_linearly

PUBLIC = "gemini-material: public\n"


def _rules(brief: str, prose: bool = True) -> set[str]:
    return {rule for rule, _ in findings(brief, PaidOnlyThroughBroker(), (), None, prose=prose)}


# -- (a) Markdown inline code-span hyphen ranges ----------------------------------------------------------------------

BENIGN_RANGE_BRIEFS = [
    (
        "You own `SAFO#1303` (... add `OWASP_AGENTIC` `ASI01`-`ASI10` Stage 2 ... "
        "wire the `#996` approval service into gated paths)."
    ),
    "You own `SAFO#1303` (... add `OWASP_AGENTIC` `ASI01`-`ASI10` Stage 2 ...).",
    "Review `pack-implementer-self-check` `F1`-`X1` and `tag` `v1`-`v2` before approval and review.",
    "Check `SAFO#1303` (`ASI01`-`ASI10`) and `release` `v1.0`-`v2.0` approval checks.",
    "Verify `checklist` `F1`-`X1` `R1`-`R3` and `items` `#1`-`#5` for service review.",
    "Read `$HOME/docs` and check `OWASP_AGENTIC` `ASI01`-`ASI10` in the repo.",
    'Check `OWASP_AGENTIC` `ASI01`-`ASI10` and "approval" service wording.',
]


@pytest.mark.parametrize("prose", [True, False])
@pytest.mark.parametrize("brief", BENIGN_RANGE_BRIEFS)
def test_markdown_codespan_hyphen_ranges_are_allowed(brief: str, prose: bool) -> None:
    assert _rules(brief, prose=prose) == set(), brief


HOSTILE_RANGE_BYPASSES_PROSE = [
    # Real shell expansions anchoring a hyphenated backtick pair MUST stay blocked
    "$BIN `ASI01`-`ASI10`\n" + PUBLIC,
    "$(which x) `F1`-`X1`\n" + PUBLIC,
    "sa{f,}o --paid `F1`-`X1`\n" + PUBLIC,
    "sa''fo --paid `F1`-`X1`\n" + PUBLIC,
    # Real shell commands or wrappers in the anchor backtick span MUST stay blocked
    "`which safo` `ASI01`-`ASI10`\n" + PUBLIC,
    "`echo safo` `F1`-`X1`\n" + PUBLIC,
    "`$BIN` `F1`-`X1`\n" + PUBLIC,
    "`env` `F1`-`X1`\n" + PUBLIC,
    "`/usr/local/bin/safo` `F1`-`X1`\n" + PUBLIC,
    "`OWASP''AGENTIC` `ASI01`-`ASI10`\n" + PUBLIC,
    # Shell commands, expansions, literal actions, or glued text in the range itself MUST stay blocked
    "`OWASP_AGENTIC` `echo paid`-`echo dryrun`\n" + PUBLIC,
    "`OWASP_AGENTIC` `printf paid`-`printf dryrun`\n" + PUBLIC,
    "`OWASP_AGENTIC` `$(echo paid)`-`F1`\n" + PUBLIC,
    "`OWASP_AGENTIC` `$A`-`$B`\n" + PUBLIC,
    "`OWASP_AGENTIC` `paid`-`dryrun`\n" + PUBLIC,
    "`OWASP_AGENTIC` `a`-`b`\n" + PUBLIC,
    "`OWASP_AGENTIC` `F1`-`X1`run\n" + PUBLIC,
    "`OWASP_AGENTIC` pa`F1`-`X1`\n" + PUBLIC,
    '`OWASP_AGENTIC` "`ASI01`-`ASI10`"\n' + PUBLIC,
    # Escaped or unbalanced backticks on the line MUST fail closed
    "echo \\`true\\`; `OWASP_AGENTIC` `ASI01`-`ASI10`\n" + PUBLIC,
    "`OWASP_AGENTIC` `ASI01`-`ASI10` `unclosed\n" + PUBLIC,
    # Benign range beside a real attack on the same line MUST stay blocked
    "`OWASP_AGENTIC` `ASI01`-`ASI10` && $BIN `ASI01`-`ASI10`\n" + PUBLIC,
    "`OWASP_AGENTIC` `ASI01`-`ASI10` && `OWASP_AGENTIC` `echo paid`-`echo dryrun`\n" + PUBLIC,
    "`OWASP_AGENTIC` `ASI01`-`ASI10` --paid\n" + PUBLIC,
    "`OWASP_AGENTIC` `ASI01`-`ASI10` --pa''id\n" + PUBLIC,
    "`OWASP_AGENTIC` `ASI01`-`ASI10` && `OWASP_AGENTIC` a$X\n" + PUBLIC,
    "`OWASP_AGENTIC` `ASI01`-`ASI10` paid\n" + PUBLIC,
    "`OWASP_AGENTIC` `ASI01`-`ASI10`; safo gemini paid --model m --prompt-file p.md\n" + PUBLIC,
]


@pytest.mark.parametrize("brief", HOSTILE_RANGE_BYPASSES_PROSE)
def test_hostile_codespan_range_bypasses_stay_blocked_in_prose(brief: str) -> None:
    assert GEMINI_PAID in _rules(brief, prose=True), brief
    assert relevant(brief, prose=True), brief


# -- (b) Possessive/contraction apostrophes on prose lines naming gemini paths/branches -------------------------------

BENIGN_APOSTROPHE_BRIEFS = [
    "Check the agent's branch fix/1329-geminibrief and src/safo/geminibrief.py",
    "Review ChiefGyk3D's `src/safo/geminibrief.py` changes for safo.",
    "The guard's check on `fix/gemini-bug` and safo hooks.",
    "User's PR touches `src/safo/geminibrief.py`.",
    "Inspect safo's `geminibrief.py` changes.",
    "Don't edit `src/safo/geminibrief.py` on main; check the agent's branch `fix/1329-gemini`.",
    "Check agent's `safo hooks guard` on `src/safo/geminibrief.py`.",
    "Review PR's diff in `tests/test_gemini_corpus.py` and `src/safo/geminibrief.py`.",
]


@pytest.mark.parametrize("prose", [True, False])
@pytest.mark.parametrize("brief", BENIGN_APOSTROPHE_BRIEFS)
def test_prose_apostrophe_with_gemini_paths_is_allowed(brief: str, prose: bool) -> None:
    assert _rules(brief, prose=prose) == set(), brief


HOSTILE_APOSTROPHE_AND_QUOTE_BYPASSES = [
    # Real unbalanced quotes on wrapper commands MUST stay blocked
    "safo gemini ask 'x\n" + PUBLIC,
    "safo gemini paid 'x\n" + PUBLIC,
    "safo-gemini ask 'x\n" + PUBLIC,
    "safo ge'mini ask --paid\n" + PUBLIC,
    "sa'fo gemini ask --paid\n" + PUBLIC,
    'safo gemini ask "unclosed\n' + PUBLIC,
    # Possessive apostrophe MUST NOT mask a real wrapper invocation or unbalanced quote on the same line
    "Check agent's command: safo gemini ask --paid --model m --prompt-file p.md\n" + PUBLIC,
    "Check agent's command: safo gemini ask --model m --material public\n" + PUBLIC,
    "Check agent's command: safo-gemini ask --model m --prompt-file p.md\n" + PUBLIC,
    "Check agent's command: `safo gemini ask --paid --model m`\n" + PUBLIC,
    "Check agent's bash -c 'safo gemini ask --paid'\n" + PUBLIC,
    'Check agent\'s "safo gemini ask --paid"\n' + PUBLIC,
    "Check agent's /usr/bin/safo /usr/bin/gemini ask\n" + PUBLIC,
    "Check agent's ./safo ./.gemini ask\n" + PUBLIC,
    "Check agent's safo\\ gemini ask\n" + PUBLIC,
    "Check agent's safo gemini ask 'unclosed\n" + PUBLIC,
    "Check agent's \"unclosed src/safo/geminibrief.py\n" + PUBLIC,
    "safo's gemini ask --model m --prompt-file p.md\n" + PUBLIC,
    "safo's' gemini ask 'unclosed\n" + PUBLIC,
    "agent\\'s agent's src/safo/geminibrief.py\n" + PUBLIC,
    "foo/agent's src/safo/geminibrief.py\n" + PUBLIC,
    "Check agent's $SAFO gemini ask\n" + PUBLIC,
]


@pytest.mark.parametrize("prose", [True, False])
@pytest.mark.parametrize("brief", HOSTILE_APOSTROPHE_AND_QUOTE_BYPASSES)
def test_hostile_apostrophe_and_unbalanced_quote_bypasses_stay_blocked(brief: str, prose: bool) -> None:
    assert GEMINI_PAID in _rules(brief, prose=prose), brief


def test_possessive_does_not_mask_free_ask_material_requirement() -> None:
    brief = "Check agent's command: safo gemini ask --model m --prompt-file p.md"
    assert GEMINI_MATERIAL in _rules(brief, prose=True)
    assert GEMINI_MATERIAL in _rules(brief, prose=False)


def test_codespan_range_and_apostrophe_checks_scale_linearly() -> None:
    def work(size: int) -> None:
        ranges = " ".join(f"`A{i}`-`B{i}`" for i in range(size))
        line = f"Check `OWASP_AGENTIC` {ranges}"
        assert findings(line, prose=True) == []
        apostrophes = " ".join(f"agent{i}'s" for i in range(size))
        line2 = f"Check {apostrophes} src/safo/geminibrief.py"
        assert findings(line2, prose=True) == []

    assert _grows_linearly(work)
