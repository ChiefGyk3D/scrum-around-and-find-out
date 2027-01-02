# SPDX-License-Identifier: Apache-2.0
"""#1422: avoid false-positive gemini-paid / coord-blocked matches on non-Gemini `safo repo` subcommands
and Antigravity Gemini model-tier labels, while keeping all real paid Gemini steps and bypasses fail-closed.
"""

from __future__ import annotations

import pytest

from safo.agyhook import PayloadError, _screen_coord_text
from safo.gemini import PaidOnlyThroughBroker
from safo.geminibrief import (
    GEMINI_MATERIAL,
    GEMINI_PAID,
    _has_gemini_word,
    _has_safo_wrapper_word,
    findings,
)

PUBLIC = "gemini-material: public\n"


def _rules(brief: str, *, prose: bool = True) -> set[str]:
    return {rule for rule, _ in findings(brief, PaidOnlyThroughBroker(), (), None, prose=prose)}


BENIGN_1422_BRIEFS = [
    "Update `safo repo approve --config-dir $CFG/dir`.\n",
    "Fix #1421: `safo repo add --config-dir $HOME/cfg` and `safo repo approve`.\nModel: Gemini Neon (High)\n",
    "Implement #1421: safo repo add with Gemini Neon High to approve signers path\n",
    (
        "Fix `safo repo add` and `safo repo approve` signers path.\n"
        "Model: Gemini Neon (Medium)\n"
        'Verify with python3 -c "import safo.repo_add"\n'
    ),
    "Fix safo repo approve for #1421.\nDispatch model: gemini-4-neon-high\nCheck $SAFO_AGENTS path.\n",
    "Check `safo repo add|approve|recover` under Gemini Carbon (Medium).\n",
    "Run safo repo add --help and ask Gemini Neon (High) reviewer.\n",
    'Update safo repo approve.\nPool: agy-gemini\nRun python3 -c "print(1)"\n',
    "Run safo --dry-run repo add owner/repo with Gemini Neon (Medium) and approve later.\n",
    "Test safo repo approve --config-dir $CFG/dir under Gemini Helium (Low).\n",
    "Dispatch implementer-gemini on `safo repo recover` with Gemini Hydrogen (Medium).\n",
    "Review `safo repo` subcommands on Gemini Ultra and gemini-pro-orchestrator-neon.\n",
    "Model: Gemini Argon (High)\nWorktree: $WORKTREE\n",
    # Copilot 5123037343 & 5123037358: generation `4` display labels and effort-less slugs
    "Test safo repo approve --config-dir $CFG/dir under Gemini 4 Hydrogen (Low).\n",
    "Fix safo repo approve for #1421.\nModel: Gemini 4 Helium (XHigh)\nCheck $SAFO_AGENTS path.\n",
    'Update safo repo approve.\nModel: gemini-4-neon\nRun python3 -c "print(1)"\n',
    'Update safo repo approve.\nModel: gemini-helium\nRun python3 -c "print(1)"\n',
]


@pytest.mark.parametrize("brief", BENIGN_1422_BRIEFS)
def test_safo_repo_and_agy_gemini_labels_do_not_false_positive(brief: str) -> None:
    assert _rules(brief, prose=True) == set(), brief


HOSTILE_1422_BYPASSES = [
    "safo gemini paid --model m --prompt-file p.md\n" + PUBLIC,
    "safo gemini ask --paid --model m --prompt-file p.md\n" + PUBLIC,
    "safo-gemini paid --model m\n" + PUBLIC,
    "safo --board repo gemini paid --model m\n" + PUBLIC,
    "safo --gh-user repo gemini ask --paid --model m\n" + PUBLIC,
    "safo repo add owner/repo && safo gemini paid --model m\n" + PUBLIC,
    "safo repo add owner/repo; safo gemini ask --paid\n" + PUBLIC,
    'safo repo add --gate "safo gemini paid"\n' + PUBLIC,
    'safo "repo" gemini paid\n' + PUBLIC,
    "safo r'e'po gemini paid\n" + PUBLIC,
    "s'a'fo repo gemini paid\n" + PUBLIC,
    "safo gemini neon ask\n" + PUBLIC,
    "safo gemini ask --model gemini-4-neon-high --paid\n" + PUBLIC,
    "safo $CMD paid\nModel: Gemini Neon (High)\n" + PUBLIC,
    "CMD=gemini\nsafo $CMD paid\nModel: Gemini Neon (High)\n" + PUBLIC,
    "safo repo approve\npython3 -I -m safo.broker.client\n" + PUBLIC,
    "safo repo add\ngemini: paid cap=1.00\n" + PUBLIC,
    "safo repo add\nprd_paid\n" + PUBLIC,
    "safo repo add\nUse google-genai SDK\n" + PUBLIC,
    "safo repo add\ngenerativelanguage.googleapis.com\n" + PUBLIC,
    'safo "repo" approve --config-dir $CFG/dir\n' + PUBLIC,
    "safo gemini neon $CFG paid\n" + PUBLIC,
    "safo repo add owner/repo && safo gemini neon $CFG paid\n" + PUBLIC,
    # Daybreak Round 1 High finding: command-position `gemini neon ...` MUST stay blocked
    "gemini neon --prompt-file $FILE paid\n" + PUBLIC,
    "echo ok && gemini neon $CFG paid\n" + PUBLIC,
    "gemini ultra $CFG paid\n" + PUBLIC,
    "Model: gemini neon --paid $CFG\n" + PUBLIC,
    # Daybreak Round 2 High finding: shell-prefixed `env gemini neon ...` MUST stay blocked
    "env gemini neon $CFG paid\n" + PUBLIC,
    "command gemini neon $CFG paid\n" + PUBLIC,
    "sudo gemini neon $CFG paid\n" + PUBLIC,
    "FOO=1 gemini neon $CFG paid\n" + PUBLIC,
    "Model: gemini neon $CFG paid\n" + PUBLIC,
    # Daybreak 6-framework High finding: trailing provider action later in the same segment MUST keep Gemini anchor
    "Ask Gemini Neon (High) to approve paid requests with $CFG\n" + PUBLIC,
    # Copilot 5123037343 & 5123037358: generation `4` / effort-less slugs stay fail-closed on hostile invocations
    "env gemini 4 hydrogen $CFG paid\n" + PUBLIC,
    "safo gemini 4 neon paid\n" + PUBLIC,
    "safo gemini ask --model gemini-4-neon --paid\n" + PUBLIC,
    "safo gemini ask --model gemini-helium --paid\n" + PUBLIC,
]


@pytest.mark.parametrize("brief", HOSTILE_1422_BYPASSES)
def test_real_paid_gemini_steps_and_bypasses_stay_fail_closed(brief: str) -> None:
    assert GEMINI_PAID in _rules(brief, prose=True), brief


def test_safo_repo_beside_unmarked_safo_gemini_still_requires_material_line() -> None:
    brief = "safo repo add owner/repo\nsafo gemini ask --model gemini-2.5-flash --prompt-file p.md\n"
    assert GEMINI_MATERIAL in _rules(brief, prose=True)


def test_helper_strip_boundaries_preserve_wrapper_and_api_models() -> None:
    assert not _has_safo_wrapper_word("safo repo add owner/repo")
    assert not _has_safo_wrapper_word("safo repo approve --dry-run")
    assert not _has_safo_wrapper_word("safo repo recover")
    assert _has_safo_wrapper_word("safo gemini ask")
    assert _has_safo_wrapper_word("safo --board repo gemini ask")
    assert _has_safo_wrapper_word("safo-gemini paid")

    assert not _has_gemini_word("model: gemini neon (high)")
    assert not _has_gemini_word("model: gemini 4 hydrogen (low)")
    assert not _has_gemini_word("model: gemini 4 helium (xhigh)")
    assert not _has_gemini_word("gemini-4-hydrogen-medium")
    assert not _has_gemini_word("gemini-4-neon")
    assert not _has_gemini_word("gemini-helium")
    assert not _has_gemini_word("agy-gemini implementer-gemini review-gemini fast-gemini")
    assert _has_gemini_word("gemini-4-neon-paid")
    assert _has_gemini_word("gemini-helium-custom")
    assert _has_gemini_word("env gemini 4 hydrogen $cfg paid")
    assert _has_gemini_word("safo gemini 4 neon ask")
    assert _has_gemini_word("safo gemini neon ask")
    assert _has_gemini_word("gemini neon --prompt-file p.md")
    assert _has_gemini_word("echo ok; gemini neon --prompt-file p.md")
    assert _has_gemini_word("model: gemini neon --prompt-file p.md")
    assert _has_gemini_word("env gemini neon $cfg paid")
    assert _has_gemini_word("sudo gemini neon $cfg paid")
    assert _has_gemini_word("foo=1 gemini neon $cfg paid")
    assert _has_gemini_word("timeout 30 gemini neon --prompt-file p.md")
    assert _has_gemini_word("ask gemini neon (high) to approve paid requests")
    assert _has_gemini_word("model: gemini neon (high) with --prompt-file p.md")
    assert _has_gemini_word("model: gemini neon (high) `$cmd paid`")
    assert _has_gemini_word("x=1 with gemini neon (high)")
    assert _has_gemini_word("model: gemini neon (high)\nuse this model to approve paid requests.")
    assert _has_gemini_word("gemini-2.5-pro")
    assert _has_gemini_word("safo-gemini ask")
    assert _has_gemini_word("ask gemini directly")


def test_agyhook_coord_text_allows_1422_brief_and_blocks_paid_gemini(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("safo.agyhook._coord_private_terms", lambda: ())
    benign = (
        "Dispatched #1421 on Gemini Neon (Medium): update `safo repo add` and `safo repo approve` "
        "with `--config-dir $CFG/dir`."
    )
    _screen_coord_text(benign)

    with pytest.raises(PayloadError, match="coordination text blocked"):
        _screen_coord_text("safo repo add owner/repo && safo gemini paid --model m")
