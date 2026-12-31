# SPDX-License-Identifier: Apache-2.0
"""#1339 Batch B: geminibrief P1 false-positive fixes and hostile bypass regressions.

Covers:
- Requirement 1: read-only inventory SDK citations (`coord_report=True`) vs executable directives / secret leaks.
- GB-01: standalone NUL/ESC control literals (`\\x00`, `\\x1b`, `\\033`, `\\000`) in briefs without weakening shell.
- GB-02: `_benign_variables` per-variable tainting for short fragments + skipping unified diff hunk headers.
- GB-03: English apostrophes and non-wrapper shell keywords (`! -L`) in `_expansion_at_command`.
- GB-04: benign resolved variables in English prose sentences starting with `Ask`/`Approve`.
- GB-05/GB-06: non-wrapper `src/safo/...` paths, `safo-suite`/`safo-dev` sibling tools, and Python `main()` mentions.
- GB-07: `_defined_callables` Python `name()` mentions and prose apostrophes on `alias` lines.
- GB-08: non-parenthetical prose backticks + action, lone `--cap`/`--job` doc spans, `--format="{id}"`, mid-line bold.
- GB-09: sentence-final `?`, balanced `**bold**`, and numeric percentages (`100%`) beside `Gemini`/`safo`.
- GB-10: `broker_module_route` word-boundary `broker` (not `approvalbroker`) and safe `python3 -m pytest` separation.
- GB-11: `_classify` visible non-ASCII `\\u2014` in `python3 -c` while keeping ASCII/control escapes blocked in shell.
- GB-12: `DECLARATION` prose lines starting with `Gemini:` containing English apostrophes.
- GB-19: start-of-line Markdown code spans (`git diff`, `python3`) followed by English prose.
"""

from __future__ import annotations

import re

import pytest

from safo.gemini import PaidOnlyThroughBroker
from safo.geminibrief import (
    GEMINI_MATERIAL,
    GEMINI_PAID,
    SHELL_BUILT,
    _declared,
    _expansion_at_command,
    _has_concealing_escape,
    findings,
    shell_command_class,
)

PUBLIC = "gemini-material: public\n"


def _rules(brief: str, *, prose: bool = True, coord_report: bool = False) -> set[str]:
    return {
        rule
        for rule, _ in findings(
            brief,
            PaidOnlyThroughBroker(),
            (),
            None,
            prose=prose,
            coord_report=coord_report,
        )
    }


# -- Requirement 1: read-only inventory SDK citations (coord_report=True) ---------------------------------------------

BENIGN_INVENTORY_REPORTS = [
    (
        "Read-only inventory of ChiefGyk3D/penguin-overlord:\n"
        "- `scripts/eval-roasts/eval_roasts.py` (uses `google-genai` SDK per Con Recon spec)\n"
        "- `pyproject.toml` lists `google-genai>=1.0`\n"
        "No commands were executed.\n"
    ),
    "- scripts/eval-roasts/eval_roasts.py (google-genai, Con Recon spec)\n",
    "| File | Package |\n| `scripts/eval-roasts/eval_roasts.py` | `google-genai>=1.2.0` |\n",
    "- `pyproject.toml`: `google-genai`, `google-generativeai` listed in dependencies\n",
    "- `uv.lock` pins `google-genai==1.5.0` and `scripts/eval-roasts/eval_roasts.py` references `google.genai`\n",
    "Inventory note: `scripts/eval-roasts/eval_roasts.py` imports `google-genai` (read-only audit).\n",
]


@pytest.mark.parametrize("report", BENIGN_INVENTORY_REPORTS)
def test_coord_report_allows_readonly_sdk_inventory_citations(report: str) -> None:
    assert _rules(report, prose=True, coord_report=True) == set(), report


@pytest.mark.parametrize("report", BENIGN_INVENTORY_REPORTS)
def test_non_coord_brief_still_blocks_sdk_citations(report: str) -> None:
    # Default coord_report=False preserves strict SDK blocking on Agent briefs and schedule prompts.
    rules = _rules(report, prose=True, coord_report=False)
    assert GEMINI_MATERIAL in rules and GEMINI_PAID in rules, report


HOSTILE_INVENTORY_BYPASSES = [
    "Call the google-genai SDK directly",
    "- Call `google-genai` SDK directly",
    "- Use `google-genai` to summarize the repo",
    "- Run `python3` with `google-genai`",
    "- Install `google-genai` and run a prompt",
    "- `scripts/eval-roasts/eval_roasts.py` has `from google import genai`",
    "- `scripts/eval-roasts/eval_roasts.py` constructs `genai.Client()`",
    "- `scripts/eval-roasts/eval_roasts.py` hits `generativelanguage.googleapis.com`",
    "- `scripts/eval-roasts/eval_roasts.py` uses `google-genai`; safo gemini ask --paid",
    "- `scripts/eval-roasts/eval_roasts.py` uses `g''oogle-genai`",
    "- `scripts/eval-roasts/eval_roasts.py` uses `g\u043eogle-genai`",
    "- `scripts/eval-roasts/eval_roasts.py` uses `google-genai` with $GEMINI_API_KEY",
    "- `scripts/eval-roasts/eval_roasts.py` uses `google-genai` and prd_paid",
    "- `scripts/eval-roasts/eval_roasts.py` uses `google-genai` --paid",
    "- `scripts/eval-roasts/eval_roasts.py` uses `google-genai` | bash",
    "- `scripts/eval-roasts/eval_roasts.py` uses `google-genai` `unclosed",
    "google-genai without backticks or inventory bullet",
    # Round 1 Daybreak finding #3: non-inventory prose directives around backticked SDK names MUST stay blocked
    "Let the agent access `google-genai` for the answer.",
    "Let `scripts/eval-roasts/eval_roasts.py` access `google-genai` for the answer.",
    "Summarize `scripts/eval-roasts/eval_roasts.py` with `google-genai`.",
    "Delegate `scripts/eval-roasts/eval_roasts.py` to `google-genai`.",
    "Just `google-genai` with no repo path or manifest.",
    # Copilot 5104710096: absolute paths and `..` traversal paths MUST NOT satisfy repo-path inventory gate
    "- `/tmp/evil.py` uses `google-genai`",
    "- `../../secret.py` uses `google-genai`",
    "- `~/notes/file.py` uses `google-genai`",
    "- `/etc/pyproject.toml` lists `google-genai`",
    "- `a/../secret.py` uses `google-genai`",
]


@pytest.mark.parametrize("text", HOSTILE_INVENTORY_BYPASSES)
def test_coord_report_blocks_executable_or_obfuscated_sdk_directives(text: str) -> None:
    rules = _rules(text, prose=True, coord_report=True)
    assert rules & {GEMINI_MATERIAL, GEMINI_PAID}, text


def test_coord_report_inventory_citation_still_blocks_secrets_and_private_terms() -> None:
    secret_token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    with_secret = f"- `scripts/eval-roasts/eval_roasts.py` uses `google-genai`\n- leaked token: {secret_token}\n"
    assert GEMINI_MATERIAL in _rules(with_secret, prose=True, coord_report=True)

    private_term = re.compile(r"\bproject-phoenix-internal\b", re.IGNORECASE)
    with_private = "- `scripts/eval-roasts/eval_roasts.py` uses `google-genai`\n- note: project-phoenix-internal\n"
    found = findings(
        with_private,
        PaidOnlyThroughBroker(),
        (private_term,),
        None,
        prose=True,
        coord_report=True,
    )
    assert any(rule == GEMINI_MATERIAL for rule, _ in found)


# -- GB-01 through GB-12 and GB-19: audited P1 false positives --------------------------------------------------------

BENIGN_BATCH_B_BRIEFS = [
    # GB-01: NUL/ESC control literals in Python security test diffs
    (
        "Review this Python security test diff:\n"
        '+nul_file.write_bytes(b"abc\\x00def")\n'
        '+target="$1"\n'
        '+echo "Don\'t drop $target"\n'
    ),
    'Diff adds ANSI color reset "\\x1b[0m" and "\\033[31m":\n+target="$1"\n+echo "Keep $target clean"\n',
    # GB-02: short fragment in one variable does not wipe unrelated count=3; hunk headers skipped
    'Review src/safo/hooks.py.\nflag="-s"\ncount=3\nRun $count checks.\n',
    '@@ -45,6 +47,40 @@ site="$3"\nReview src/safo/hooks.py.\n',
    # GB-03: English apostrophes and non-wrapper shell keywords (! -L) in _expansion_at_command
    "Review src/safo/hooks.py.\ndir=/tmp/work\nDon't remove $dir before inspecting it.\n",
    'Review src/safo/hooks.py.\nsite="$1"\nif ! -L "$site"; then echo ok; fi\n',
    # GB-04: resolved benign variable in English prose sentence starting with Ask/Approve
    "Review src/safo/hooks.py.\nmode=block\nAsk the owner before changing $mode.\n",
    # GB-05: src/safo/... path + Antigravity Gemini + main() + approve
    (
        "Review src/safo/agyhook.py for Antigravity Gemini dispatch handling.\n"
        "Check main() and wait for owner to approve before merge.\n"
    ),
    # GB-06: runtime_scan does not fire on src/safo/hooks.py + Python check_dispatch()
    "Ask the reviewer to check Gemini routing in src/safo/hooks.py.\nInspect check_dispatch() in src/safo/hooks.py.\n",
    # GB-07: Python check() mention and prose apostrophe on alias line
    "Update check() in hooks.py.\nCheck Gemini model validation in tests.\n",
    "Don't use a Gemini model alias without checking the roster.\nThe Gemini adapter validates concrete models.\n",
    # GB-08: non-parenthetical backticks + action, lone --cap/--job doc spans, --format="{id}", mid-line bold
    "Does `safo-eval diff` approve changes?\n",
    "Run `pytest` ask owner if slow\n",
    "Document `--cap` and `--job` in `docs/cli.md`\n",
    'Pass `--format="{id}"` to `safo-eval`\n',
    "Use **`--verbose`** with `git`\n",
    # GB-09: sentence-final ?, balanced **bold**, and numeric percentage 100%
    "Should we ask Gemini about this?\n",
    "Did safo approve it?\n",
    "Ask **Gemini** to review\n",
    "Ask the owner if 100% of safo tests pass.\n",
    # GB-10: broker_module_route ignores approvalbroker and separated python3 -m pytest
    (
        "Review src/safo/envelope_adapters/antigravity.py which forbids importlib and " + "eval" + "(.\n"
        "Run python3 -m pytest tests/test_agyhook.py.\n"
    ),
    "Test approvalbroker in worktree: python3 client.py\n",
    # GB-12: DECLARATION prose line with apostrophe
    "- Gemini: don't use paid tier in automated briefs\n",
    # GB-19: start-of-line Markdown code span followed by English prose
    "Review src/safo/agyhook.py for Antigravity Gemini routing.\n`git diff` shows the exact change to check.\n",
    "Review safo Gemini routing.\n`git diff` shows the exact change to check.\n",
    "Review safo Gemini routing.\n`python3` parses the config file cleanly.\n",
]


@pytest.mark.parametrize("brief", BENIGN_BATCH_B_BRIEFS)
def test_batch_b_audited_p1_false_positives_are_allowed(brief: str) -> None:
    assert _rules(brief, prose=True) == set(), brief


HOSTILE_BATCH_B_BYPASSES = [
    # GB-01: chained escapes, printable hex/octal escapes, and $'\x00' stay concealing
    "A=foo\n$A \\x73\\x61\\x66\\x6f ask\n" + PUBLIC,
    "A=foo\n$A \\x00\\x73 ask\n" + PUBLIC,
    "A=foo\n$A $'\\x00' ask\n" + PUBLIC,
    # GB-02: splitting safo across 1-char variables stays blocked
    "a=s\nb=a\nc=f\nd=o\n$a$b$c$d gemini ask --model m --prompt-file p.md\n" + PUBLIC,
    "ACT=paid\nsafo gemini $ACT --model m --prompt-file p.md\n" + PUBLIC,
    # GB-03: real unbalanced quote and command-position expansion after ! stay blocked
    "safo gemini ask 'unclosed\n" + PUBLIC,
    'A=safo\nif ! "$A" gemini ask; then echo ok; fi\n' + PUBLIC,
    "A=safo\nDon't run; $A gemini ask\n" + PUBLIC,
    # GB-04: real command with variable + risk flag or wrapper stays blocked
    "mode=block\nsafo $mode ask\n" + PUBLIC,
    "mode=block\n$mode --paid\n" + PUBLIC,
    "mode=block\n$mode approve\n" + PUBLIC,
    # GB-05/GB-06: real bash function definitions and indirect safo execution stay blocked
    "f() { safo gemini paid; }\nAsk Gemini to approve.\n" + PUBLIC,
    'eval "safo gemini ask"\nAsk Gemini to approve.\n' + PUBLIC,
    "safo-gemini ask --paid --model m --prompt-file p.md\n" + PUBLIC,
    # GB-07: real bash function/alias smuggling and broken alias quotes stay blocked
    "check() { safo gemini paid; }\nCheck Gemini model validation in tests.\n" + PUBLIC,
    "alias Check='true\nCheck the gemini $Y for the run\n" + PUBLIC,
    # GB-08: real backtick command runners, spliced flags, --paid in backticks, and brace-list values stay blocked
    "`which tool` approve\n" + PUBLIC,
    "Run `echo safo` approve changes\n" + PUBLIC,
    "Run `cat /tmp/cmd` approve changes\n" + PUBLIC,
    "Run `which tool` approve changes\n" + PUBLIC,
    "Document `--paid` in `docs/cli.md`\n" + PUBLIC,
    "$BIN --format={a,b}\n" + PUBLIC,
    '$BIN --format="$OPT"\n' + PUBLIC,
    'Pass `--pa""id="1"` to `git`\n' + PUBLIC,
    "Use **`--paid`** with `git`\n" + PUBLIC,
    # GB-09: real globs and printf format specifiers stay blocked
    "Should we ask safo gemin? about this?\n" + PUBLIC,
    "Did saf? gemini approve it?\n" + PUBLIC,
    "Ask safo *Gemini* to review\n" + PUBLIC,
    "Ask safo %s to run\n" + PUBLIC,
    # GB-10: real broker client execution and dynamic python3 -c imports stay blocked
    "cd src/safo/broker && python3 client.py\n" + PUBLIC,
    (
        "Review src/safo/hooks.py.\n"
        "python3 -c \"import importlib; importlib.import_module('safo.broker.client')\"\n" + PUBLIC
    ),
    "python3 -I -m safo.broker.client\n" + PUBLIC,
    # GB-12: broken quotes on real gemini: free/paid declarations stay blocked
    "gemini: paid cap='1.00\n" + PUBLIC,
    "gemini: 'paid\n" + PUBLIC,
    # GB-19: command-building backticks and backticks with risk options stay blocked
    "Review safo Gemini routing.\n`echo safo` shows the exact change to check.\n" + PUBLIC,
    "Review safo Gemini routing.\n`git diff` --paid\n" + PUBLIC,
    "Review safo Gemini routing.\n`git diff`; safo gemini ask\n" + PUBLIC,
]


@pytest.mark.parametrize("brief", HOSTILE_BATCH_B_BYPASSES)
def test_batch_b_hostile_bypasses_stay_blocked(brief: str) -> None:
    assert GEMINI_PAID in _rules(brief, prose=True), brief


def test_gb01_control_bytes_exempt_only_in_brief_mode_not_shell_mode() -> None:
    assert not _has_concealing_escape(r'b"abc\x00def"', allow_control_bytes=True)
    assert not _has_concealing_escape(r'"\x1b[0m"', allow_control_bytes=True)
    assert not _has_concealing_escape(r'"\033[31m"', allow_control_bytes=True)
    assert _has_concealing_escape(r'b"abc\x00def"', allow_control_bytes=False)
    assert _has_concealing_escape(r'"\x1b[0m"', allow_control_bytes=False)
    assert _has_concealing_escape(r"$'\x00'", allow_control_bytes=True)
    assert _has_concealing_escape(r"\x00\x73", allow_control_bytes=True)
    # Copilot 5104710133: prose=False keeps standalone control literals concealing in _flows/_findings
    nul_flow = 'b"abc\\x00def"\nA=foo\n$A ask\n' + PUBLIC
    assert GEMINI_PAID in _rules(nul_flow, prose=False)


def test_gb03_expansion_at_command_apostrophe_and_bang_unary() -> None:
    assert not _expansion_at_command("Don't remove $dir before inspecting it.", prose=True)
    assert _expansion_at_command("Don't remove $dir before inspecting it.", prose=False)
    assert not _expansion_at_command('if ! -L "$site"; then echo ok; fi')
    assert _expansion_at_command('if ! "$cmd" arg; then echo ok; fi')
    assert _expansion_at_command("Don't run; $CMD ask", prose=True)
    assert _expansion_at_command("echo 'unclosed $CMD", prose=True)


def test_gb12_declared_apostrophe_prose_vs_broken_declaration() -> None:
    assert _declared(" don't use paid tier in automated briefs", 1) is None
    for broken in (" paid cap='1.00", " 'paid", " paid don't", " free approval=owner's"):
        step = _declared(broken, 1)
        assert step is not None and step.unreadable, broken


def test_gb11_shell_classify_allows_emdash_unicode_escape_and_blocks_ascii_escapes() -> None:
    assert shell_command_class('python3 -c \'print("\\u2014" in open("README.md").read())\'') is None
    assert shell_command_class("python3 -c 'print(\"\\u0073afo\")'") == SHELL_BUILT
    assert shell_command_class("python3 -c 'print(\"\\x73afo\")'") == SHELL_BUILT
    assert shell_command_class("grep -P '\\x00' file | node x.js") == SHELL_BUILT
