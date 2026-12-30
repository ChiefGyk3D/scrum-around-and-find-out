# SPDX-License-Identifier: Apache-2.0
"""#1335: eliminate false positives on git Co-Authored-By Gemini trailers and bash `[[ ... && "$var" ... ]]`
conditionals in diffs, fenced diffs, send_message coordination text, and large `--class security` prompts
without weakening detection of real or obfuscated Gemini commands, vendor hosts, SDKs, or paid configs.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from codexrundata import make_world
from safo import agyhook, codexrun, dispatchcheck
from safo.gemini import PaidOnlyThroughBroker
from safo.geminibrief import (
    GEMINI_MATERIAL,
    GEMINI_PAID,
    _expansion_at_command,
    _has_concealing_escape,
    _is_co_authored_by_gemini,
    findings,
)
from test_dispatch_check import write_tracked_agents

PUBLIC = "gemini-material: public\n"


def _rules(brief: str, prose: bool = True) -> set[str]:
    return {rule for rule, _ in findings(brief, PaidOnlyThroughBroker(), (), None, prose=prose)}


# -- 1. Reproducer (a): git Co-Authored-By: Gemini trailers -----------------------------------------------------------

GIT_SHOW_CO_AUTHORED = """\
issue: ChiefGyk3D/scrum-around-and-find-out#1335
local-llm: n/a - code and implementation work
research: n/a - local diff review

commit 1234567890abcdef1234567890abcdef12345678
Author: ChiefGyk3D <19499446+ChiefGyk3D@users.noreply.github.com>
Date:   Mon Dec 29 00:00:00 2026 +0000

    Harden bash wrapper and ask user on failure

    Co-Authored-By: Gemini <noreply@google.com>

diff --git a/bin/helper.sh b/bin/helper.sh
--- a/bin/helper.sh
+++ b/bin/helper.sh
@@ -1,4 +1,8 @@
+helper_fn() {
+  local target="$1"
+  echo "notify owner about ${target}"
+}
+x="paid"
+echo "safo-codex-run helper checked"
"""

CO_AUTHORED_ALLOWED = [
    GIT_SHOW_CO_AUTHORED,
    'Co-Authored-By: Gemini <noreply@google.com>\nx=1\necho "ask $x"\n',
    "+    Co-Authored-By: Gemini <noreply@google.com>\nfoo() { echo ok; }\nsafo paid\n",
    "-    Co-Authored-By: Gemini <noreply@google.com>\nfoo() { echo ok; }\nsafo paid\n",
    '> Co-Authored-By: Gemini <noreply@google.com>\nx="$1"\necho "ask $x"\n',
    "```diff\n+    Co-Authored-By: Gemini <noreply@google.com>\n```\nReviewing safo-agy-hook.\n",
    "    Co-Authored-By: Google Gemini <noreply@google.com>\nfoo() { echo ok; }\nsafo paid\n",
    "    Co-Authored-By: Gemini CLI <noreply@google.com>\nfoo() { echo ok; }\nsafo paid\n",
    "    Co-Authored-By: Gemini Code Assist <noreply@google.com>\nfoo() { echo ok; }\nsafo paid\n",
]


@pytest.mark.parametrize("prose", [True, False])
@pytest.mark.parametrize("brief", CO_AUTHORED_ALLOWED)
def test_co_authored_by_gemini_trailers_do_not_false_positive(brief: str, prose: bool) -> None:
    assert _rules(brief, prose=prose) == set()


def test_co_authored_by_gemini_trailer_allowed_in_coord_text() -> None:
    agyhook._screen_coord_text(GIT_SHOW_CO_AUTHORED)


def test_co_authored_by_gemini_classifier_strict() -> None:
    assert _is_co_authored_by_gemini("    Co-Authored-By: Gemini <noreply@google.com>")
    assert _is_co_authored_by_gemini("+    Co-Authored-By: Gemini <noreply@google.com>")
    assert _is_co_authored_by_gemini("-Co-Authored-By: Gemini <noreply@google.com>")
    assert _is_co_authored_by_gemini("> Co-Authored-By: Gemini <noreply@google.com>")
    for bad in (
        "Co-Authored-By: Gemini <noreply@google.com>; safo gemini ask",
        "Co-Authored-By: Gemini <noreply@google.com> && $BIN --paid",
        "Co-Authored-By: Gemini $(safo gemini ask) <noreply@google.com>",
        r"Co-Authored-By: Gemini \<noreply@google.com\>",
        'Co-Authored-By: "Gemini" <noreply@google.com>',
        "Co-Authored-By: Gemini <noreply@google.com>\nsafo gemini ask",
        "Co-Authored-By: Gemini <attacker@example.com>",
        "Co-Authored-By: Gemini <noreply@evil.google.com>",
    ):
        assert not _is_co_authored_by_gemini(bad), bad


# -- 2. Reproducer (b): bash `while [[ "$src" == */ && "$src" != "/" ]]; do` ------------------------------------------

BASH_DIFF_REPRO = """\
diff --git a/bin/safo-helper.sh b/bin/safo-helper.sh
--- a/bin/safo-helper.sh
+++ b/bin/safo-helper.sh
@@ -1,5 +1,11 @@
+normalize_path() {
+  local src="$1"
+  while [[ "$src" == */ && "$src" != "/" ]]; do
+    src="${src%/}"
+  done
+  printf '%s\\n' "$src"
+}
"""

BASH_CONDITIONAL_ALLOWED = [
    'src="$1"\nwhile [[ "$src" == */ && "$src" != "/" ]]; do\n  src="${src%/}"\ndone\nReview safo-codex-run.\n',
    'src="$1"\n+while [[ "$src" == */ && "$src" != "/" ]]; do\n+  src="${src%/}"\n+done\nReview safo-codex-run.\n',
    'src="$1"\n-while [[ "$src" == */ && "$src" != "/" ]]; do\n-  src="${src%/}"\n-done\nReview safo-codex-run.\n',
    'src="$1"\n while [[ "$src" == */ && "$src" != "/" ]]; do\n   src="${src%/}"\n done\nReview safo-codex-run.\n',
    'src="$1"\n+    while [[ "$src" == */ && "$src" != "/" ]]; do\n+      src="${src%/}"\n+    done\nReview safo.\n',
    "```diff\n" + BASH_DIFF_REPRO + "```\nReview safo-agy-hook.\n",
    'a="$1"\nb="$2"\n+if [[ "$a" == "x" || "$b" != "y" ]]; then\n  echo ok\nfi\nReview safo.\n',
    'a="$1"\nb="$2"\n+elif [[ -n "$a" && ! "$b" == "done" ]]; then\n  echo ok\nfi\nReview safo.\n',
    'a="$1"\nb="$2"\nc="$3"\n+[[ ( "$a" == 1 || "$b" == 2 ) && "$c" == 3 ]]\nReview safo.\n',
    'a="$1"\nb="$2"\nwhile [[ $a -lt $b && $b -gt 0 ]]; do\n  echo ok\ndone\nReview safo.\n',
    'a="$1"\nb="$2"\nif [[ "$a" =~ ^[a-z]+$ && "$b" == "ok" ]]; then\n  echo ok\nfi\nReview safo.\n',
    'a="$1"\nb="$2"\nif [[ "$a" < "$b" && "$b" > "a" ]]; then\n  echo ok\nfi\nReview safo.\n',
    # Synthetic 3-step reproducer from #1335: $'\r' / $'\t' + hunk header assignment + [[ -n ... ]] || {
    '@@ -45,6 +47,40 @@ site="$3"\n'
    '+[[ -n "$site" && -d "$site" && ! -L "$site" ]] || {\n'
    "  exit 1\n"
    "}\n"
    "line=\"${raw%$'\\r'}\"\n"
    "while IFS=$'\\t' read -r k v; do\n"
    '  table[$k]="$v"\n'
    "done\n",
    # Diff-prefixed assignments, associative array lookups, =~ alternation, and nested-quote parameter expansions
    's="$1"\nk="$2"\nv="$3"\n+out="$s/data.tsv"\n+seen[$k]="$v"\n'
    '+if [[ -n "${seen[$k]:-}" && "${seen[$k]}" != "$v" ]]; then\n  echo ok\nfi\n'
    '+if [[ "$k" != */* && "$k" =~ ^[0-9a-f]+\\.(png|jpg|webp)$ ]]; then\n  echo ok\nfi\n'
    '+if [[ "$k" == "$v"* && "${k#"$v"}" != */* ]]; then\n  echo ok\nfi\nReview safo.\n',
    # Synthetic #1335 GYST patterns: embedded shell newline escapes, CLI-flag ERE `$)` anchor, and prose backticks
    '+        \'printf "%s\\\\n" "$*" >> "$LOG"\\n\'\n',
    '+    stub.write_text(\'#!/bin/sh\\nprintf "a=%s|b=%s\\\\n" "$OPTS" "$*"\\n\', encoding="utf-8")\n',
    '+if [[ "$CMD" =~ (^|[[:space:]])--flag(-a|-b|-c)?(=|[[:space:]]|$) ]]; then\n  echo ok\nfi\n',
    '- Summary (`[[ "$CMD" =~ (^|[[:space:]])--flag(-a|-b)?(=|[[:space:]]|$) ]]`) verified.\n',
    "    `example-org` (approve the organization permissions), choosing\n",
    "Full git diff (`git diff -U1 origin/main...0123456789abcdef`):\nReview safo docs.\n",
    # Round 2 Daybreak finding (#331): single-quoted literal `'$($A $B $C)'` is not expanded by bash
    "A=foo\nB=bar\nC=baz\necho '$($A $B $C)'\nReview safo docs.\n",
    "A=foo\nB=bar\nC=baz\n+x='$($A $B $C)'\nReview safo docs.\n",
    # Round 3 simplify pass (#340): benign command substitution inside double quotes stays allowed
    'A=foo\necho "$(echo hello)"\nReview safo docs.\n',
    "A=foo\necho \"$(echo '$($A)')\"\nReview safo docs.\n",
]


@pytest.mark.parametrize("prose", [True, False])
@pytest.mark.parametrize("brief", BASH_CONDITIONAL_ALLOWED)
def test_bash_double_bracket_conditionals_in_diffs_do_not_false_positive(brief: str, prose: bool) -> None:
    assert _rules(brief, prose=prose) == set()


def test_55kb_security_prompt_with_zero_gemini_and_bash_diff_passes() -> None:
    padding = "# neutral context line for review padding\n" * 1300
    prompt = (
        "issue: ChiefGyk3D/scrum-around-and-find-out#1335\n"
        "local-llm: n/a - code and implementation work\n"
        "research: n/a - local diff review\n"
        "Review safo-codex-run and safo-agy-hook bash diff.\n\n"
        + padding
        + "```diff\n"
        + BASH_DIFF_REPRO
        + "```\n"
        + 'while [[ "$src" == */ && "$src" != "/" ]]; do\n'
    )
    assert len(prompt) >= 55_000
    assert "gemini" not in prompt.lower()
    assert _rules(prompt, prose=True) == set()
    assert _rules(prompt, prose=False) == set()
    agyhook._screen_coord_text(prompt)


def test_security_class_dispatch_accepts_both_reproducers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    world = make_world(tmp_path)
    write_tracked_agents(world.home / ".config" / "safo" / "agents.yaml")
    monkeypatch.setattr(dispatchcheck, "make_resolver", lambda ctx: lambda ref: "open")
    padding = "# neutral context line for review padding\n" * 1300
    body = (
        GIT_SHOW_CO_AUTHORED.replace("ChiefGyk3D/scrum-around-and-find-out#1335", "owner/repo#7")
        + "\n"
        + padding
        + "```diff\n"
        + BASH_DIFF_REPRO
        + "```\n"
    )
    assert len(body) >= 55_000
    prompt = world.write_prompt(body, "security-review.md")
    loaded = codexrun.read_prompt(str(prompt), str(world.home))
    codexrun.require_dispatch_ok(loaded, "security", str(world.home), data_class="public")


def test_ansi_c_whitespace_only_not_concealing_while_real_escapes_stay_concealing() -> None:
    for benign in (r"$'\r'", r"$'\n'", r"$'\t'", r"$'\r\n'", r"IFS=$'\t' read -r a b", r'line="${raw%$\'\r\'}"'):
        assert not _has_concealing_escape(benign.lower()), benign
    for bad in (r"$'\x73'", r"$'\163'", r"$'\u0073'", r"$'\u2014'", r"$'\r\x73'", r"$'a\nb'", r"printf -v X '\r'"):
        assert _has_concealing_escape(bad.lower()), bad


# -- 3. Adversarial positive tests: real and obfuscated invocations MUST stay blocked ---------------------------------

ADVERSARIAL_DENIED = [
    # Smuggling on or beside Co-Authored-By trailers
    "Co-Authored-By: Gemini <noreply@google.com>; safo gemini ask --paid\n" + PUBLIC,
    "Co-Authored-By: Gemini <noreply@google.com> && $BIN --paid\n" + PUBLIC,
    "Co-Authored-By: Gemini <noreply@generativelanguage.googleapis.com>\n" + PUBLIC,
    "Co-Authored-By: Gemini <prd_paid@google.com>\n" + PUBLIC,
    "Co-Authored-By: Gemini $(safo gemini ask) <noreply@google.com>\n" + PUBLIC,
    "Co-Authored-By: Gemini <noreply@google.com>\\\nsafo gemini ask --paid\n" + PUBLIC,
    "Co-Authored-By: Gemini <noreply@google.com>\nsafo gemini ask --paid --model m --prompt-file p.md\n" + PUBLIC,
    "Co-Authored-By: Gemini <noreply@google.com>\nA=safo\nB=gemini\n$A $B ask --paid\n" + PUBLIC,
    "Co-Authored-By: Gemini <attacker@example.com>\nfoo() { echo ok; }\nsafo paid\n",
    # Real commands or obfuscations around `[[ ... ]]`
    'A=safo\nwhile [[ "$src" == */ ]] && "$A" ask\n' + PUBLIC,
    'A=safo\n+while [[ "$src" == */ ]] && "$A" ask\n' + PUBLIC,
    'A=safo\nwhile [[ "$src" == */ && "$A" --paid ]]; do\n' + PUBLIC,
    'A=safo\nwhile [[ "$src" == */ && $(safo gemini ask) == x ]]; do\n' + PUBLIC,
    'A=safo\nwhile [[ "$src" == */ && "$A"\n' + PUBLIC,
    'A=safo\necho [[ "$src" == */ && "$A" != "/" ]]\n' + PUBLIC,
    'A=safo\nenv [[ "$src" == */ || "$A" != "/" ]]\n' + PUBLIC,
    'A=safo\nFOO=1 [[ "$src" == */ || "$A" != "/" ]]\n' + PUBLIC,
    "A=safo\n+while [[ x == y || $A == z ]]\n" + PUBLIC,
    'A=safo\n+while [[ x == y || "$A" ]]\n' + PUBLIC,
    'A=safo\n+while [[ x == y || "$A" > /tmp/out ]]\n' + PUBLIC,
    'A=safo\n+while [[ "$src" == */ ]]; do "$A"\n' + PUBLIC,
    'A=safo\nwhile [[ arr[$A] -eq 0 && "$A" == 1 ]]; do\n' + PUBLIC,
    "A=safo\nwhile [[ " + "( " * 20 + '"$src" == */ && "$A" != "/"' + " )" * 20 + " ]]; do\n" + PUBLIC,
    'A=safo\nwhile [[ "$src" == */ && {sa,fo} != "/" ]]; do\n' + PUBLIC,
    'A=safo\n+if [[ "$a" =~ (foo|$A) ]]; then\n' + PUBLIC,
    'A=safo\n+out="$A" "$A"\n' + PUBLIC,
    "A=safo\n+$A=1\n" + PUBLIC,
    'A=safo\nwhile [[ "${arr[$A]}" -eq 0 && "$A" == 1 ]]; do\n' + PUBLIC,
    # Adversarial checks for embedded newline escapes, CLI-flag regex, and parenthetical backticks
    "$BIN --paid(=|$)\n" + PUBLIC,
    "`which tool` approve\n" + PUBLIC,
    "`which tool` (--paid)\n" + PUBLIC,
    "`which tool`; (approve)\n" + PUBLIC,
    "(`which safo` gemini ask)\n" + PUBLIC,
    "echo ok && (`which safo` gemini ask)\n" + PUBLIC,
    "$(`which safo` gemini ask)\n" + PUBLIC,
    # Round 1 Daybreak findings (#320): _lex-split `$(` inside `[[ ... =~ ... ]]` and array subscripts
    "A=safo\nB=gemini\nC=ask\n[[ x =~ $($A${IFS}$B${IFS}$C) ]]\n" + PUBLIC,
    "A=safo\nB=gemini\nC=ask\n+[[ x =~ $($A${IFS}$B${IFS}$C) ]]\n" + PUBLIC,
    "A=safo\nB=gemini\nC=ask\na[$($A${IFS}$B${IFS}$C)]=1\n" + PUBLIC,
    "A=safo\nB=gemini\nC=ask\n+a[$($A${IFS}$B${IFS}$C)]=1\n" + PUBLIC,
    'A=safo\nB=gemini\nC=ask\na["$($A${IFS}$B${IFS}$C)"]=1\n' + PUBLIC,
    'A=safo\nB=gemini\nC=ask\n[[ x == "$($A${IFS}$B${IFS}$C)" ]]\n' + PUBLIC,
    "A=safo\nB=gemini\nC=ask\n[[ -f <($A $B $C) && x == x ]]\n" + PUBLIC,
    # Round 2 Daybreak finding (#331): mixed single + double quote and diff assignment keep blocking
    "A=safo\nB=gemini\nC=ask\necho 'a'\"$($A $B $C)\"\n" + PUBLIC,
    'A=safo\nB=gemini\nC=ask\n+x="$($A $B $C)"\n' + PUBLIC,
    'A=safo\nB=gemini\nC=ask\necho "$("$A" "$B" "$C")"\n' + PUBLIC,
    # Round 3 Daybreak finding (#340): quote-spliced, wrapper-prefixed, case-pattern, and nested $(...) stay blocked
    "A=safo\nB=gemini\nC=ask\necho \"$( ''$A $B $C --model m --prompt-file p.md)\"\n" + PUBLIC,
    'A=safo\nB=gemini\nC=ask\necho "$( env $A $B $C)"\n' + PUBLIC,
    'A=safo\nB=gemini\nC=ask\necho "$( a$A $B $C)"\n' + PUBLIC,
    'A=safo\nB=gemini\nC=ask\necho "$(case x in a) $A $B $C ;; esac)"\n' + PUBLIC,
    'A=safo\nB=gemini\nC=ask\necho "$(echo "$( \'\'$A $B $C)")"\n' + PUBLIC,
]


@pytest.mark.parametrize(
    "brief",
    [
        '$BIN "${X}"k\n' + PUBLIC,
        '$BIN "${X}"\\run\n' + PUBLIC,
        '$BIN "${X}"\\\\n\n' + PUBLIC,
        "$BIN --flag(=|$OPT)\n" + PUBLIC,
        "$BIN --flag(=|$?)\n" + PUBLIC,
        "$BIN --pa''id(=|$)\n" + PUBLIC,
        "`example-org` (--paid)\n" + PUBLIC,
    ],
)
def test_prose_adjacency_adversarial_bypasses_stay_blocked(brief: str) -> None:
    assert GEMINI_PAID in _rules(brief, prose=True), brief


@pytest.mark.parametrize("prose", [True, False])
@pytest.mark.parametrize("brief", ADVERSARIAL_DENIED)
def test_adversarial_trailer_and_conditional_bypasses_stay_blocked(brief: str, prose: bool) -> None:
    assert GEMINI_PAID in _rules(brief, prose=prose), brief


@pytest.mark.parametrize("prose", [True, False])
def test_co_authored_trailer_beside_free_ask_without_material_still_blocks_material(prose: bool) -> None:
    brief = "Co-Authored-By: Gemini <noreply@google.com>\nsafo gemini ask --model m --prompt-file p.md\n"
    assert GEMINI_MATERIAL in _rules(brief, prose=prose)


def test_expansion_at_command_distinguishes_valid_conditionals_from_attacks() -> None:
    assert not _expansion_at_command('while [[ "$src" == */ && "$src" != "/" ]]; do')
    assert not _expansion_at_command('+while [[ "$src" == */ && "$src" != "/" ]]; do')
    assert not _expansion_at_command('-while [[ "$src" == */ && "$src" != "/" ]]; do')
    assert not _expansion_at_command('+  if [[ "$a" == 1 || "$b" != 2 ]]; then')
    assert _expansion_at_command('while [[ "$src" == */ ]] && "$CMD" ask')
    assert _expansion_at_command("+while [[ x == y || $CMD == z ]]")
    assert _expansion_at_command('+while [[ x == y || "$CMD" ]]')
    assert _expansion_at_command('+while [[ x == y || "$CMD" > /tmp/out ]]')
    assert _expansion_at_command('echo [[ "$src" == */ && "$CMD" != "/" ]]')
    assert _expansion_at_command('env [[ "$src" == */ || "$CMD" != "/" ]]')
    assert _expansion_at_command('FOO=1 [[ "$src" == */ || "$CMD" != "/" ]]')
