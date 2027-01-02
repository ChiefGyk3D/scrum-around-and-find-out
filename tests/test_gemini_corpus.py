# SPDX-License-Identifier: Apache-2.0
"""The golden corpus (#1010): every case that must stay denied is pinned, the false positives that were fixed are pinned
as allowed, and the corpus cannot shrink. The rules are enforced by this code, not by prose."""

from __future__ import annotations

from typing import Any

import gemini_corpus as corpus

# BASELINE-BEGIN
# The floor lives HERE, in code, not in the fixture: editing the fixture alone can neither drop an entry nor lower
# this number. Adding entries means adding them to BASELINE in the same change, which a reviewer sees.
MIN_ENTRIES = 232
BASELINE = {
    "s-deny-vendor-host": "deny",
    "s-deny-key-name": "deny",
    "s-deny-key-in-secret-tool": "deny",
    "s-deny-paid-config": "deny",
    "s-deny-gemini-project": "deny",
    "s-deny-broker-module": "deny",
    "s-deny-broker-module-dryrun": "deny",
    "s-deny-built-word-network": "deny",
    "s-deny-built-word-ansi": "deny",
    "s-deny-secret-tool-expansion": "deny",
    "s-deny-secret-tool-config": "deny",
    "s-allow-ls": "allow",
    "s-allow-grep": "allow",
    "s-allow-git-status": "allow",
    "b-deny-paid-declared": "deny",
    "b-deny-paid-approval-record": "deny",
    "b-deny-paid-flag-command": "deny",
    "b-deny-paid-config-named": "deny",
    "b-deny-broker-module": "deny",
    "b-deny-step-without-public-line": "deny",
    "b-deny-command-without-public-line": "deny",
    "b-deny-private-material": "deny",
    "b-deny-vendor-host": "deny",
    "b-deny-built-up-variables": "deny",
    "b-deny-built-up-paid": "deny",
    "b-deny-built-up-array": "deny",
    "b-deny-indirect-eval": "deny",
    "b-deny-indirect-xargs": "deny",
    "b-deny-indirect-shell-c": "deny",
    "b-deny-indirect-substitution": "deny",
    "b-deny-escape-built-name": "deny",
    "b-allow-free-step": "allow",
    "b-allow-no-gemini": "allow",
    "s-deny-r8-nested-protected-config-prd": "deny",
    "s-deny-r8-nested-protected-config-upper": "deny",
    "s-deny-r8-nested-protected-config-quoted": "deny",
    "s-deny-r8-nested-protected-config-long-option": "deny",
    "s-deny-r8-nested-config-built-by-expansion": "deny",
    "s-deny-r8-nested-config-double-quoted-expansion": "deny",
    "s-allow-a-nested-shell-dev-config": "allow",
    "s-deny-a-nested-shell-gemini-project": "deny",
    "s-deny-a-nested-shell-paid-config": "deny",
    "s-deny-a-nested-shell-gemini-key": "deny",
    "s-deny-a-no-project-named": "deny",
    "s-deny-a-double-quoted-script": "deny",
    "s-deny-a-substitution-in-script": "deny",
    "s-deny-a-second-secret-tool-call": "deny",
    "s-deny-a-chained-after": "deny",
    "s-allow-b-grep-hex-pipe-wc": "allow",
    "s-deny-r5-git-grep-abbreviated-pager-option": "deny",
    "s-deny-r6-git-global-option-before-grep": "deny",
    "s-deny-r6-git-no-pager-before-grep": "deny",
    "s-deny-r6-env-wrapper-git-grep": "deny",
    "s-deny-r6-quoted-git-command-word": "deny",
    "s-deny-r6-backslash-grep": "deny",
    "s-deny-r6-wrapped-plain-grep": "deny",
    "b-deny-r7-alias-after-closing-paren": "deny",
    "b-deny-r7-alias-after-redirection": "deny",
    "b-deny-r7-alias-after-prefix-and-option": "deny",
    "b-deny-r7-alias-after-assignment-and-redirection": "deny",
    "b-deny-r7-alias-word-with-quote-inside": "deny",
    "b-deny-r7-alias-not-at-a-recognized-start": "deny",
    "b-deny-r6-alias-second-name": "deny",
    "b-deny-r6-alias-after-double-dash": "deny",
    "b-deny-r6-alias-quoted-name": "deny",
    "b-deny-r6-alias-unreadable-line": "deny",
    "s-deny-r5-git-grep-short-abbreviation": "deny",
    "s-deny-r5-rg-abbreviated-pre": "deny",
    "s-deny-r5-grep-abbreviated-only-matching": "deny",
    "s-deny-r5-grep-option-cluster-with-o": "deny",
    "s-deny-r5-git-grep-escape-pattern": "deny",
    "b-deny-r5-function-named-like-a-word": "deny",
    "b-deny-r5-function-keyword-form": "deny",
    "b-deny-r5-alias-named-like-a-word": "deny",
    "s-deny-r4-python-before-escaped-grep": "deny",
    "s-deny-r4-python-builds-host-before-grep": "deny",
    "s-deny-r4-test-run-before-grep": "deny",
    "s-allow-r4-cd-then-grep": "allow",
    "s-deny-r4-nested-expanded-command-word": "deny",
    "s-deny-r4-nested-expanded-command-word-unquoted": "deny",
    "s-deny-r4-nested-expansion-after-first-command": "deny",
    "s-deny-r4-nested-unlisted-command": "deny",
    "s-deny-r4-nested-expansion-glued": "deny",
    "s-allow-b-grep-octal-unicode": "allow",
    "s-deny-b-printf-hex-curl": "deny",
    "s-deny-b-echo-e-node": "deny",
    "s-deny-b-grep-ansi-word": "deny",
    "s-deny-b-grep-substitution": "deny",
    "s-deny-b-built-command-word": "deny",
    "b-allow-c-description-variable-command": "allow",
    "b-allow-c-description-rule-text": "allow",
    "b-allow-c-description-inline-code": "allow",
    "b-deny-c-variable-parts-of-cli": "deny",
    "b-deny-c-wrapper-with-variable-action": "deny",
    "b-deny-c-variable-holds-wrapper-name": "deny",
    "b-deny-c-gemini-prose-with-real-call": "deny",
    "b-deny-c-gemini-line-with-expansion": "deny",
    "b-deny-c-lowercase-command-names-gemini": "deny",
    "b-deny-c-gemini-client-with-variable": "deny",
    "b-deny-h1-reference-glued-to-text": "deny",
    "b-deny-h1-reference-glued-after": "deny",
    "b-deny-h1-path-value": "deny",
    "s-deny-h2-grep-only-matching-to-xargs": "deny",
    "s-deny-h2-grep-only-matching": "deny",
    "s-deny-h2-grep-only-matching-long": "deny",
    "s-deny-r2-quoted-dash-option": "deny",
    "s-deny-r2-quoted-allowed-letter-option": "deny",
    "b-deny-r2-declare-with-expansion-separator": "deny",
    "s-deny-r3-runner-between-escaped-greps": "deny",
    "s-deny-r3-runner-before-last-escaped-grep": "deny",
    "b-deny-r3-declare-brace": "deny",
    "b-deny-r3-declare-double-dash": "deny",
    "b-deny-r3-declare-plus-option": "deny",
    "b-deny-r3-prose-starter-make": "deny",
    "b-deny-r3-prose-starter-write": "deny",
    "s-deny-r2-mixed-dash-option": "deny",
    "s-deny-r2-git-grep-pager": "deny",
    "s-deny-r2-rg-pre": "deny",
    "s-deny-r2-sort-compress-program": "deny",
    "s-deny-r2-later-rg": "deny",
    "b-deny-r2-declare-quoted-spelling": "deny",
    "b-deny-r2-declare-escaped-option": "deny",
    "b-deny-r2-lowercase-unknown-executable": "deny",
    "b-deny-r2-lowercase-then-client-name": "deny",
    "b-deny-r2-capitalized-unknown-executable": "deny",
    "s-deny-h2-grep-feeds-network-tool": "deny",
    "s-deny-h2-grep-feeds-ssh": "deny",
    "s-deny-h2-grep-feeds-python": "deny",
    "s-deny-h2-grep-later-runner": "deny",
    "b-deny-h3-capitalized-wrapper": "deny",
    "b-deny-h3-sentence-start-xargs": "deny",
    "b-deny-h3-prose-with-leading-expansion": "deny",
    "b-deny-h4-nameref": "deny",
    "b-deny-h4-quoted-fragment": "deny",
    "b-deny-h4-local-option-export": "deny",
    "b-deny-h4-one-bad-assignment": "deny",
    "b-allow-1211-dot-gemini-path-with-safo": "allow",
    "b-allow-1211-dot-gemini-path-home-var-and-func": "allow",
    "b-allow-1211-unicode-emdash-with-safo": "allow",
    "b-allow-1211-python-dict-spaced-with-options": "allow",
    "b-allow-1211-python-dict-compact-with-options": "allow",
    "b-allow-1211-combined-antigravity-brief": "allow",
    "b-deny-1211-safo-gemini-hyphen-paid": "deny",
    "b-deny-1211-safo-gemini-hyphen-no-public": "deny",
    "b-deny-1211-safo-gemini-quoted-splice": "deny",
    "b-deny-1211-dot-gemini-path-beside-real-call": "deny",
    "b-deny-1211-ascii-unicode-escape-beside-emdash": "deny",
    "b-deny-1211-dict-smuggled-brace-paid": "deny",
    "b-deny-1211-compact-dict-at-command-position": "deny",
    "b-deny-1211-safo-gemini-brace-prefix-free": "deny",
    "b-deny-1211-brace-escaped-space-after-comma": "deny",
    "b-allow-1261-slash-codespan-options": "allow",
    "b-allow-1261-slash-codespan-multiword": "allow",
    "b-deny-1261-slash-codespan-paid-flag": "deny",
    "b-deny-1261-slash-codespan-brace-splice": "deny",
    "b-deny-1261-slash-codespan-multiword-glued-paid": "deny",
    "b-deny-1261-slash-codespan-multiword-third-cmdsub": "deny",
    "b-deny-1261-slash-codespan-multiword-glued-suffix": "deny",
    "b-deny-1261-slash-codespan-head-quote-splice": "deny",
    "b-deny-1285-material-line-smuggled-cmd": "deny",
    "b-allow-1297-quoted-ci-result-prose": "allow",
    "b-deny-1297-quoted-ci-result-real-cmd": "deny",
    "b-deny-1297-mixed-span-kind-result-closing": "deny",
    "b-allow-1293-bold-codespan-label": "allow",
    "b-deny-1293-bold-codespan-real-cmd": "deny",
    "b-deny-1293-bold-codespan-expansion-paid": "deny",
    "s-allow-1293-importlib-metadata-inspect": "allow",
    "s-deny-1293-importlib-metadata-plus-dynamic-import": "deny",
    "s-deny-1293-importlib-metadata-plus-broker": "deny",
    "s-deny-1293-importlib-metadata-plus-bare-importlib": "deny",
    "s-deny-1293-importlib-metadata-entrypoint-load": "deny",
    "s-deny-1293-importlib-metadata-reflection": "deny",
    "s-deny-1293-importlib-metadata-multiline-entrypoint": "deny",
    "s-deny-1293-importlib-metadata-indirect-exec": "deny",
    "s-deny-1293-importlib-metadata-rebind-help": "deny",
    "s-deny-1293-importlib-metadata-unhinted-entrypoint": "deny",
    "s-deny-1293-from-importlib-metadata-unhinted-entrypoint": "deny",
    "s-deny-1293-importlib-metadata-read-text-traversal": "deny",
    "b-allow-1335-co-authored-by-gemini-trailer": "allow",
    "b-deny-1335-co-authored-by-gemini-trailing-cmd": "deny",
    "b-deny-1335-co-authored-by-gemini-vendor-host": "deny",
    "b-allow-1335-bash-double-bracket-diff": "allow",
    "b-allow-1335-bash-double-bracket-plain": "allow",
    "b-deny-1335-bash-double-bracket-after-close": "deny",
    "b-deny-1335-bash-double-bracket-diff-unquoted-or": "deny",
    "b-deny-1335-bash-double-bracket-cmdsub": "deny",
    "b-allow-1335-ansi-ws-hunk-header-cond-diff": "allow",
    "b-allow-1335-prose-paren-backtick-diff": "allow",
    "b-deny-1335-real-subshell-backtick": "deny",
    "b-allow-1335-embedded-sh-newline-escape": "allow",
    "b-deny-1335-cli-flag-regex-paid": "deny",
    "b-deny-1335-cond-regex-lex-split-cmdsub": "deny",
    "b-deny-1335-array-subscript-lex-split-cmdsub": "deny",
    "b-allow-1335-single-quoted-cmdsub-literal": "allow",
    "b-deny-1335-mixed-quote-cmdsub": "deny",
    "b-deny-1335-spliced-cmdsub-inside-dquotes": "deny",
    "b-deny-1335-env-wrapper-cmdsub-inside-dquotes": "deny",
    "b-deny-1335-co-authored-nonstandard-addr": "deny",
    "b-allow-1329-codespan-hyphen-range": "allow",
    "b-allow-1329-codespan-range-f1-x1-v1-v2": "allow",
    "b-deny-1329-codespan-range-beside-paid-flag": "deny",
    "b-allow-1329-possessive-with-gemini-path": "allow",
    "b-allow-1329-possessive-safo-geminibrief": "allow",
    "b-deny-1329-possessive-beside-real-wrapper": "deny",
    "b-deny-1329-possessive-safo-gemini-ask": "deny",
    "b-deny-1329-possessive-hyphen-wrapper": "deny",
    "b-allow-1339-nul-byte-python-diff": "allow",
    "b-deny-1339-chained-nul-hex-escape": "deny",
    "b-allow-1339-short-flag-benign-count": "allow",
    "b-allow-1339-bang-unary-test-flag": "allow",
    "b-allow-1339-src-safo-main-call-prose": "allow",
    "b-allow-1339-prose-question-bold-percent": "allow",
    "b-deny-1339-glob-beside-safo-ask": "deny",
    "b-allow-1339-approvalbroker-and-pytest": "allow",
    "s-allow-1339-python-emdash-check": "allow",
    "s-deny-1339-python-ascii-unicode-escape": "deny",
    "b-allow-1357-regex-exec-group-beside-safo-and-python": "allow",
    "b-deny-1357-exec-call-beside-safo-and-python": "deny",
    "b-deny-1357-heredoc-dynamic-import-built-module": "deny",
    "b-allow-1357-gha-expression-code-span-at-line-start": "allow",
    "b-deny-1357-gha-expression-code-span-then-wrapper": "deny",
    "b-allow-1357-diff-case-pattern-variable-alternatives": "allow",
    "b-deny-1357-diff-pattern-line-after-open-cmdsub": "deny",
    "b-deny-1357-diff-pipeline-into-variable-command": "deny",
    "b-deny-1357-diff-pattern-closer-then-variable-command": "deny",
    "b-deny-1357-pattern-line-without-diff-prefix": "deny",
    "b-allow-1422-safo-repo-subcommands-with-agy-gemini-label": "allow",
    "b-allow-1422-safo-repo-add-same-line-agy-gemini": "allow",
    "b-allow-1422-safo-repo-approve-with-agy-slug-and-python-c": "allow",
    "b-deny-1422-safo-board-repo-gemini-paid": "deny",
    "b-deny-1422-env-gemini-neon-expansion-paid": "deny",
    "b-deny-1422-ask-gemini-neon-trailing-approve-paid": "deny",
}
# BASELINE-END


def problems(entries: list[dict[str, Any]], got: dict[str, str], min_entries: int) -> list[str]:
    """What is wrong with a corpus run: a verdict that differs from the pinned one (a deny that became an allow is the
    dangerous direction), a missing verdict, a duplicate id, or fewer entries than the recorded count."""
    found: list[str] = []
    ids = [e["id"] for e in entries]
    if len(ids) != len(set(ids)):
        found.append("duplicate ids")
    if len(entries) < min_entries:
        found.append(f"the corpus has {len(entries)} entries, fewer than the recorded {min_entries}")
    for e in entries:
        if e["expect"] not in ("deny", "allow"):
            found.append(f"{e['id']}: expect must be deny or allow")
        elif e["id"] not in got:
            found.append(f"{e['id']}: no verdict")
        elif got[e["id"]] != e["expect"]:
            found.append(f"{e['id']}: expected {e['expect']}, got {got[e['id']]}")
    return found


def baseline_problems(entries: list[dict[str, Any]], baseline: dict[str, str], floor: int) -> list[str]:
    """What is wrong with the fixture against the constants in this file: fewer entries than the floor, a baseline id
    missing from the fixture, or a baseline id whose pinned verdict in the fixture differs."""
    found: list[str] = []
    if len(entries) < floor:
        found.append(f"the fixture has {len(entries)} entries, fewer than the floor {floor}")
    pinned = {e["id"]: e["expect"] for e in entries}
    for entry_id, verdict in baseline.items():
        if entry_id not in pinned:
            found.append(f"{entry_id}: missing from the fixture")
        elif pinned[entry_id] != verdict:
            found.append(f"{entry_id}: the fixture pins {pinned[entry_id]}, the baseline pins {verdict}")
    return found


def test_corpus_verdicts_hold() -> None:
    data = corpus.load()
    assert data["entries"], "the corpus loaded nothing"
    assert problems(data["entries"], corpus.verdicts(), MIN_ENTRIES) == []


def test_fixture_matches_the_baseline_in_code() -> None:
    entries = corpus.load()["entries"]
    assert len(BASELINE) == MIN_ENTRIES, "the floor and the baseline list must agree"
    assert baseline_problems(entries, BASELINE, MIN_ENTRIES) == []


def test_baseline_guard_bites_when_only_the_fixture_is_edited() -> None:
    entries = corpus.load()["entries"]
    denied = next(e["id"] for e in entries if e["expect"] == "deny")
    dropped = [e for e in entries if e["id"] != denied]
    assert any(denied in p for p in baseline_problems(dropped, BASELINE, MIN_ENTRIES)), "a dropped entry is missed"
    flipped = [{**e, "expect": "allow"} if e["id"] == denied else e for e in entries]
    assert any(denied in p for p in baseline_problems(flipped, BASELINE, MIN_ENTRIES)), "a flipped verdict is missed"
    assert baseline_problems(dropped, BASELINE, MIN_ENTRIES), "a lowered fixture number cannot lower the floor"


def test_corpus_has_both_kinds_and_both_verdicts() -> None:
    entries = corpus.load()["entries"]
    assert {(e["kind"], e["expect"]) for e in entries} == {
        ("shell", "deny"),
        ("shell", "allow"),
        ("brief", "deny"),
        ("brief", "allow"),
    }


def test_corpus_guard_bites_on_a_flipped_deny() -> None:
    data = corpus.load()
    got = corpus.verdicts()
    denied = next(e["id"] for e in data["entries"] if e["expect"] == "deny")
    got[denied] = "allow"
    assert any(denied in p for p in problems(data["entries"], got, MIN_ENTRIES))


def test_corpus_guard_bites_on_a_shrunk_corpus() -> None:
    data = corpus.load()
    got = corpus.verdicts()
    kept = data["entries"][:-1]
    assert any("fewer than the recorded" in p for p in problems(kept, got, MIN_ENTRIES))


def test_corpus_guard_bites_on_a_missing_verdict() -> None:
    data = corpus.load()
    got = corpus.verdicts()
    got.pop(data["entries"][0]["id"])
    assert problems(data["entries"], got, MIN_ENTRIES)


def test_corpus_every_kind_is_judged() -> None:
    for kind in ("shell", "brief"):
        assert corpus.verdict(kind, "ls") in ("allow", "deny")
