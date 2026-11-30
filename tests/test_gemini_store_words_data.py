# SPDX-License-Identifier: Apache-2.0
"""The secret-store words (a project or config name beside the secret tool) are data when every command is plain data
(#751). They stay denied when a word is the command word, an argument of a wrapper, shell or interpreter, or when the
line is not one simple command. The hard classes are never relaxed."""

from __future__ import annotations

import pytest

from safo import geminibrief

TOOL = "dop" + "pler"
CFG = "p" + "rd"
PROJECT = "image" + "-gen"
KEY = "GEMINI" + "_API_KEY"
HOST = "generative" + "language.googleapis.com"
HIDDEN = "$'\\x68ttp://x'"


def class_of(command: str) -> str | None:
    return geminibrief.shell_command_class(command)


CLEARS = [
    f"git log --grep '{TOOL} {CFG}'",
    f"git log -S '{TOOL} {CFG}' --oneline",
    f"git -C . show HEAD --stat -- docs/{TOOL}-{CFG}.md",
    f"git grep -n '{TOOL} {CFG}' -- docs",
    f"git diff HEAD~1 -- '{TOOL} {CFG}'",
    f"cat docs/{TOOL}.md '{CFG}'",
    f"head -n5 'notes {TOOL} {CFG}.md'",
    f"ls docs/{TOOL} '{PROJECT} {CFG}'",
    f"wc -l '{TOOL} {CFG}.txt'",
]


@pytest.mark.parametrize("command", CLEARS)
def test_store_words_in_read_only_commands_clear(command: str) -> None:
    assert class_of(command) is None, command


# Pinned by the existing tests (a commit can run hooks or an editor, a gh verb can start an editor or read a file, a
# write can plant a hook or a script): the exact allowlist of `safo.shellproof` decides these, not this relaxation.
PINNED = [
    f"git commit -m 'document the {TOOL} {CFG} rollout'",
    f"git commit -F - <<'EOF'\nthe {TOOL} {CFG} rollout\nEOF",
    f"cat > notes.md <<'EOF'\nthe {TOOL} {CFG} rollout\nEOF",
    f"echo '{TOOL} {CFG}' > notes.md",
    f"gh pr comment 3 --body '{TOOL} {CFG}' --editor",
    f"git log --grep '{TOOL} {CFG}' --output=x.md",
    f"git log --grep '{TOOL} {CFG}' > x.md",
    f"git branch -D '{TOOL} {CFG}'",
    f"git -c core.pager='{TOOL} --config {CFG}' log",
    f"/usr/bin/git log --grep '{TOOL} {CFG}'",
    f"g\\it log --grep '{TOOL} {CFG}'",
    f"'git' log --grep '{TOOL} {CFG}'",
    f"git log --grep '{TOOL} {CFG}' $ARGS",
]


@pytest.mark.parametrize("command", PINNED)
def test_the_existing_pins_keep_their_denial(command: str) -> None:
    assert class_of(command) is not None, command


@pytest.mark.parametrize("command", CLEARS)
def test_store_words_in_plain_data_commands_clear(command: str) -> None:
    assert class_of(command) is None, command


STILL_DENIED = [
    # the secret tool is the command word, however it is reached
    f"{TOOL} run --config {CFG} -- ls",
    f"{TOOL} secrets get X --config {CFG} --plain",
    f"env {TOOL} secrets get X --config {CFG}",
    f"sudo {TOOL} secrets --config {CFG}",
    f"xargs {TOOL} --config {CFG}",
    f"'{TOOL}' --config {CFG}",
    f"{TOOL[0]}\\{TOOL[1:]} --config {CFG}",
    f"$(echo {TOOL}) --config {CFG}",
    # a shell or an interpreter runs the text
    f'sh -c "{TOOL} secrets --config {CFG}"',
    f"bash -c '{TOOL} --config {CFG}'",
    f"FOO='{TOOL} {CFG}' sh -c '$FOO'",
    f"python3 -c \"print('{TOOL} {CFG}')\"",
    f"python3 tools/x.py --note '{TOOL} {CFG}'",
    f"python3 - <<'EOF'\nprint('{TOOL} {CFG}')\nEOF",
    # an unquoted here-document expands its body: a prompt-expansion operator can run text, so it is not data
    f"cat <<EOF\nbody {TOOL} {CFG} ${{X@P}}\nEOF",
    f"grep -n x <<EOF\nbody {TOOL} {CFG} ${{X@P}}\nEOF",
    f"grep -n x <<EOF\nbody {TOOL} {CFG} `id`\nEOF",
    # the text is fed to a shell, written for a shell, or the line is not one simple command
    f"echo '{TOOL} {CFG}' | sh",
    f"echo '{TOOL} {CFG}' > x.sh; sh x.sh",
    f"echo '{TOOL} {CFG}' > x.md; sh x.md",
    f"cat > x.sh <<'EOF'\n{TOOL} --config {CFG}\nEOF",
    f"git commit -m 'x' && {TOOL} run --config {CFG} -- ls",
    f"git -c alias.x='!{TOOL} --config {CFG}' x",
    f"git commit -m x --exec '{TOOL} --config {CFG}'",
    f"gh pr create --title t --body '{CFG}' --repo x; {TOOL} run",
    f"echo '{TOOL} {CFG}' > out.md; cat out.md | sh",
    # not one simple command: not narrowed (deliberate false positive, owner decision 2026-11-26)
    f"cd docs && git log --grep '{TOOL} {CFG}'",
    f"git log --oneline | grep '{TOOL} {CFG}'",
    # a data command with an expansion that could become the program
    f"git commit -m x $ARGS '{TOOL} {CFG}'",
    # the hard classes are never relaxed, in prose or not
    f"git commit -m 'host {HOST} {TOOL} {CFG}'",
    f"echo '{KEY} {TOOL} {CFG}' > notes.md",
    f"curl https://{HOST}",
    # an escape-built name beside a network tool
    f"curl {HIDDEN} '{TOOL} {CFG}'",
    f"command curl {HIDDEN}",
]


@pytest.mark.parametrize("command", STILL_DENIED)
def test_store_words_that_are_run_stay_denied(command: str) -> None:
    assert class_of(command) is not None, command


def test_the_guard_bites_the_relaxation_is_what_clears() -> None:
    # the same text with the secret tool as the command word is denied: only the data-command proof clears the first
    assert class_of(f"git log --grep '{TOOL} {CFG}'") is None
    assert class_of(f"{TOOL} log --grep '{TOOL} {CFG}'") is not None


# #751 review findings: a read-only list must hold only commands that cannot write or run anything, git options are
# matched the way git matches them (any unambiguous prefix of a long option, any cluster with a short one), and an
# attached `>&word` is a file redirect, not a descriptor copy.
REVIEW_PROBES = [
    # abbreviated or clustered git options that write a file or run a program
    f"git log --grep '{TOOL} {CFG}' --out=x.md",
    f"git log --grep '{TOOL} {CFG}' --o=x.md",
    f"git log --grep '{TOOL} {CFG}' --output x.md",
    f"git diff --ext '{TOOL} {CFG}'",
    f"git diff --ext-d '{TOOL} {CFG}'",
    f"git diff --text '{TOOL} {CFG}'",
    f"git grep -aO'{TOOL}' '{TOOL} {CFG}'",
    f"git grep -O '{TOOL} {CFG}'",
    f"git grep --open '{TOOL} {CFG}'",
    f"git grep --open-files-in-pager=sh '{TOOL} {CFG}'",
    f"git log --exe=x '{TOOL} {CFG}'",
    # write-capable commands that were on the read-only list
    f"uniq in.txt out.md '{TOOL} {CFG}'",
    f"file -C '{TOOL} {CFG}'",
    # an attached ampersand redirect writes the file
    f"cat '{TOOL} {CFG}' >&x.md",
    f"cat '{TOOL} {CFG}' 2>&x.md",
    f"cat '{TOOL} {CFG}' 1>&x.md",
    f"cat '{TOOL} {CFG}' >& x.md",
    f"cat '{TOOL} {CFG}' &> x.md",
    f"cat '{TOOL} {CFG}' &>> x.md",
    f"cat '{TOOL} {CFG}' >&$F",
    f"cat '{TOOL} {CFG}' >&2x",
]


@pytest.mark.parametrize("command", REVIEW_PROBES)
def test_review_probes_stay_denied(command: str) -> None:
    assert class_of(command) is not None, command


def test_descriptor_copies_still_clear() -> None:
    assert class_of(f"cat '{TOOL} {CFG}' 2>&1") is None
    assert class_of(f"cat '{TOOL} {CFG}' >&2") is None
    assert class_of(f"git log --grep '{TOOL} {CFG}' --oneline -n 3") is None


def test_ampersand_redirect_is_a_write_in_the_reader() -> None:
    from safo import shellunits

    ticks = lambda: None  # noqa: E731  # a no-op deadline hook
    for text in ("cat a >&x.md", "cat a 2>&x.md", "cat a >& x.md"):
        (unit,) = shellunits.parse(text, shellunits._Counter(), ticks)
        assert [(op, w.value) for op, w in unit.redirs] == [(">", "x.md")], text
    (copy,) = shellunits.parse("cat a 2>&1", shellunits._Counter(), ticks)
    assert copy.redirs == []


def test_read_only_list_holds_nothing_that_writes_or_sets() -> None:
    from safo import shellunits

    # uniq writes its second operand, file -C writes a magic file, date -s sets the clock
    assert not {"uniq", "file", "date"} & shellunits.READ_ONLY
