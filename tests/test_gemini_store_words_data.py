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


GIT = "git --no-pager"
NEG = "--no-ext-diff --no-textconv --no-show-signature"
NEGF = NEG + " --oneline"  # git log and show also need an explicit format: format.pretty and pretty.* are config
CLEARS = [
    f"{GIT} rev-parse HEAD '{TOOL} {CFG}'",
    f"{GIT} show-ref --heads '{TOOL} {CFG}'",
    f"git -C . --no-pager cat-file -p HEAD:docs/{TOOL}-{CFG}.md",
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
    assert class_of(f"{GIT} rev-parse HEAD '{TOOL} {CFG}'") is None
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
    assert class_of(f"{GIT} rev-parse --short HEAD '{TOOL} {CFG}'") is None


def test_ampersand_redirect_is_a_write_in_the_reader() -> None:
    from safo import shellunits

    ticks = lambda: None  # noqa: E731  # a no-op deadline hook
    for text in ("cat a >&x.md", "cat a 2>&x.md", "cat a >& x.md"):
        (unit,) = shellunits.parse(text, shellunits._Counter(), ticks)
        assert [(op, w.value) for op, w in unit.redirs] == [(">", "x.md")], text
    (copy,) = shellunits.parse("cat a 2>&1", shellunits._Counter(), ticks)
    assert copy.redirs == []


def test_uniq_file_date_are_off_the_read_only_list() -> None:
    from safo import shellunits

    # uniq writes its second operand, file -C writes a magic file, date -s sets the clock
    assert not {"uniq", "file", "date"} & shellunits.READ_ONLY


# #751 round 1 (Daybreak). R1-1: diff --output writes a file (a grep on the path can be ugrep, which runs a program
# with --pager and --filter and writes with --save-config, so grep is off the list too). R1-2: git log, show and diff
# can start a repo-configured textconv, external diff or pager. The git option scan must not stop at `--` (git can
# read it as the value of an option).
R1_1_DENIED = [
    f"diff --output=x.sh a b '{TOOL} {CFG}'",
    f"diff --output x.sh a b '{TOOL} {CFG}'",
    f"diff --out=x.sh a b '{TOOL} {CFG}'",
    f"diff --o x.sh a b '{TOOL} {CFG}'",
    f"diff a b '{TOOL} {CFG}'",
]


@pytest.mark.parametrize("command", R1_1_DENIED)
def test_r1_1_diff_stays_denied(command: str) -> None:
    assert class_of(command) is not None, command


# every command on the list, audited by hand against its option list (GNU coreutils 9.7, util-linux 2.41, diffutils
# 3.10 here): none takes an output file, a program to run or a state to set. A change to the list must change this
# table.
AUDITED_NO_WRITE_OR_RUN = {
    "cat", "head", "tail", "ls", "wc", "cmp", "cut", "stat", "pwd", "basename", "dirname", "realpath", "readlink",
    "which", "tr", "column", "nl", "tac", "rev", "fold", "seq", "id", "whoami", "uname", "df", "du",
}  # fmt: skip


def test_r1_1_read_only_list_is_exactly_the_audited_set() -> None:
    from safo import shellunits

    assert shellunits.READ_ONLY == AUDITED_NO_WRITE_OR_RUN
    assert not {"diff", "grep", "egrep", "fgrep", "uniq", "file", "date", "sort", "tee"} & shellunits.READ_ONLY


@pytest.mark.parametrize("name", sorted(AUDITED_NO_WRITE_OR_RUN))
def test_r1_1_each_listed_command_clears_end_to_end_and_denies_a_redirect(name: str) -> None:
    # the list is live (the plain command clears), and the same command with any file output still denies
    assert class_of(f"{name} '{TOOL} {CFG}'") is None, name
    assert class_of(f"{name} '{TOOL} {CFG}' > x.md") is not None, name
    assert class_of(f"{name} '{TOOL} {CFG}' >&x.md") is not None, name
    assert class_of(f"{name} '{TOOL} {CFG}' | sh") is not None, name


R1_2_DENIED = [
    # no explicit negations: a repo-configured pager, textconv or external diff could run
    f"git log --grep '{TOOL} {CFG}'",
    f"git show --format='%s {TOOL} {CFG}'",
    f"git log -p --grep '{TOOL} {CFG}'",
    f"{GIT} log --grep '{TOOL} {CFG}'",
    f"{GIT} show --format='%s {TOOL} {CFG}'",
    f"{GIT} log --no-ext-diff --grep '{TOOL} {CFG}'",
    f"{GIT} log --no-textconv --grep '{TOOL} {CFG}'",
    f"git log {NEG} --grep '{TOOL} {CFG}'",
    # a negation that is the value of another option, or that comes late, is not a negation
    f"{GIT} log --grep --no-ext-diff --no-textconv '{TOOL} {CFG}'",
    f"{GIT} log --oneline {NEG} '{TOOL} {CFG}'",
    # signature display runs the configured gpg program (--show-signature, %G placeholders, log.showSignature)
    f"{GIT} log --no-ext-diff --no-textconv --oneline '{TOOL} {CFG}'",
    f"{GIT} log --no-ext-diff --no-textconv --show-signature --oneline '{TOOL} {CFG}'",
    f"{GIT} log {NEGF} --show-signature '{TOOL} {CFG}'",
    f"{GIT} log {NEGF} --show-sig '{TOOL} {CFG}'",
    f"{GIT} log {NEGF} --s '{TOOL} {CFG}'",
    f"{GIT} log {NEG} --format='%G? {TOOL} {CFG}'",
    f"{GIT} log {NEG} --format=%GG '{TOOL} {CFG}'",
    f"{GIT} show {NEG} --pretty='format:%GS {TOOL} {CFG}'",
    f"{GIT} rev-list --format=%G? HEAD '{TOOL} {CFG}'",
    f"{GIT} shortlog --format=%GK '{TOOL} {CFG}'",
    # no explicit format: format.pretty and pretty.<name> are repo config and can hold %G
    f"{GIT} log {NEG} --grep '{TOOL} {CFG}'",
    f"{GIT} show {NEG} HEAD '{TOOL} {CFG}'",
    f"{GIT} log {NEG} --pretty=x '{TOOL} {CFG}'",
    f"{GIT} log {NEG} --pretty=medium '{TOOL} {CFG}'",
    f"{GIT} log {NEG} --pretty '{TOOL} {CFG}'",
    f"{GIT} log {NEG} --pre=x '{TOOL} {CFG}'",
    f"{GIT} log {NEGF} --pretty=x '{TOOL} {CFG}'",
    f"{GIT} log {NEG} --format '%s' '{TOOL} {CFG}'",
    # subcommands that reach the helpers by default or refresh the index (fsmonitor)
    f"{GIT} describe --dirty '{TOOL} {CFG}'",
    f"{GIT} describe --broken '{TOOL} {CFG}'",
    f"{GIT} describe --tags '{TOOL} {CFG}'",
    f"{GIT} grep -n x '{TOOL} {CFG}'",
    f"{GIT} ls-files '{TOOL} {CFG}'",
    f"{GIT} ls-files -m '{TOOL} {CFG}'",
    f"{GIT} diff HEAD~1 -- '{TOOL} {CFG}'",
    f"{GIT} diff {NEG} HEAD~1 -- '{TOOL} {CFG}'",
    f"{GIT} status '{TOOL} {CFG}'",
    f"{GIT} blame x -- '{TOOL} {CFG}'",
    # cat-file can run textconv or a filter
    f"{GIT} cat-file --textconv HEAD:x '{TOOL} {CFG}'",
    f"{GIT} cat-file --filters HEAD:x '{TOOL} {CFG}'",
    # log, show, rev-list and shortlog take formats and signature display from repo config (alias names, format.pretty,
    # %G placeholders), so none of them is on the list, whatever options the line carries
    f"{GIT} log {NEGF} --grep '{TOOL} {CFG}'",
    f"{GIT} log {NEG} --format=x '{TOOL} {CFG}'",
    f"{GIT} log {NEG} --format=oneline '{TOOL} {CFG}'",
    f"{GIT} show {NEGF} HEAD '{TOOL} {CFG}'",
    f"{GIT} show {NEG} --format=x HEAD '{TOOL} {CFG}'",
    f"{GIT} rev-list --pretty=x HEAD '{TOOL} {CFG}'",
    f"{GIT} rev-list --format=x HEAD '{TOOL} {CFG}'",
    f"{GIT} rev-list --count HEAD '{TOOL} {CFG}'",
    f"{GIT} shortlog --format=x '{TOOL} {CFG}'",
    f"{GIT} shortlog -sn '{TOOL} {CFG}'",
    # the pager is not switched off
    f"git rev-parse HEAD '{TOOL} {CFG}'",
    f"git show-ref '{TOOL} {CFG}'",
    f"git cat-file -p HEAD:x '{TOOL} {CFG}'",
    f"{GIT} cat-file --text HEAD:x '{TOOL} {CFG}'",
    f"{GIT} cat-file --fil HEAD:x '{TOOL} {CFG}'",
    f"{GIT} grep --textconv x '{TOOL} {CFG}'",
    f"{GIT} grep --pager=sh x '{TOOL} {CFG}'",
    # the pager is not switched off
    f"git grep -n '{TOOL} {CFG}' -- docs",
    f"git ls-files '{TOOL} {CFG}'",
]


@pytest.mark.parametrize("command", R1_2_DENIED)
def test_r1_2_git_forms_that_can_reach_a_helper_stay_denied(command: str) -> None:
    assert class_of(command) is not None, command


R1_2_CLEARS = [
    f"{GIT} cat-file -p HEAD:docs/{TOOL}.md",
    f"{GIT} cat-file -t HEAD '{TOOL} {CFG}'",
    f"{GIT} rev-parse HEAD '{TOOL} {CFG}'",
    f"git -C docs --no-pager rev-parse --show-toplevel '{TOOL} {CFG}'",
    f"{GIT} show-ref '{TOOL} {CFG}'",
]


@pytest.mark.parametrize("command", R1_2_CLEARS)
def test_r1_2_git_forms_with_the_negations_clear(command: str) -> None:
    assert class_of(command) is None, command


# the option scan reads every value: git can take `--` as the value of an option that wants one (--grep, -S, -G)
DASH_DASH_DENIED = [
    f"git log --grep -- --out=x.md '{TOOL} {CFG}'",
    f"{GIT} log {NEG} --grep -- --output=x.md '{TOOL} {CFG}'",
    f"{GIT} log {NEG} -S -- --out=x.md '{TOOL} {CFG}'",
    f"{GIT} grep -e -- --open-files-in-pager=sh '{TOOL} {CFG}'",
    f"{GIT} grep -e -- -O '{TOOL} {CFG}'",
    f"{GIT} cat-file -p -- --textconv '{TOOL} {CFG}'",
]


@pytest.mark.parametrize("command", DASH_DASH_DENIED)
def test_r1_2_a_dangerous_option_after_dash_dash_stays_denied(command: str) -> None:
    assert class_of(command) is not None, command


def test_r1_2_option_scan_unit() -> None:
    from safo import shellunits

    assert shellunits._git_dangerous_option(["log", "--grep", "--", "--output=x"])
    assert shellunits._git_dangerous_option(["grep", "-e", "--", "-O"])
    assert not shellunits._git_dangerous_option(["log", "--oneline", "--", "docs"])


# Each git subcommand left on the list was run against a scratch repository whose config set core.fsmonitor,
# gpg.program,
# log.showSignature, format.pretty, pretty.<name> and a textconv driver, each to a program that records its call: only
# these never started one once the line carries the options checked here. grep and ls-files refresh the index and run
# the fsmonitor hook; describe does with --dirty and --broken; status and diff do; blame uses textconv.
AUDITED_GIT = {"rev-parse", "show-ref", "cat-file"}


def test_r1_2_git_read_only_set_is_exactly_the_audited_set() -> None:
    from safo import shellunits

    assert shellunits.GIT_READ_ONLY == AUDITED_GIT
    assert not {"log", "show", "rev-list", "shortlog", "grep", "ls-files", "describe", "status", "diff", "blame"} & (
        shellunits.GIT_READ_ONLY
    )
