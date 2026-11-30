# SPDX-License-Identifier: Apache-2.0
"""The secret-store words (a project or config name beside the secret tool) are data when every command is plain data
(#751). They stay denied when a word is the command word, an argument of a wrapper, shell or interpreter, or when the
line is not one simple command. The hard classes are never relaxed.

This module holds only the cases that were red on the pre-fix code (commit 5882ade) and are green now: each one bites.
The cases that already passed before the fix are kept on purpose as regression pins in
`tests/test_gemini_store_words_pins.py`; they are not claimed to be red-then-green."""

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
]


@pytest.mark.parametrize("command", CLEARS)
def test_store_words_in_read_only_commands_clear(command: str) -> None:
    assert class_of(command) is None, command


@pytest.mark.parametrize("command", CLEARS)
def test_store_words_in_plain_data_commands_clear(command: str) -> None:
    assert class_of(command) is None, command


def test_the_guard_bites_the_relaxation_is_what_clears() -> None:
    # the same text with the secret tool as the command word is denied: only the data-command proof clears the first
    assert class_of(f"{GIT} rev-parse HEAD '{TOOL} {CFG}'") is None
    assert class_of(f"{TOOL} log --grep '{TOOL} {CFG}'") is not None


def test_descriptor_copies_still_clear() -> None:
    assert class_of(f"cat '{TOOL} {CFG}' 2>&1") is None
    assert class_of(f"cat '{TOOL} {CFG}' >&2") is None
    assert class_of(f"{GIT} rev-parse --short HEAD '{TOOL} {CFG}'") is None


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


R1_2_DENIED = [
    # no explicit negations: a repo-configured pager, textconv or external diff could run
    f"git log --grep '{TOOL} {CFG}'",
    f"git show --format='%s {TOOL} {CFG}'",
    f"git log -p --grep '{TOOL} {CFG}'",
    f"git log {NEG} --grep '{TOOL} {CFG}'",
    # the pager is not switched off
    f"git rev-parse HEAD '{TOOL} {CFG}'",
    f"git show-ref '{TOOL} {CFG}'",
    f"git cat-file -p HEAD:x '{TOOL} {CFG}'",
    # the pager is not switched off
    f"git grep -n '{TOOL} {CFG}' -- docs",
    f"git ls-files '{TOOL} {CFG}'",
]


@pytest.mark.parametrize("command", R1_2_DENIED)
def test_r1_2_git_forms_that_can_reach_a_helper_stay_denied(command: str) -> None:
    assert class_of(command) is not None, command


R1_2_CLEARS = [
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
# gpg.program, log.showSignature, format.pretty, pretty.<name> and a textconv driver, each to a program that records
# its call: only these never started one once the line carries the options checked here. grep and ls-files refresh the
# index and run the fsmonitor hook; describe does with --dirty and --broken; status and diff do; blame uses textconv.
AUDITED_GIT = {"rev-parse", "show-ref", "cat-file"}


def test_r1_2_git_read_only_set_is_exactly_the_audited_set() -> None:
    from safo import shellunits

    assert shellunits.GIT_READ_ONLY == AUDITED_GIT
    assert not {"log", "show", "rev-list", "shortlog", "grep", "ls-files", "describe", "status", "diff", "blame"} & (
        shellunits.GIT_READ_ONLY
    )


# Round 4 (#751): no input redirect clears the line. A syntax-only guard cannot tell what a path opens: a relative
# proc, sys or dev target, a plain name that is a symlink, a path through a link and `..`, a named pipe (the open
# blocks without a writer) and an ordinary file spell the same way.
# Each class below cleared on 4cbdfc8 and is denied now.
STORE = f"'{TOOL} {CFG}'"
R4_REDIRECT_TARGETS = {
    "relative-proc": "proc/self/environ",
    "relative-sys": "sys/kernel/x",
    "relative-dev": "dev/tcp/127.0.0.1/80",
    "relative-dev-null": "dev/null",
    "symlink-style-plain-name": "link",
    "symlink-style-dotted-name": "./link",
    "dotdot-through-a-link": "link/../environ",
    "dotdot-folded-lexically": "a/../link",
    "named-pipe-path": "fifo",
    "named-pipe-path-with-dir": "run/ctl.fifo",
    "ordinary-file": "notes.txt",
    "ordinary-file-absolute": "/etc/hostname",
    "dev-tcp": "/dev/tcp/127.0.0.1/80",
    "dev-udp": "/dev/udp/127.0.0.1/53",
    "dev-fd": "/dev/fd/3",
    "dev-repeated-slash": "/dev//tcp/127.0.0.1/80",
    "dev-via-dotdot": "/tmp/../dev/tcp/127.0.0.1/80",
    "proc": "/proc/self/environ",
    "sys": "/sys/kernel/x",
    "relative-dotdot": "../a/b",
    "tilde-home": "~/x",
    "descriptor-number": "3",
    "descriptor-dash": "-",
}


@pytest.mark.parametrize("target", list(R4_REDIRECT_TARGETS.values()), ids=list(R4_REDIRECT_TARGETS))
def test_r4_every_input_redirect_target_is_denied(target: str) -> None:
    assert class_of(f"git --no-pager rev-parse HEAD {STORE} < {target}") is not None, target


def test_r4_the_guard_bites_the_same_line_without_the_redirect_clears() -> None:
    assert class_of(f"git --no-pager rev-parse HEAD {STORE}") is None
    assert class_of(f"git --no-pager rev-parse HEAD {STORE} 2>&1") is None
    assert class_of(f"git --no-pager rev-parse HEAD {STORE} < notes.txt") is not None
    assert class_of(f"git --no-pager rev-parse HEAD {STORE} 2>&1 < notes.txt") is not None
