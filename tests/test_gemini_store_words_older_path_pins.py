# SPDX-License-Identifier: Apache-2.0
"""Pins for #763 (hardening). Every test here was GREEN on the code of commit f79e17e, before the fix: none of them
ever failed, and none is claimed to be red-then-green. They keep what must stay denied (cases the old code already
denied) and what must stay cleared, so a fix cannot pass by denying everything. The cases that were red before the fix
are in `tests/test_gemini_store_words_older_path.py` and `tests/test_gemini_store_words_older_path_round3.py`."""

from __future__ import annotations

import pytest

from safo import geminibrief, shellproof

PROJECT = "image" + "-gen"
TOOL = "dop" + "pler"
CFG = "p" + "rd"
ARG = f"'{PROJECT}'"


def class_of(command: str) -> str | None:
    return geminibrief.shell_command_class(command)


@pytest.mark.parametrize("name", ["egrep", "fgrep", "ugrep", "ug", "rg", "zgrep", "/usr/bin/grep", "'grep'"])
def test_the_grep_family_other_than_bare_grep_stays_denied(name: str) -> None:
    assert class_of(f"{name} -n {ARG} file") is not None, name
    assert class_of(f"{name} --pager=sh {ARG} file") is not None, name


@pytest.mark.parametrize("name", ["egrep", "fgrep", "ugrep", "rg"])
@pytest.mark.parametrize("word", ["--pa{ger=sh,}", "*", "~", "x/{a,b}", "--pager=$(date)"])
def test_the_other_grep_names_with_an_expanding_operand_stay_denied(name: str, word: str) -> None:
    assert class_of(f"{name} {ARG} {word}") is not None, word
    assert class_of(f"{name} -- {word} {ARG}") is not None, word


@pytest.mark.parametrize(
    "prefix",
    [
        "UGREP_OPTIONS=--pager=sh ",
        "GREP_OPTIONS=--pager=sh ",
        "GREP_COLOR=x ",
        "GREP_COLORS=x ",
        "A=x ",
        "export UGREP_OPTIONS=--pager=sh; ",
        "export GREP_OPTIONS=-x && ",
        "env UGREP_OPTIONS=x ",
    ],
)
def test_an_environment_prefix_before_grep_is_not_proven(prefix: str) -> None:
    assert class_of(f"{prefix}grep -n {ARG} file") is not None, prefix


@pytest.mark.parametrize(
    "target",
    ["/dev/tcp/h/80", "/dev/udp/h/53", "/dev/fd/0", "/dev/tty", "$HOME/x", "'a b'"],
)
@pytest.mark.parametrize("shape", ["cat {a} < {t}", "cat < {t} {a}", "grep {a} < {t}", "wc {a} < {t}"])
def test_targets_the_old_code_already_denied_stay_denied(shape: str, target: str) -> None:
    assert class_of(shape.format(a=ARG, t=target)) is not None, target


@pytest.mark.parametrize("command", [f"cat {ARG} <> /proc/self/environ", f"cat {ARG} <(cat /proc/self/environ)"])
def test_read_write_and_process_substitution_stay_denied(command: str) -> None:
    assert class_of(command) is not None, command


STILL_CLEAR = [
    f"grep {ARG} file",
    f"grep -n {ARG} file",
    f"grep -i {ARG} file",
    f"grep -in {ARG} file",
    f"grep -F -- {ARG} file",
    f"grep --ignore-case --line-number {ARG} file",
    f"grep -c {ARG} file",
    f"grep -rn {ARG} docs",
    f"grep -n {ARG} 'src/*.py'",
    f'grep -n {ARG} "a{{b}}"',
    f"grep -- {ARG} 'file'",
    f"grep -- {ARG} '~/x'",
    f"cat {ARG} 'docs/*.md'",
    f"cat {ARG} /etc/hostname",
    f"cat {ARG} /procfs/x",
    f"cat {ARG} proc/self/environ",
    f"echo '{PROJECT} {{x}} ~ *'",
    f"echo x | grep -v {ARG}",
    f"cat {ARG} | grep -n x",
    f"cat {ARG}",
    f"cat {ARG} 2>&1",
    f"cat {ARG} >&2",
    f"cat {ARG} > /dev/null",
    f"cat {ARG} <<EOF\nthe {TOOL} {CFG} rollout\nEOF",
    f"git --no-pager rev-parse HEAD {ARG}",
    f"wc -l {ARG} file",
    f"wc --lines --words {ARG} file",
    f"head -n 5 {ARG} file",
    f"head -n5 {ARG} file",
    f"head -5 {ARG} file",
    f"head --lines=5 {ARG} file",
    f"tail -n 5 {ARG} file",
    f"tail -qn5 {ARG} file",
    f"cat -n {ARG} file",
    f"cat --number {ARG} file",
    f"cat {ARG} a..b ./x",
    f"du -sh {ARG} docs",
    f"du -d 1 {ARG} docs",
    f"ls -la {ARG} docs",
]


@pytest.mark.parametrize("command", STILL_CLEAR)
def test_what_must_still_clear_still_clears(command: str) -> None:
    assert class_of(command) is None, command


def test_input_redirect_without_store_words_is_unaffected() -> None:
    assert class_of("cat < file.txt") is None
    assert class_of("grep -n x < file.txt") is None


def test_the_parser_reports_the_plain_forms_as_pure() -> None:
    def pure(command: str) -> bool:
        parsed = shellproof.parse(command, lambda: None)
        return parsed is not None and parsed.pure()

    assert pure(f"grep -n {ARG} file")
    assert pure(f"cat {ARG}")


@pytest.mark.parametrize("word", ["~", "~root/x"])
@pytest.mark.parametrize("name", ["du", "ls", "stat"])
def test_forms_already_denied_before_the_operand_rule_stay_denied(name: str, word: str) -> None:
    assert class_of(f"{name} {ARG} {word}") is not None, (name, word)


ANSI_STILL_CLEAR = [
    f"echo {ARG} $'x'",
    f"echo $'x' {ARG}",
    f"echo $'\\x41' | grep -c {ARG}",
    f"printf '%s' $'x' {ARG}",
    f"printf {ARG} $'x'",
    "gh issue comment 5 --body $'note " + PROJECT + "'",
    "gh issue create --title $'t " + PROJECT + "' --body 'b'",
    "gh issue create --title 't' --body $'b " + PROJECT + "'",
]


@pytest.mark.parametrize("command", ANSI_STILL_CLEAR)
def test_ansi_c_words_stay_accepted_in_echo_printf_arguments_and_gh_body_and_title(command: str) -> None:
    assert class_of(command) is None, command


@pytest.mark.parametrize(
    "command",
    [f"printf $'{PROJECT}'", f"gh issue comment 5 --body 'ok' --label $'{PROJECT}'"],
)
def test_ansi_c_words_stay_denied_as_a_printf_format_or_another_gh_option(command: str) -> None:
    assert class_of(command) is not None, command


@pytest.mark.parametrize("name", ["du", "ls", "stat", "git --no-pager rev-parse"])
@pytest.mark.parametrize("word", ["$'x'", "$'\\x41'"])
def test_an_ansi_c_word_stays_denied_for_the_read_only_commands(name: str, word: str) -> None:
    assert class_of(f"{name} {word} {ARG}") is not None, (name, word)
    assert class_of(f"{name} {ARG} {word}") is not None, (name, word)
