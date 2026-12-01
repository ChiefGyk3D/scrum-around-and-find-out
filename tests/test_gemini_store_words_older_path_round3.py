# SPDX-License-Identifier: Apache-2.0
"""#763 (hardening), review round 1 of PR 772: an absolute operand under /proc, /sys or /dev, a dollar-quote word, and
an environment assignment before grep. The cases that were red on the code of commit f79e17e are in the test
functions named `*_is_denied` and `*_not_proven`; the assignment-prefix cases were already denied before the fix and
are pins (see `tests/test_gemini_store_words_older_path_pins.py`)."""

from __future__ import annotations

import pytest

from safo import geminibrief, shellproof

PROJECT = "image" + "-gen"
ARG = f"'{PROJECT}'"


def class_of(command: str) -> str | None:
    return geminibrief.shell_command_class(command)


SPECIAL_OPERANDS = [
    "/proc/self/environ", "//proc//self/environ", "/proc/./self/environ", "/x/../proc/self/environ", "/proc",
    "/proc/", "/sys/kernel/x", "/dev/null", "/dev/tcp/h/80", "/dev/fd/0",
    "'/proc/self/environ'", '"/proc/self/environ"',
]  # fmt: skip


@pytest.mark.parametrize("operand", SPECIAL_OPERANDS)
@pytest.mark.parametrize("name", ["cat", "head", "tail", "wc", "grep -n", "ls", "stat"])
def test_absolute_special_root_operand_beside_a_store_word_is_denied(name: str, operand: str) -> None:
    assert class_of(f"{name} {ARG} {operand}") is not None, (name, operand)
    assert class_of(f"{name} {operand} {ARG}") is not None, (name, operand)


@pytest.mark.parametrize(
    "value", ["/procfs/x", "/etc/hostname", "proc/self/environ", "./proc/x", "/", "", None, "/a/proc"]
)
def test_special_root_path_is_false_for(value: str | None) -> None:
    assert not shellproof.special_root_path(value)


@pytest.mark.parametrize("value", ["/proc", "/proc/self/environ", "//proc//x", "/a/../sys/x", "/dev/null", "/dev"])
def test_special_root_path_is_true_for(value: str) -> None:
    assert shellproof.special_root_path(value)


@pytest.mark.parametrize("form", ['$"PATTERN"', '$"{pager,}"', '$"--pager=sh"', '$""'])
@pytest.mark.parametrize("name", ["grep", "cat", "head", "wc"])
def test_locale_quote_words_are_not_proven(name: str, form: str) -> None:
    assert class_of(f"{name} {form} {ARG} file") is not None, form
    assert class_of(f"{name} {ARG} {form}") is not None, form


@pytest.mark.parametrize("form", ["$'x'", "$'\\x2dO'", "$'--pager=sh'", "$'\\055O'"])
def test_ansi_c_quote_words_are_not_proven_for_grep(form: str) -> None:
    assert class_of(f"grep {form} {ARG} file") is not None, form
    assert class_of(f"grep {ARG} file {form}") is not None, form


def test_dollar_quote_flag_is_set_by_the_lexer() -> None:
    def flags(command: str) -> list[bool]:
        parsed = shellproof.parse(command, lambda: None)
        assert parsed is not None
        return [w.globby for w in parsed.cmds[0].words]

    assert flags('cat $"x" y') == [False, True, False]
    assert flags("cat \"$\" 'x$' y") == [False, False, False, False]
