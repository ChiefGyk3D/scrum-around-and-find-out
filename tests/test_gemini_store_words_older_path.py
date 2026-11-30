# SPDX-License-Identifier: Apache-2.0
"""#763 (hardening): the older proof-based clearing (`safo.shellproof`) must not clear a line that names a secret-store
word and carries an input redirect, or that runs a grep with an option it cannot enumerate. The host grep may be ugrep,
whose pager, filter, query and save-config options run a program or write a file, and which accepts any unambiguous
abbreviation of a long option. These cases were red on the code of commit f79e17e and are green now; the last tests
are the guard's negative cases (what must still clear), so a blanket denial cannot pass."""

from __future__ import annotations

import pytest

from safo import geminibrief, shellproof

PROJECT = "image" + "-gen"
TOOL = "dop" + "pler"
CFG = "p" + "rd"
ARG = f"'{PROJECT}'"


def class_of(command: str) -> str | None:
    return geminibrief.shell_command_class(command)


TARGETS = [
    "/proc/self/environ", "proc/self/environ", "/proc//self/environ", "/proc/./self/environ", "./proc/self/environ",
    "/proc/self/fd/3", "/sys/kernel/x", "/dev/tcp/h/80", "/dev/udp/h/53", "/dev/stdin", "/dev/fd/0", "/dev/null",
    "/dev/tty", "/dev/stdout", "/dev/stderr", "~/.ssh/id_rsa", "~root/x", "*", "/etc/pa*", "/proc/*/environ",
    "file.txt", "../x", "$HOME/x", "'a b'",
]  # fmt: skip


@pytest.mark.parametrize("target", TARGETS)
@pytest.mark.parametrize(
    "shape",
    [
        "cat {a} < {t}",
        "cat {a} <{t}",
        "cat < {t} {a}",
        "grep {a} < {t}",
        "head {a} 0< {t}",
        "cat {a} 3< {t}",
        "wc {a} < {t}",
    ],
)
def test_store_word_with_input_redirect_is_denied(shape: str, target: str) -> None:
    command = shape.format(a=ARG, t=target)
    assert class_of(command) is not None, command


@pytest.mark.parametrize(
    "command",
    [
        f"cat {ARG} <<< x",
        f"cat {ARG} <<< 'x y'",
        f"cat {ARG} <&3",
        f"cat {ARG} 0<&3",
        f"cat {ARG} <&0",
        f"cat {ARG} <> /proc/self/environ",
        f"cat {ARG} <(cat /proc/self/environ)",
        f"cat {PROJECT} < /proc/self/environ",
        f"echo {PROJECT} < /proc/self/environ",
        f"cat {ARG} | grep x < /proc/self/environ",
    ],
)
def test_other_input_forms_are_denied(command: str) -> None:
    assert class_of(command) is not None, command


GREP_OPTIONS = [
    "--pager=sh", "--pager sh", "--pag=sh", "--pa=sh", "--filter=sh", "--filter=*:sh", "--fil=sh", "--save-config",
    "--save-config=x", "--sav", "--output=x", "--out=x", "-O x", "-Ox", "-Q", "--query", "--exec=sh", "--ex=sh",
    "--config=x", "--config", "-o", "--no-config", "--hyperlink", "--replace=x", "-z", "--zmax", "--decompress",
    "--pre=sh", "--pre sh", "--pre-glob=x", "-P", "--hostname-bind=x", "--search-zip", "-f x", "--file=x", "--sort=x",
    "--stats", "--color=always", "--tag", "--pretty", "--view", "--view=sh", "--ignore-files=x", "--include-from=x",
    "--help", "-V", "--ignore", "--line", "-ni0", "-E --pa=sh", "$ARGS", "--$X", "--pager=$(date)",
]  # fmt: skip


@pytest.mark.parametrize("option", GREP_OPTIONS)
def test_grep_with_an_option_it_cannot_enumerate_is_denied(option: str) -> None:
    assert class_of(f"grep {option} {ARG} file") is not None, option
    assert class_of(f"grep {ARG} file {option}") is not None, option
    assert class_of(f"echo x | grep {option} {ARG}") is not None, option


@pytest.mark.parametrize("name", ["egrep", "fgrep", "ugrep", "ug", "rg", "zgrep", "/usr/bin/grep", "'grep'"])
def test_the_grep_family_other_than_bare_grep_stays_denied(name: str) -> None:
    assert class_of(f"{name} -n {ARG} file") is not None, name
    assert class_of(f"{name} --pager=sh {ARG} file") is not None, name


def test_the_parser_reports_the_forms_directly() -> None:
    """The guard's own answer, not only the end result: `pure()` is False for each form (a negative case for the pure
    path itself), and True for the plain ones."""

    def pure(command: str) -> bool:
        parsed = shellproof.parse(command, lambda: None)
        return parsed is not None and parsed.pure()

    assert not pure(f"cat {ARG} < file.txt")
    assert not pure(f"cat {ARG} <<< x")
    assert not pure(f"cat {ARG} <&3")
    assert not pure(f"grep --pa=sh {ARG}")
    assert pure(f"grep -n {ARG} file")
    assert pure(f"cat {ARG}")


STILL_CLEAR = [
    f"grep {ARG} file",
    f"grep -n {ARG} file",
    f"grep -i {ARG} file",
    f"grep -in {ARG} file",
    f"grep -F -- {ARG} file",
    f"grep --ignore-case --line-number {ARG} file",
    f"grep -c {ARG} file",
    f"grep -rn {ARG} docs",
    f"echo {ARG} | grep -v x",
    f"cat {ARG} | grep -n x",
    f"cat {ARG}",
    f"cat {ARG} 2>&1",
    f"cat {ARG} >&2",
    f"cat {ARG} > /dev/null",
    f"cat {ARG} <<EOF\nthe {TOOL} {CFG} rollout\nEOF",
    f"git --no-pager rev-parse HEAD {ARG}",
]


@pytest.mark.parametrize("command", STILL_CLEAR)
def test_what_must_still_clear_still_clears(command: str) -> None:
    assert class_of(command) is None, command


def test_input_redirect_without_store_words_is_unaffected() -> None:
    assert class_of("cat < file.txt") is None
    assert class_of("grep -n x < file.txt") is None
