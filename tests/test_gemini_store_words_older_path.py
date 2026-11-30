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
    "/proc/self/fd/3", "/sys/kernel/x", "/dev/stdin", "/dev/null", "/dev/stdout", "/dev/stderr",
    "~/.ssh/id_rsa", "~root/x", "*", "/etc/pa*", "/proc/*/environ",
    "file.txt", "../x",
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


# Round 2 (#763): an unquoted word with a brace, a glob character or a tilde is rewritten by the shell at run time and
# can become an option (brace expansion even after `--`), so none of them is proven, for any command in the proof path.
EXPANDING = [
    "--pa{ger=sh,}", "{--pager=sh,x}", "--pager={sh,}", "-{O,}sh", "--pag[e]r=sh", "--pa?ger=sh", "--p*", "-O*", "*",
    "?", "[-]*", "~", "~/x", "~root", "x/{a,b}", "a*"
]  # fmt: skip
FAMILY = ["grep"]  # the other names were denied before the fix: pins file


@pytest.mark.parametrize("name", FAMILY)
@pytest.mark.parametrize("word", EXPANDING)
def test_grep_family_with_an_expanding_operand_is_denied(name: str, word: str) -> None:
    for command in (
        f"{name} {ARG} {word}",
        f"{name} {word} {ARG}",
        f"{name} -- {word} {ARG}",
        f"{name} {ARG} -- {word}",
        f"echo x | {name} -n {ARG} {word}",
    ):
        assert class_of(command) is not None, command


# `cat ~/x` is a plain file read that the audited read-only path clears, so it is left out here
@pytest.mark.parametrize("word", [w for w in EXPANDING if w != "~/x"])
@pytest.mark.parametrize("name", ["cat", "head", "tail", "wc", "echo", "printf"])
def test_every_proven_command_refuses_an_expanding_word_beside_a_store_word(name: str, word: str) -> None:
    assert class_of(f"{name} {ARG} {word}") is not None, word


def test_the_parser_flags_unquoted_expansion_characters_only() -> None:
    def words(command: str) -> list[shellproof.Word]:
        parsed = shellproof.parse(command, lambda: None)
        assert parsed is not None
        return parsed.cmds[0].words

    assert [w.globby for w in words("grep a{b,c} '*' x*")] == [False, True, False, True]
    assert [w.globby for w in words("ls ~ '~' \"~\" a\\*")] == [False, True, False, False, False]


def test_the_grep_check_itself_reads_every_word_even_after_a_double_dash() -> None:
    """`_command_ok` also refuses expanding words, so the end-to-end cases cannot tell the two checks apart: this one
    calls the grep check alone."""

    def word(value: str | None, globby: bool = False, expands: bool = False) -> shellproof.Word:
        return shellproof.Word(value, True, False, expands, globby)

    ok = shellproof._grep_args_ok
    assert ok([word("-n"), word("x"), word("--"), word("-O")])
    assert not ok([word("x"), word("{-O,}", globby=True)])
    assert not ok([word("--"), word("{-O,}", globby=True)])
    assert not ok([word("--"), word(None, expands=True)])
    assert not ok([word("--"), word("x"), word("*", globby=True)])
