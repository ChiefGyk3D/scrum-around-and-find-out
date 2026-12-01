# SPDX-License-Identifier: Apache-2.0
"""#763 (hardening), automated review of the operand rule: a dot-dot segment, an option-attached path, a file-taking
option of wc, du, head, tail or cat, and a leading tilde. One operand rule, `safo.shellproof.operands_ok`, serves both
clearing paths (the proof in `safo.shellproof` and the audited read-only path in `safo.shellunits`), and each case is
tested through both entry points. Every test here was red on the code of commit 73f7367; the controls that were
already green are in `tests/test_gemini_store_words_older_path_pins.py`."""

from __future__ import annotations

import pytest

from safo import geminibrief, shellproof, shellunits

PROJECT = "image" + "-gen"
ARG = f"'{PROJECT}'"


def class_of(command: str) -> str | None:
    return geminibrief.shell_command_class(command)


def read_only_path(command: str) -> bool:
    """The audited read-only path alone (shellunits), as the caller uses it."""
    return shellunits.all_data(command, lambda: None)


def proof_path(command: str) -> bool:
    """The proof path alone (shellproof)."""
    parsed = shellproof.parse(command, lambda: None)
    return parsed is not None and parsed.pure()


DOT_DOT = [
    "../../../../proc/self/environ", "../x", "a/../b", "..", "/a/../b", "x/..", "../../dev/tcp/h/80", "./../x",
]  # fmt: skip
OPTION_ATTACHED = [
    "--files0-from=/proc/self/environ", "--files0-from=file", "--files0-from=../x", "--foo=/dev/null", "--pid=1",
    "--exclude-from=x", "--max-depth=/proc/x", "--lines=/proc/x", "-X=/dev/null",
]  # fmt: skip
FILE_OPTIONS = [
    ("wc", "--files0-from=file"), ("wc", "--files0-from file"), ("wc", "--total=always"), ("du", "-X file"),
    ("du", "--exclude-from=file"), ("du", "--files0-from=file"), ("tail", "--pid=1"), ("tail", "-f"), ("tail", "-F"),
    ("head", "--foo=bar"), ("cat", "--foo=bar"), ("head", "-n x"), ("head", "-n"), ("tail", "-nx"), ("du", "-d x"),
    ("head", "--lines=x"), ("wc", "--lines=5"),
]  # fmt: skip


@pytest.mark.parametrize("word", DOT_DOT)
@pytest.mark.parametrize("name", ["cat", "head", "tail", "wc", "grep -n", "du", "ls", "stat"])
def test_a_dot_dot_operand_beside_a_store_word_is_denied(name: str, word: str) -> None:
    assert class_of(f"{name} {ARG} {word}") is not None, (name, word)
    assert class_of(f"{name} {word} {ARG}") is not None, (name, word)


@pytest.mark.parametrize("word", ["../../../../proc/self/environ", "a/../b"])
@pytest.mark.parametrize("name", ["cat", "head", "wc", "grep -n"])
def test_a_dot_dot_operand_is_refused_by_the_proof_path(name: str, word: str) -> None:
    assert not proof_path(f"{name} {ARG} {word}")


@pytest.mark.parametrize("word", ["../../../../proc/self/environ", "a/../b", "~/x"])
@pytest.mark.parametrize("name", ["cat", "head", "wc", "du", "ls"])
def test_the_read_only_path_refuses_dot_dot_and_tilde_operands(name: str, word: str) -> None:
    assert not read_only_path(f"{name} {ARG} {word}")


@pytest.mark.parametrize("word", OPTION_ATTACHED)
@pytest.mark.parametrize("name", ["cat", "head", "tail", "wc", "du"])
def test_an_option_attached_operand_beside_a_store_word_is_denied(name: str, word: str) -> None:
    assert class_of(f"{name} {word} {ARG}") is not None, (name, word)
    assert class_of(f"{name} {ARG} {word}") is not None, (name, word)


@pytest.mark.parametrize(("name", "option"), FILE_OPTIONS)
def test_a_file_taking_option_outside_the_short_list_is_denied(name: str, option: str) -> None:
    assert class_of(f"{name} {option} {ARG} file") is not None, (name, option)
    assert not proof_path(f"{name} {option} {ARG} file"), (name, option)


@pytest.mark.parametrize("word", ["~/x", "~/../proc/self/environ"])
@pytest.mark.parametrize("name", ["cat", "head", "tail", "wc", "du", "ls", "stat"])
def test_a_leading_tilde_beside_a_store_word_is_denied(name: str, word: str) -> None:
    assert class_of(f"{name} {ARG} {word}") is not None, (name, word)


def test_both_paths_share_one_operand_rule() -> None:
    """The same inputs, asked of the shared function and of both paths, give the same refusal."""
    cases = [
        ("cat", ["a/../b"], [False]),
        ("cat", ["~/x"], [True]),
        ("wc", ["--files0-from=file"], [False]),
        ("cat", ["--foo=/proc/x"], [False]),
        ("head", ["-n", "5", "f"], [False, False, False]),
    ]
    assert [shellproof.operands_ok(c, list(v), t) for c, v, t in cases] == [False, False, False, False, True]
    assert not read_only_path(f"cat {ARG} a/../b")
    assert not proof_path(f"cat {ARG} a/../b")
    assert read_only_path(f"head -n 5 {ARG} f")
    assert proof_path(f"head -n 5 {ARG} f")


@pytest.mark.parametrize("word", ["--hide=/proc/x", "--ignore=/dev/null", "--hide=../x"])
def test_an_option_attached_special_or_dot_dot_value_is_denied_for_ls(word: str) -> None:
    assert class_of(f"ls {word} {ARG}") is not None, word


@pytest.mark.parametrize("word", ["~", "~root/x"])
@pytest.mark.parametrize("name", ["cat", "head", "tail", "wc", "grep -n"])
def test_a_bare_or_user_tilde_operand_beside_a_store_word_is_denied(name: str, word: str) -> None:
    """The old code cleared these for the commands of the proof path; the read-only commands (du, ls, stat) already
    denied them and are pinned in the pins file."""
    assert class_of(f"{name} {ARG} {word}") is not None, (name, word)


@pytest.mark.parametrize("name", ["cat", "head", "tail", "wc", "grep -n"])
@pytest.mark.parametrize("word", ["$'x'", "$'\\x41'"])
def test_an_ansi_c_word_beside_a_store_word_is_denied_for_the_file_commands(name: str, word: str) -> None:
    """ANSI-C words keep their value unknown; these commands are cleared only for operands known at parse time."""
    assert class_of(f"{name} {word} {ARG}") is not None, (name, word)
    assert class_of(f"{name} {ARG} {word}") is not None, (name, word)
