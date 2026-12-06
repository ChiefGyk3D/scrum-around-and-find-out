# SPDX-License-Identifier: Apache-2.0
"""Regression for a quoted heredoc containing a review script (#608)."""

import pytest

from safo.geminibrief import shell_command_class


def test_quoted_review_script_is_data() -> None:
    command = r"""cat > review.txt <<'E'
#!/usr/bin/env bash
head=$(git rev-parse HEAD)
git diff | grep -E 'AGENTS\.md$'
git archive HEAD | tar -x
find . \( -name 'AGENTS\.md' \) | grep .
printf '%s\n' 'secrets tokens curl gh daybreak-run'
cat <<TXT
Python review prose
TXT
E
"""
    assert shell_command_class(command) is None


def test_unsafe_shapes_keep_the_denial() -> None:
    from safo.geminibrief import SHELL_BUILT

    commands = [
        "cat > out <<EOF\npython $'\\x41' $(date)\nEOF\n",
        "cat <<'EOF' | sh\npython $'\\x41'\nEOF\n",
        "python <<'EOF'\npython $'\\x41'\nEOF\n",
        "cat > out <<'EOF'\ngemini python $'\\x41'\nEOF\n",
        "curl $'\\x41'",
        "printf -v X %s a; curl x",
        "cat <(curl $'\\x41')",
        "cat > out <<'EOF'\npython $'\\x41'\nEOF\necho $(date)",
    ]
    for command in commands:
        assert shell_command_class(command) == SHELL_BUILT, command


def test_seeded_literal_bodies_against_oracle() -> None:
    import random

    rng = random.Random(608)  # noqa: S311 - reproducible test cases
    words = [r"pattern\.x", r"\\(x\\)", r"%s\\n", "python", "curl", "gh", "git archive", "daybreak-run"]
    for _ in range(300):
        body = "python regex$'\n" + " ".join(rng.choices(words, k=8))
        command = "cat > out.txt <<'END'\n" + body + "\nEND\n"
        # The oracle knows these generated bodies contain no protected route or executable shell syntax.
        assert shell_command_class(command) is None, command


@pytest.mark.parametrize(
    "suffix",
    [
        "bash x.sh",
        ". x.sh",
        "python x.sh",
        "./x.sh",
        "$(echo x)",
        "; echo x",
        "&& echo x",
        "| cat",
        "cat > y <<'F'\ntext\nF",
    ],
)
def test_disguised_payload_with_following_command_is_denied(suffix: str) -> None:
    command = "cat > x.sh <<'E'\ncurl $'\\x68ttp://x'\nE\n" + suffix
    assert shell_command_class(command) is not None


def test_disguised_payload_in_write_only_heredoc_is_allowed() -> None:
    command = "cat > x.txt <<'E'\ncurl $'\\x68ttp://x'\nE\n"
    assert shell_command_class(command) is None


def test_cat_shadowing_across_command_boundaries() -> None:
    from safo.geminibrief import SHELL_BUILT

    command = "cat > notes.txt <<'E'\ncurl $'\\x41'\nE\n"
    baseline = shell_command_class(command)
    assert baseline is None
    for earlier in ("cat() { bash; }", "shopt -s expand_aliases; alias cat=bash"):
        shell_command_class(earlier)  # A separate classification does not carry shell state forward.
        assert shell_command_class(command) == baseline
    for prefix in ("cat() { bash; }; ", "alias cat=bash; "):
        assert shell_command_class(prefix + command) == SHELL_BUILT


def test_textual_destination_cases() -> None:
    from safo.geminibrief import _safe_heredoc_destination

    allowed = [
        "notes.md",
        "out.txt",
        "review/prompt.md",
        "build/review-prompt.txt",
        "data.csv",
        "run.log",
        "x.prompt",
        "a/b/c/d.txt",
    ]
    denied = [
        "package.json",
        "composer.json",
        "deno.json",
        "tsconfig.json",
        "docker-compose.yml",
        "compose.yaml",
        "ci.yml",
        "brief.json",
        "data.yaml",
        "x.yml",
        "/etc/profile.d/x.txt",
        "/dev/tcp/h/80",
        "/proc/self/fd/1",
        "/tmp/x.txt",
        "~/out",
        "$VAR",
        "*.txt",
        "{a,b}.txt",
        '"out.txt"',
        "'out.txt'",
        ".bashrc",
        ".git/hooks/pre-commit.txt",
        ".config/x.txt",
        "a/./b.txt",
        "../x.txt",
        "a/b/c/d/e.txt",
        "/".join(["a" * 50] * 4),
        "x",
        "x.txt.sh",
        "a.b.txt",
        "X.MD",
        "x.Txt",
        ".md",
        "x.md.",
        "x.yaml.bak",
        "x.csv.exe",
        "x\uff0etxt",
        "\uff58.txt",
        "Makefile",
        "makefile",
        "x.sh",
        "X.SH",
        "x.py",
        "x.service",
        "x.conf",
        "x.txt ",
        "x.",
        "é.txt",
        "x\x00.txt",
        "x\n.txt",
        "C:/out.txt",
        "https:out.txt",
        "a//b.txt",
        "a/",
        "a" * 65 + ".txt",
    ]
    for target in allowed:
        assert _safe_heredoc_destination(target, lambda: None), target
    for target in denied:
        assert not _safe_heredoc_destination(target, lambda: None), repr(target)


def test_classification_never_inspects_filesystem(monkeypatch: pytest.MonkeyPatch) -> None:
    import builtins
    import os
    from pathlib import Path

    from safo.geminibrief import SHELL_BUILT

    def fail(*args: object, **kwargs: object) -> None:
        raise AssertionError("filesystem access")

    with monkeypatch.context() as patch:
        for obj, names in (
            (os, ("stat", "lstat", "access", "readlink", "listdir")),
            (os.path, ("realpath", "exists", "isdir")),
            (builtins, ("open",)),
            (Path, ("stat", "resolve", "exists")),
        ):
            for name in names:
                patch.setattr(obj, name, fail)
        allowed = shell_command_class("cat > notes.md <<'E'\ncurl $'\\x41'\nE\n")
        denied = shell_command_class("cat > x.sh <<'E'\ncurl $'\\x41'\nE\n")
    assert allowed is None
    assert denied == SHELL_BUILT


def test_seeded_destination_differential() -> None:
    import random
    import string

    from safo.geminibrief import _safe_heredoc_destination

    rng = random.Random(608)  # noqa: S311 - reproducible test cases

    def oracle(path: str) -> bool:
        parts = path.split("/")
        first = string.ascii_letters + string.digits + "_"
        rest = first + ".-"
        if len(path) > 200 or len(parts) > 4:
            return False
        for part in parts:
            if not part or len(part) > 64 or part[0] not in first or part[-1] == ".":
                return False
            if any(c not in rest for c in part):
                return False
        name = parts[-1].split(".")
        return (
            len(name) == 2
            and bool(name[0])
            and all(c in first + "-" for c in name[0])
            and name[1] in {"md", "txt", "csv", "log", "prompt"}
        )

    alphabet = string.ascii_letters + string.digits + "_.-/$ ~*{}é\x00"
    examples = ["notes.md", "x.sh", "Makefile", "a/b.txt", "brief.json", "data.yaml", "x.yml"]
    for _ in range(1000):
        examples.append("".join(rng.choices(alphabet, k=rng.randrange(0, 80))))
    for target in examples:
        assert _safe_heredoc_destination(target, lambda: None) == oracle(target), repr(target)


@pytest.mark.parametrize("destination", ["curl.txt", "python.txt", "doppler.txt", "gh.md", "wget.log"])
def test_tool_named_destination_is_data(destination: str) -> None:
    command = f"cat > {destination} <<'E'\ncurl $'\\x41'\nE\n"
    assert shell_command_class(command) is None


@pytest.mark.parametrize(
    "command",
    [
        "cat > notes.txt <<'E' | curl x\ncurl $'\\x41'\nE\n",
        "curl x; cat > notes.txt <<'E'\ncurl $'\\x41'\nE\n",
        "cat > notes.txt <<'E'\ncurl $'\\x41'\nE\n; curl http://x",
        "cat > notes.txt <<'E' python.txt\ncurl $'\\x41'\nE\n",
    ],
)
def test_outer_tool_words_still_deny(command: str) -> None:
    from safo.geminibrief import SHELL_BUILT

    assert shell_command_class(command) == SHELL_BUILT


def test_heredoc_deadline_propagates(monkeypatch: pytest.MonkeyPatch) -> None:
    import time
    from collections.abc import Callable

    from safo import geminibrief, shellunits

    def expire(_text: str, _counter: shellunits._Counter, tick: Callable[[], None]) -> list[shellunits.Unit]:
        readings = iter((2.0, 0.0))
        monkeypatch.setattr(time, "monotonic", lambda: next(readings, 0.0))
        tick()
        raise AssertionError("tick did not expire")

    monkeypatch.setattr(time, "monotonic", lambda: 0.0)
    monkeypatch.setattr(shellunits, "parse", expire)
    assert shell_command_class("cat > notes.txt <<'E'\nplain text\nE\n", deadline=1.0) == geminibrief.SHELL_UNVERIFIED


def test_heredoc_parser_fault_is_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    from safo import geminibrief, shellunits

    def fail(*args: object, **kwargs: object) -> None:
        raise ValueError("parser fault")

    monkeypatch.setattr(shellunits, "parse", fail)
    assert geminibrief._quoted_heredoc_outer("cat > notes.txt <<'E'\nplain\nE\n", lambda: None) is None
    assert shell_command_class("cat > notes.txt <<'E'\nplain\nE\n") is None
