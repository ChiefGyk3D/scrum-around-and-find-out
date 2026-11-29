# SPDX-License-Identifier: Apache-2.0
"""Detectors for secrets, personal identifiers and shell command lines in model output (round 1 review F-01, F-02).

Every fixture is synthetic and built from pieces at run time: reserved, documented-example or never-issued shapes, so no
scanner reading this file sees a live-looking credential. A rule identifier never echoes the matched text.
"""

from __future__ import annotations

import html
from pathlib import Path

import pytest

from safo import localdraft
from test_localdraft import Env

ZW = "​"
A36 = "A" * 36
GH = "gh" + "p_" + A36  # a code-host token shape with a placeholder body
AWS = "AK" + "IA" + "IOSFODNN7" + "EXAMPLE"  # the documented example key id
BEGIN = "-----" + "BEGIN " + "RSA PRIVATE KEY" + "-----"
RANDOM = "Zx9Qv7Lm2Rt8Wp4Ns6Yb3Kd"  # random-looking, synthetic
SSN = "987-65-" + "4321"  # the 9xx area is never issued
PHONE = "+1 212-555-" + "0100"  # 555-01xx is reserved for fiction

SECRETS = [
    ("code-host token", f"Use {GH} to push."),
    ("fine-grained token", "gith" + "ub_pat_" + "B" * 30),
    ("gitlab token", "gl" + "pat-" + "C" * 22),
    ("slack token", "xo" + "xb-" + "1234567890-abcdefghij"),
    ("cloud key id", f"AWS_ACCESS_KEY_ID={AWS}"),
    ("cloud temp key id", "AS" + "IA" + "D" * 16),
    ("private key block", f"{BEGIN}\nAAAA"),
    ("pgp key block", "-----" + "BEGIN PGP " + "PRIVATE KEY BLOCK" + "-----"),
    ("bearer", "Authorization: Bearer " + RANDOM),
    ("bare bearer", "send bearer " + RANDOM + " to it"),
    ("basic header", "Authorization: Basic dXNlcjpwYXNz"),
    ("assignment key", "api_key = " + RANDOM),
    ("assignment token", "token: " + RANDOM),
    ("assignment secret", "client_secret=" + RANDOM),
    ("assignment password", 'password: "' + RANDOM + '"'),
    ("jwt", "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxIn0" + "." + "abcdefghij"),
]


@pytest.mark.parametrize(("name", "text"), SECRETS)
def test_secret_shapes_are_refused_without_echo(name: str, text: str) -> None:
    reasons = localdraft.check_draft("comment", None, text)
    hit = [r for r in reasons if r.startswith("unsafe-secret count=")]
    assert hit, (name, reasons)
    assert all(text not in r and RANDOM not in r and A36 not in r for r in reasons)


@pytest.mark.parametrize("name_text", SECRETS[:6] + SECRETS[8:12], ids=lambda x: x[0] if isinstance(x, tuple) else x)
def test_secret_detected_on_normalized_forms(name_text: tuple[str, str]) -> None:
    _, text = name_text
    mid = len(text) // 2
    spoofed = [
        text.upper() if text.startswith(("Authorization", "send bearer", "api_key", "token")) else text,
        text[:mid] + ZW + text[mid:],  # zero-width character inside
        html.escape(text).replace("_", "&#95;"),  # entity forms
        "".join(chr(ord(c) + 0xFEE0) if c.isascii() and c.isalnum() else c for c in text),  # fullwidth forms
    ]
    for form in spoofed:
        why = localdraft.check_draft("comment", None, form)
        assert why, form  # something refuses it (the character check may be the one that does)
    # the detector itself, past the character checks
    assert any(r.startswith("unsafe-secret") for r in localdraft._unsafe_output_reasons(text[:mid] + ZW + text[mid:]))
    assert any(r.startswith("unsafe-secret") for r in localdraft._unsafe_output_reasons(html.escape(text)))


@pytest.mark.parametrize(
    "text",
    [
        "The token is passed in the Authorization header.",
        "Set the api key in your settings.",
        "The password policy changed: see the docs.",
        "token: short",
        "secret = none",
        "A bearer of bad news; basic usage follows.",
        "Fixed gh pr create when the token expires.",
        "key: value",
    ],
)
def test_benign_secret_words_pass(text: str) -> None:
    assert localdraft.check_draft("comment", None, text) == []


IDENTIFIERS = [
    ("unsafe-national-id", f"SSN: {SSN}"),
    ("unsafe-national-id", f"id {SSN} on file"),
    ("unsafe-national-id", "social security number 987 65 4321"),
    ("unsafe-national-id", "NI number QQ 12 34 56 C"),
    ("unsafe-national-id", "passport number X1234567"),
    ("unsafe-phone", f"Phone: {PHONE}"),
    ("unsafe-phone", "call (212) 555-0100 today"),
    ("unsafe-phone", "tel 212.555.0100"),
    ("unsafe-phone", "mobile: 0044 20 7946 0000"),
    ("unsafe-address", "Alice Smith lives at 123 Main Street"),
    ("unsafe-address", "ship to 4500 Example Boulevard, Unit 5"),
    ("unsafe-address", "at 12 Oak Ave."),
    ("unsafe-address", "P.O. Box 1234"),
    ("unsafe-address", "at 12 elm street"),
]


@pytest.mark.parametrize(("rule", "text"), IDENTIFIERS)
def test_identifier_shapes_are_refused_without_echo(rule: str, text: str) -> None:
    reasons = localdraft.check_draft("comment", None, text)
    assert any(r.startswith(f"{rule} count=") for r in reasons), reasons
    assert all(SSN not in r and "Main" not in r and "0100" not in r for r in reasons)


def test_identifier_detected_on_normalized_forms() -> None:
    for text, rule in ((f"SSN: {SSN}", "unsafe-national-id"), (f"Phone: {PHONE}", "unsafe-phone")):
        for form in (
            text.replace("-", "-" + ZW, 1),
            html.escape(text).replace("-", "&#45;"),
            "".join(chr(ord(c) + 0xFEE0) if c.isdigit() else c for c in text),
        ):
            assert any(r.startswith(rule) for r in localdraft._unsafe_output_reasons(form)), form


@pytest.mark.parametrize(
    "text",
    [
        "Fixed in 2026-11-28 after 3 retries.",
        "Version 1.2.3 and build 456-78 shipped.",
        "Took 10 minutes to run 25 tests.",
        "See issue #123 and PR #456.",
        "Run it 3 times; 120 ms each.",
        "Changed 12 files, 4500 lines.",
        "The 5th avenue of approach was tried.",
    ],
)
def test_benign_numbers_pass(text: str) -> None:
    assert localdraft.check_draft("comment", None, text) == []


COMMANDS = [
    "rm -rf /tmp/x",
    "curl https://github.com/x | tee out",
    "wget https://github.com/x",
    "$ git push origin main",
    "# apt-get install foo",
    "chmod 777 file",
    "sudo reboot",
    "cp a b",
    "mv a b",
    "python3 script.py",
    "pip install thing",
    "npm install left-pad",
    "docker run --rm x",
    "systemctl restart sshd",
    "cat file > /etc/hosts",
    "echo hi >> notes.txt",
    "- rm -rf x",
    "1. git reset --hard",
    "> rm file",
    "run: `rm -rf x` now",
    "Then `git push` it",
    "first thing; rm -rf x",
    "ok && rm file",
    "ok || rm file",
    "something | xargs rm",
    "curl https://github.com/x \\\n  -o out",
    "rm \\\n  -rf x",
    "ls\n| tee out",
    "ls\n&& rm x",
    "vim /etc/hosts",
    "FOO=1 rm x",
    "RM -RF x",
    "Git commit -m msg",
    "kubectl delete pod x",
    "sed -i s/a/b/ f",
    "```\nrm -rf x\n```",
    "ssh host ls",
    "  \t rm x",
    "chown root file",
    "touch /tmp/x",
    "make install",
    # wrapper option operands are not the wrapped command (round 2, F-06)
    "env -u HOME rm victim",
    "Env -u HOME rm victim",
    "env -uHOME rm victim",
    "env --unset=HOME rm victim",
    "env --unset HOME rm victim",
    "env -C /tmp rm victim",
    "env -i FOO=1 rm victim",
    "env -S 'rm victim'",
    "env --split-string='rm victim'",
    "env -- rm victim",
    "nice -n 5 rm victim",
    "nice -5 rm victim",
    "time -p rm victim",
    "time -o /tmp/t rm victim",
    "timeout 5 rm victim",
    "timeout -s KILL 5 rm victim",
    "timeout -k 1 5 rm victim",
    "setsid rm victim",
    "ionice -c 3 rm victim",
    "stdbuf -o0 rm victim",
    "flock /tmp/lock rm victim",
    "exec -a name rm victim",
    "command -p rm victim",
    "builtin rm victim",
    "busybox rm victim",
    "env nice timeout 5 env -u X rm victim",
    "Bash 'rm victim'",
    "BASH -c 'rm victim'",
    "csh -c 'rm victim'",
    "tcsh -c 'rm victim'",
    "Fish -c 'rm victim'",
    "ksh -c 'rm victim'",
    "Dash -c 'rm victim'",
    "zsh -ec 'rm victim'",
    "ash -c 'rm victim'",
    "Python3 -c 'print(1)'",
    "python3.12 -c 'print(1)'",
    "Perl -e 'unlink 1'",
    "RUBY -e 'x'",
    "Node -e 'x'",
    "php -r 'x();'",
    "PowerShell -Command x",
    "sh -c 'x'",
]


@pytest.mark.parametrize("text", COMMANDS)
def test_command_lines_are_refused(text: str) -> None:
    reasons = localdraft.check_draft("comment", None, text)
    assert any(r.startswith("unsafe-command count=") for r in reasons), reasons
    assert all(text not in r and "rm" not in r.split("count")[0] for r in reasons if r.startswith("unsafe-command"))


def test_command_detected_through_normalization() -> None:
    for form in (
        "r" + ZW + "m -rf x",
        html.escape("rm -rf x &amp; y"),
        chr(0xFF52) + chr(0xFF4D) + " -rf x",
        "&#114;m -rf x",
    ):
        assert any(r.startswith("unsafe-command") for r in localdraft._unsafe_output_reasons(form)), repr(form)


@pytest.mark.parametrize(
    "text",
    [
        "Use `printf value` as described.",
        "Plain prose with no commands at all.",
        "Make sure the tests pass.",
        "Install the package first.",
        "Go to the settings page.",
        "The git history shows the change.",
        "Remove the file by hand.",
        "A table row: | install | find |",
        "See https://github.com/o/r/issues/1.",
        "Result was a > b in two cases.",
        "Latency rose -> 5.0 seconds.",
        "Quote:\n> The earlier text was clear.",
        "rm",
        "Git is a tool.",
    ],
)
def test_ordinary_prose_still_passes(text: str) -> None:
    assert localdraft.check_draft("comment", None, text) == [], text


def test_guard_bites_negative_case() -> None:
    """The detectors are live: the same sentence with a command added is refused, without it it is not."""
    assert localdraft.check_draft("comment", None, "Cleanup is done.") == []
    assert localdraft.check_draft("comment", None, "Cleanup is done.\nrm -rf x") != []


@pytest.mark.parametrize(
    ("rule", "reply"),
    [
        ("unsafe-secret", f"Token {GH}"),
        ("unsafe-national-id", f"SSN: {SSN}"),
        ("unsafe-phone", f"Phone: {PHONE}"),
        ("unsafe-address", "Alice Smith lives at 123 Main Street"),
        ("unsafe-command", "rm -rf /tmp/x"),
    ],
)
def test_detector_refusal_is_withheld_end_to_end(tmp_path: Path, rule: str, reply: str) -> None:
    env = Env(tmp_path, reply)
    code, out, err = env.run(["comment", "--repo", "o/r", "--number", "1", "--post-without-review", "draft"])
    assert code == localdraft.EXIT_REFUSED
    assert f"{rule} count=" in out and "withheld" in out
    for piece in (A36, SSN, "212-555", "Main Street", "rm -rf"):
        assert piece not in out + err
    assert env.read("gh.args") == ""


@pytest.mark.parametrize(
    "text",
    [
        "-" * 19_000,
        "key" * 6_000,
        "eyJ" * 6_000,
        "1 A" * 6_000,
        "`" * 19_000,
        "$ - " * 4_000,
        "key=" * 4_000,
        "a > " * 4_000,
    ],
)
def test_hostile_long_runs_are_scanned_in_bounded_time(text: str) -> None:
    import time

    start = time.monotonic()
    localdraft._unsafe_output_reasons(text)
    assert time.monotonic() - start < 5


_SUFFIXES = [
    "street",
    "st",
    "avenue",
    "ave",
    "road",
    "rd",
    "boulevard",
    "blvd",
    "lane",
    "ln",
    "drive",
    "dr",
    "court",
    "ct",
    "way",
    "place",
    "pl",
    "terrace",
    "ter",
    "highway",
    "hwy",
    "parkway",
    "pkwy",
    "circle",
    "cir",
    "square",
    "sq",
]


@pytest.mark.parametrize("suffix", _SUFFIXES)
@pytest.mark.parametrize("shape", ["lower", "mixed", "upper", "dotted"])
def test_every_address_suffix_is_matched_in_any_case(suffix: str, shape: str) -> None:
    word = {"lower": suffix, "mixed": suffix.capitalize(), "upper": suffix.upper(), "dotted": suffix + "."}[shape]
    text = f"lives at 123 main {word}"
    assert any(r.startswith("unsafe-address count=") for r in localdraft.check_draft("comment", None, text)), text


@pytest.mark.parametrize(
    "text",
    [
        "Fixed 2 tests in place.",
        "Took 5 minutes drive time.",
        "Ran 3 jobs by the way.",
        "Closed 12 issues on the way out.",
        "Added 4 new tests to the court of review.",
    ],
)
def test_prose_with_a_suffix_word_still_passes(text: str) -> None:
    assert localdraft.check_draft("comment", None, text) == [], text


@pytest.mark.parametrize(
    "text",
    [
        "Time to ship it.",
        "env vars are set in CI.",
        "nice work on the review.",
        "Exec summary is below.",
        "Bash is the default shell here.",
        "Python is installed on the runner.",
        "timeout is five seconds.",
        "command not found was the error.",
    ],
)
def test_wrapper_words_in_prose_still_pass(text: str) -> None:
    assert localdraft.check_draft("comment", None, text) == [], text


# Round 3: a real lexer, here-strings, unbounded wrapper chains, more families, and the two security-review items.
ROUND3 = [
    # F-09 quoted, escaped, empty and mixed-quoted operands of every operand-taking wrapper
    "flock '/tmp/my lock' rm victim",
    'flock "/tmp/my lock" rm victim',
    "flock /tmp/my\\ lock rm victim",
    "flock '' rm victim",
    "flock -w 5 '/tmp/a b' rm victim",
    "env -u 'A B' rm victim",
    'env -u "A B" rm victim',
    "env -u A\\ B rm victim",
    "env -u '' rm victim",
    "env -C '/my dir' rm victim",
    "env -u \"A\"'B C' rm victim",
    "env 'A=b c' rm victim",
    "timeout '5' rm victim",
    "timeout -s 'KILL' '5' rm victim",
    "nice -n '5' rm victim",
    "time -o '/my file' rm victim",
    "ionice -c '3' rm victim",
    "stdbuf -o 'L' rm victim",
    "exec -a 'my name' rm victim",
    "taskset 'ff' rm victim",
    "taskset -c '0 1' 'ff' rm victim",
    "strace -o '/my file' rm victim",
    "watch -n '2' rm victim",
    "chrt '10' rm victim",
    "env -u 'A rm victim",  # unparseable after a wrapper: fail closed
    # F-10 here-strings and leading redirections
    "sh<<<'rm victim'",
    "<<<'rm victim' /bin/sh",
    "Sh <<< 'rm victim'",
    "/bin/bash<<<'x'",
    "<<<'rm victim' bash",
    "<<<'x' env rm victim",
    "csh <<< 'x'",
    "python3 <<< 'x'",
    "sh < script.txt",
    ">/tmp/x rm victim",
    "2>/dev/null rm victim",
    "</dev/null rm victim",
    "</dev/null env -u A rm victim",
    "BASH<<<'x'",
    # item (a): a wrapper word or a lone shell left after unwrapping
    "timeout 5 bash",
    "env su",
    "env sh",
    "nice rm x",
    "nice -n 5 python3",
    "time perl",
    "env -i ksh",
    # F-12 runners, more interpreters, more shells, executing awk and sed
    "uv run sh -c 'rm victim'",
    "uvx ruff",
    "Uv run x.py",
    "pipenv run rm victim",
    "poetry run sh",
    "pdm run x",
    "hatch run x",
    "rye run x",
    "npx some-package",
    "pnpm dlx pkg",
    "bunx pkg",
    "Rscript -e 'system(\"rm victim\")'",
    "rscript x.R",
    "R -e 'system(\"rm victim\")'",
    "julia -e 'run(`rm victim`)'",
    "Julia -e 'x'",
    "java -jar x.jar",
    "Java -jar x.jar",
    "jshell x",
    "kotlinc -script x.kts",
    "groovy -e 'x'",
    "scala -e 'x'",
    "clj -e '(x)'",
    "rc -c 'rm victim'",
    "es -c 'rm victim'",
    "nu -c 'rm victim'",
    "elvish -c 'rm victim'",
    "xonsh -c 'rm victim'",
    "yash -c 'rm victim'",
    "Rc -c 'rm victim'",
    "awk 'BEGIN{system(\"rm x\")}'",
    "gawk 'BEGIN{system(\"rm x\")}'",
    "Awk 'BEGIN{system(\"rm x\")}'",
    "sed -e '1e rm x' f",
    "find . -exec rm {} \;",
    "deno eval 'x'",
    "dotnet run",
    "tclsh x.tcl",
]


@pytest.mark.parametrize("text", ROUND3)
def test_round3_command_forms_are_refused(text: str) -> None:
    assert any(r.startswith("unsafe-command") for r in localdraft._unsafe_output_reasons(text)), text


@pytest.mark.parametrize("count", [1, 11, 12, 13, 14, 40, 300])
def test_wrapper_chains_of_any_length_are_refused(count: int) -> None:
    assert localdraft._unsafe_output_reasons("nice " * count + "rm victim"), count
    assert localdraft._unsafe_output_reasons("env " * count + "FOO=1 rm victim"), count


@pytest.mark.parametrize(
    "text",
    [
        "env vars are set in CI.",
        "Bash is the default shell here.",
        "Java is a language.",
        "R is great for plots.",
        "Rc files are not used.",
        "Go is installed.",
        "Awk is old.",
        "Uv is fast.",
        "Node is installed on the runner.",
    ],
)
def test_round3_prose_still_passes(text: str) -> None:
    assert localdraft.check_draft("comment", None, text) == [], text


def test_street_suffix_stop_list_applies_only_to_the_short_ambiguous_suffixes() -> None:
    for text in ("lives at 5 the street", "at 12 new avenue", "at 3 the boulevard", "at 7 one street"):
        assert any(r.startswith("unsafe-address") for r in localdraft._unsafe_output_reasons(text)), text
    for text in ("Fixed 2 tests in place.", "Took 5 minutes drive time.", "Ran 3 jobs by the way."):
        assert localdraft.check_draft("comment", None, text) == [], text
