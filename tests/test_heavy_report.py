# SPDX-License-Identifier: Apache-2.0
"""The summary, probe parsing and compact pytest arguments of `safo-suite` (issue #719), on synthetic logs."""

from __future__ import annotations

from pathlib import Path

import pytest

from safo import heavy_report as hr

SSH = "FileNotFoundError: [Errno 2] No such file or directory: 'ssh-keygen'"


def synthetic(errors: int = 300) -> list[str]:
    lines = ["....F.E" * 10]
    lines += [f"ERROR tests/test_{i}.py::test_case_{i} - {SSH}" for i in range(errors)]
    lines += [
        "FAILED tests/test_x.py::test_a - AssertionError: assert 1 == 2",
        "FAILED tests/test_x.py::test_b - AssertionError: assert 7 == 9",
        "FAILED tests/test_y.py::test_c - KeyError: '/tmp/pytest-12/home3/x'",
        "FAILED tests/test_y.py::test_d - KeyError: '/tmp/pytest-99/home8/y'",
        "ERROR tests/test_z.py::test_e",
        "!!!!!!!!!!!!!!!!!!!! stopping after 500 failures !!!!!!!!!!!!!!!!!!!!",
        f"4 failed, 12 passed, {errors + 1} errors in 41.50s",
    ]
    return lines


def test_the_log_is_grouped_by_message_with_counts() -> None:
    s = hr.summarize_lines(synthetic())
    assert (s.failed(), s.errored()) == (4, 301)
    top = s.causes.most_common()
    assert top[0] == (hr.normalize(SSH), 300)
    assert dict(top)["AssertionError: assert N == N"] == 2  # numbers differ, same cause
    assert dict(top)["KeyError: '<path>'"] == 2  # temp paths differ, same cause
    assert dict(top)["(no message)"] == 1
    report = "\n".join(s.report())
    assert "summary: 4 failed, 12 passed, 301 errors in 41.50s" in report
    assert "failed=4 errored=301" in report and "300 x FileNotFoundError" in report
    assert "stopped early: pytest stopped after 500 failures" in report


def test_a_log_file_is_summarized_line_by_line(tmp_path: Path) -> None:
    log = tmp_path / "big.log"
    log.write_text("\n".join(synthetic(5000)) + "\n")
    s = hr.summarize_log(log)
    assert s.lines > 5000 and s.errored() == 5001 and s.causes.most_common(1)[0][1] == 5000


def test_counts_fall_back_to_the_listed_lines_when_the_run_was_cut_off() -> None:
    s = hr.summarize_lines(["FAILED a::b - ValueError: x", "ERROR a::c - ValueError: x", "output cut"])
    assert (s.failed(), s.errored()) == (1, 1)
    assert "no pytest result line was seen" in s.report()[0]


@pytest.mark.parametrize(
    "line,failed,errored",
    [
        ("=== 3 failed, 10 passed, 1 warning in 5.00s ===", 3, 0),
        ("2 errors in 0.10s", 0, 2),
        ("1 failed, 2 passed, 1 error in 1.00s (0:00:01)", 1, 1),
    ],
)
def test_result_line_shapes(line: str, failed: int, errored: int) -> None:
    s = hr.summarize_lines([line])
    assert (s.failed(), s.errored()) == (failed, errored) and s.seen()


def test_output_that_is_not_pytest_has_no_summary_and_causes_stay_bounded() -> None:
    assert hr.summarize_lines(["building", "done in 3s", "ERRORS found in the text"]).report() == []
    s = hr.Summary()
    for i in range(hr.MAX_CAUSES + 50):
        name = f"{chr(97 + i % 26)}{chr(97 + (i // 26) % 26)}{chr(97 + i // 676)}"
        s.feed(f"FAILED t::x - Error{name}: m")
    assert len(s.causes) <= hr.MAX_CAUSES and s.failed() == hr.MAX_CAUSES + 50 and s.other > 0


def test_probe_parsing_ignores_everything_but_probe_lines() -> None:
    lines = [
        "safo-probe ok git",
        "safo-probe missing ssh-keygen",
        "noise",
        "safo-probe missing ../x y",
        "safo-probe ok  git",
    ]
    assert hr.parse_probe(lines) == ({"git"}, {"ssh-keygen"})
    cmd = hr.probe_command()
    assert cmd[:2] == ("sh", "-c") and cmd[3] == hr.PROBE_PREFIX and "ssh-keygen" in cmd[4:]
    assert "ssh-keygen" not in hr.REQUIRED_TOOLS and "ssh-keygen" in hr.OPTIONAL_TOOLS
    assert {"git", "bash", "sh", "python3"} == set(hr.REQUIRED_TOOLS)
    assert not any(tool in hr.PROBE_SCRIPT for tool in cmd[4:])  # the script is constant; names are arguments


@pytest.mark.parametrize(
    "command,expected",
    [
        (("pytest",), ("pytest", "-q", "--tb=line", "-rfE", "--maxfail=9")),
        (
            ("/v/bin/python3.13", "-m", "pytest", "t"),
            ("/v/bin/python3.13", "-m", "pytest", "-q", "--tb=line", "-rfE", "--maxfail=9", "t"),
        ),
        (("pytest", "-x"), ("pytest", "-q", "--tb=line", "-rfE", "-x")),
        (("pytest", "--quiet", "--tb", "no"), ("pytest", "-rfE", "--maxfail=9", "--quiet", "--tb", "no")),
        (("make", "test"), ("make", "test")),
        (("python", "script.py", "pytest"), ("python", "script.py", "pytest")),
        ((), ()),
    ],
)
def test_compact_arguments(command: tuple[str, ...], expected: tuple[str, ...]) -> None:
    assert hr.compact_command(command, 9) == expected
