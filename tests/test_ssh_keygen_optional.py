# SPDX-License-Identifier: Apache-2.0
"""The OpenSSH client is optional for the test suite (#720).

A key made for a test needs no binary; a test that runs the binary carries `needs_ssh_keygen` and is skipped, with a
stated reason and a count, when the binary is absent. A missing binary is never a setup error and never a pass.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import geminidata
import installdata
import sshkeygen_gate

pytest_plugins = ["pytester"]
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


def _no_process(*args: Any, **kwargs: Any) -> None:
    raise AssertionError("making a test key started a program")


@pytest.mark.parametrize("maker", ["gemini", "install"])
def test_a_test_key_is_made_without_starting_any_program(
    maker: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(subprocess, "run", _no_process)
    monkeypatch.setattr(subprocess.Popen, "__init__", _no_process)
    monkeypatch.setattr(geminidata, "SSH_KEYGEN", str(tmp_path / "no-such-ssh-keygen"))
    if maker == "gemini":
        geminidata.make_key(tmp_path / "k")
        parts = geminidata.pub_parts(tmp_path / "k.pub")
    else:
        parts = tuple(installdata.make_key(tmp_path / "k").split())  # type: ignore[assignment]
    assert parts[0] == "ssh-ed25519" and len(parts[1]) > 40
    private = serialization.load_ssh_private_key((tmp_path / "k").read_bytes(), password=None)
    assert isinstance(private, Ed25519PrivateKey)
    public = private.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    assert public.decode().split()[:2] == list(parts), "the .pub file is the public half of the private file"
    assert (tmp_path / "k").stat().st_mode & 0o777 == 0o600
    assert (tmp_path / "k.pub").stat().st_mode & 0o777 == 0o644


@pytest.mark.needs_ssh_keygen
def test_the_binary_reads_an_in_process_key_and_agrees_on_its_public_half(tmp_path: Path) -> None:
    key = geminidata.make_key(tmp_path / "k")
    shown = subprocess.run(  # noqa: S603 - the system ssh-keygen, a path made by the test, no shell
        [geminidata.SSH_KEYGEN, "-y", "-f", str(key)], capture_output=True, text=True, check=True
    ).stdout
    assert shown.split()[:2] == list(geminidata.pub_parts(tmp_path / "k.pub"))


def test_the_simulation_switch_makes_the_binary_absent(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(sshkeygen_gate.SIMULATE_ENV, "1")
    assert sshkeygen_gate.simulating_absence() and not sshkeygen_gate.binary_present()
    monkeypatch.delenv(sshkeygen_gate.SIMULATE_ENV)
    assert not sshkeygen_gate.simulating_absence()


GATE_CONFTEST = """
import pytest
import sshkeygen_gate

PRESENT = {present}

def pytest_collection_modifyitems(items):
    sshkeygen_gate.skip_marked_absent(items, present=PRESENT)
"""
GATE_TESTS = """
import pytest

@pytest.mark.needs_ssh_keygen
def test_runs_the_binary():
    assert True

def test_does_not():
    assert True
"""


def _gate_run(pytester: pytest.Pytester, *, present: bool) -> pytest.RunResult:
    pytester.makeini('[pytest]\nmarkers = needs_ssh_keygen: x\npythonpath = "' + str(HERE) + '"\n')
    pytester.makeconftest(GATE_CONFTEST.format(present=present))
    pytester.makepyfile(GATE_TESTS)
    return pytester.runpytest("-p", "no:cacheprovider", "-rs")


def test_the_gate_skips_a_marked_test_when_absent_and_never_errors(pytester: pytest.Pytester) -> None:
    result = _gate_run(pytester, present=False)
    result.assert_outcomes(passed=1, skipped=1, errors=0, failed=0)
    result.stdout.fnmatch_lines(["*" + sshkeygen_gate.REASON + "*"])


def test_the_gate_runs_a_marked_test_when_the_binary_is_present(pytester: pytest.Pytester) -> None:
    _gate_run(pytester, present=True).assert_outcomes(passed=2)


def test_the_gate_counts_only_marked_items() -> None:
    class Item:
        def __init__(self, marked: bool) -> None:
            self.marked = marked
            self.added: list[Any] = []

        def get_closest_marker(self, name: str) -> Any:
            return object() if self.marked and name == sshkeygen_gate.MARKER else None

        def add_marker(self, mark: Any) -> None:
            self.added.append(mark)

    items = [Item(True), Item(False), Item(True)]
    assert sshkeygen_gate.skip_marked_absent(items, present=False) == 2
    assert [len(i.added) for i in items] == [1, 0, 1]
    assert sshkeygen_gate.skip_marked_absent(items, present=True) == 0


def test_the_real_suite_with_the_binary_hidden_skips_with_a_counted_line_and_no_errors(
    pytester: pytest.Pytester, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The repository's own conftest, with the simulation switch on: a marked test is skipped and counted, a test that
    only needs a key still passes (the autouse Gemini fixtures make theirs in process)."""
    monkeypatch.setenv(sshkeygen_gate.SIMULATE_ENV, "1")
    pytester.makeconftest((HERE / "conftest.py").read_text())
    pytester.makeini(
        f'[pytest]\nmarkers = needs_ssh_keygen: x\npythonpath = "{ROOT / "src"}" "{HERE}" "{ROOT / "packaging"}"\n'
    )
    pytester.makepyfile(
        GATE_TESTS
        + """
import geminidata

def test_a_key_is_there(tmp_path):
    assert geminidata.make_key(tmp_path / "k").exists()
"""
    )
    result = pytester.runpytest_subprocess("-p", "no:cacheprovider", "-rs")
    result.assert_outcomes(passed=2, skipped=1, errors=0, failed=0)
    result.stdout.fnmatch_lines(["*1 test(s) skipped: " + sshkeygen_gate.REASON + "*"])


def test_the_resolver_picks_the_candidate_that_exists_and_tests_use_it(monkeypatch: pytest.MonkeyPatch) -> None:
    """The gate and the direct-binary tests share one resolver: a client only in /bin is found, not assumed."""
    only = sshkeygen_gate.CANDIDATES[1]
    monkeypatch.delenv(sshkeygen_gate.SIMULATE_ENV, raising=False)
    monkeypatch.setattr(os.path, "isfile", lambda path: path == only)
    monkeypatch.setattr(os, "access", lambda path, mode: path == only)
    assert sshkeygen_gate.resolve() == only and sshkeygen_gate.binary_present()
    monkeypatch.setattr(os.path, "isfile", lambda path: False)
    assert sshkeygen_gate.resolve() is None and not sshkeygen_gate.binary_present()  # negative: none found
    monkeypatch.setenv(sshkeygen_gate.SIMULATE_ENV, "1")
    monkeypatch.setattr(os.path, "isfile", lambda path: path == only)
    assert sshkeygen_gate.resolve() is None  # the simulation wins over a real file


@pytest.mark.needs_ssh_keygen  # skipped visibly, never passed vacuously, when there is no binary to resolve
def test_the_direct_binary_constant_is_the_resolved_candidate() -> None:
    expected = sshkeygen_gate.resolve()
    assert expected is not None and expected == geminidata.SSH_KEYGEN
