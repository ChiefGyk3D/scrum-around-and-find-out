# SPDX-License-Identifier: Apache-2.0
"""Removal requires revocation and restores failed roster writes."""

import io
import subprocess
from pathlib import Path

import pytest

from safo import cli, geminisign, hooks
from safo.modes import approve


@pytest.fixture(autouse=True)
def _password_required(monkeypatch: pytest.MonkeyPatch) -> None:
    """These tests isolate key handling from the separately tested sudo probe."""
    monkeypatch.setattr(approve, "_sudo_preflight", lambda *args: None)


@pytest.fixture
def setup_roster(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[geminisign.Enrolled, Path, bytes]:
    key = geminisign.Enrolled("one", "sk-ssh-ed25519@openssh.com", b"key", "a2V5", "SHA256:test")
    roster = tmp_path / "roster"
    original = (
        b'# comment\n# safo: one require-pin\none namespaces="test" sk-ssh-ed25519@openssh.com a2V5\nother untouched\n'
    )
    roster.write_bytes(original)
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", roster)
    monkeypatch.setattr(geminisign, "read_trust_file", lambda path, uid, what: path.read_bytes())
    monkeypatch.setattr(
        geminisign, "load_roster", lambda *a, **kw: geminisign.Roster((key,), frozenset({key.fingerprint}), True)
    )
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: pytest.fail("unexpected subprocess"))
    return key, roster, original


def test_remove_script_restores_and_preserves_other_lines(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, setup_roster: tuple[geminisign.Enrolled, Path, bytes]
) -> None:
    _, roster, original = setup_roster
    monkeypatch.setattr(approve, "_guard_lockout", lambda *args: None)
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)

    class Terminal(io.StringIO):
        def isatty(self) -> bool:
            return True

    scripts: list[str] = []
    fail = True

    def run(argv: list[str], *, input: str, text: bool, check: bool) -> subprocess.CompletedProcess[str]:
        import re

        assert argv == ["sudo", "--", "/bin/sh", "-s", "--"] and text and not check
        scripts.append(input)
        script = input
        if fail:
            script = re.sub(
                r"( = )[0-9a-f]{64}( ] \|\| \{ echo 'read-back failed')", r"\g<1>" + "0" * 64 + r"\g<2>", script
            )
            assert script != input
        process = subprocess.Popen(["/bin/sh", "-s", "--"], stdin=subprocess.PIPE)
        process.communicate(script.replace('chown root:root "$temp"', ":").encode(), timeout=20)
        return subprocess.CompletedProcess(argv, process.returncode)

    monkeypatch.setattr(subprocess, "run", run)
    for fail in (True, False):
        out, err = Terminal(), io.StringIO()
        code = cli.main(
            ["approve", "keys", "remove", "one"], env={"HOME": str(tmp_path)}, stdin=Terminal("yes\n"), out=out, err=err
        )
        assert (code != 0) == fail, err.getvalue()
        assert scripts[-1] in out.getvalue()
        if fail:
            assert roster.read_bytes() == original
        else:
            assert roster.read_bytes() == original.replace(
                b'one namespaces="test" sk-ssh-ed25519@openssh.com a2V5\n', b""
            )


def test_remove_requires_revoked_and_known(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, setup_roster: tuple[geminisign.Enrolled, Path, bytes]
) -> None:
    key, _, _ = setup_roster
    monkeypatch.setattr(geminisign, "load_roster", lambda *a, **kw: geminisign.Roster((key,), frozenset(), True))
    for label, message in (("one", "revoke first"), ("missing", "key not found")):
        err = io.StringIO()
        assert cli.main(["approve", "keys", "remove", label], env={"HOME": str(tmp_path)}, err=err) != 0
        assert message in err.getvalue()


def test_remove_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, setup_roster: tuple[geminisign.Enrolled, Path, bytes]
) -> None:
    assert (
        cli.main(["approve", "keys", "remove", "--check", "one"], env={"HOME": str(tmp_path)}, err=io.StringIO()) != 0
    )
    monkeypatch.setattr(geminisign, "load_roster", lambda *a, **kw: geminisign.Roster((), frozenset(), True))
    assert (
        cli.main(
            ["approve", "keys", "remove", "--check", "one"],
            env={"HOME": str(tmp_path)},
            out=io.StringIO(),
            err=io.StringIO(),
        )
        == 0
    )


def test_atomic_script_precondition_and_kill(tmp_path: Path) -> None:
    import base64
    import hashlib
    import shutil

    if not shutil.which("flock"):
        pytest.skip("flock is unavailable")
    target = tmp_path / "roster"
    original = b"original\n"
    target.write_bytes(original)
    before = hashlib.sha256(original).hexdigest()
    scripts = []
    for updated in (b"first\n", b"second\n"):
        scripts.append(
            approve._trust_update_script(
                target,
                before,
                base64.b64encode(updated).decode(),
                hashlib.sha256(updated).hexdigest(),
                tmp_path / "backups",
                tmp_path / ".lock",
            )
        )
    assert '> "$roster"' not in scripts[0] and '>> "$roster"' not in scripts[0]
    scripts = [script.replace('chown root:root "$temp"', ":") for script in scripts]
    killed = scripts[0].replace('mv -f -- "$temp" "$roster"', "kill -KILL $$")
    assert killed != scripts[0]
    process = subprocess.Popen(["/bin/sh", "-s"], stdin=subprocess.PIPE)
    process.communicate(killed.encode(), timeout=15)
    assert process.returncode != 0 and target.read_bytes() == original
    processes = [subprocess.Popen(["/bin/sh", "-s"], stdin=subprocess.PIPE) for _ in scripts]
    for process, script in zip(processes, scripts, strict=True):
        assert process.stdin is not None
        process.stdin.write(script.encode())
        process.stdin.close()
    for process in processes:
        process.wait(timeout=15)
    assert sorted(process.returncode for process in processes) == [0, 1]
    assert target.read_bytes() == (b"first\n" if processes[0].returncode == 0 else b"second\n")
