# SPDX-License-Identifier: Apache-2.0
"""Removal requires revocation and restores failed roster writes."""

import io
import os
import stat
import subprocess
from pathlib import Path

import pytest

from safo import cli, geminisign, hooks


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
    tmp_path: Path, setup_roster: tuple[geminisign.Enrolled, Path, bytes]
) -> None:
    _, roster, original = setup_roster
    fake = tmp_path / "sudo"
    fake.write_text(
        '#!/bin/sh\ncase "$1" in sha256sum|cp|sh) ;; *) exit 99 ;; esac\n'
        'if [ "$1" = sha256sum ] && [ -e "$MARKER" ]; then printf broken >> "$2"; fi\n'
        'if [ "$1" = sh ]; then : > "$MARKER"; fi\nexec "$@"\n'
    )
    fake.chmod(0o700)
    for fail in (True, False):
        out = io.StringIO()
        assert (
            cli.main(["approve", "keys", "remove", "one"], env={"HOME": str(tmp_path)}, out=out, err=io.StringIO()) == 0
        )
        script = sorted(
            (tmp_path / ".local/state/safo").glob("key-remove-one-*.sh"), key=lambda p: p.stat().st_mtime_ns
        )[-1]
        assert stat.S_IMODE(script.stat().st_mode) == 0o700 and f"bash {script}" in out.getvalue()
        if not fail:
            fake.write_text('#!/bin/sh\ncase "$1" in sha256sum|cp|sh) exec "$@" ;; *) exit 99 ;; esac\n')
        process = subprocess.Popen(  # noqa: S603
            ["bash", str(script)],  # noqa: S607
            env={"PATH": str(tmp_path) + os.pathsep + os.environ["PATH"], "MARKER": str(tmp_path / "marker")},
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        process.communicate(timeout=10)
        assert (process.returncode != 0) == fail
        assert roster.read_bytes() == (
            original if fail else original.replace(b'one namespaces="test" sk-ssh-ed25519@openssh.com a2V5\n', b"")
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
