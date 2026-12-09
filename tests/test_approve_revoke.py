# SPDX-License-Identifier: Apache-2.0
"""Revocation scripts are reviewed and restore failed writes."""

import io
import os
import stat
import subprocess
from pathlib import Path

import pytest

from safo import cli, geminisign, hooks
from safo.modes import approve


@pytest.fixture
def setup_keys(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[geminisign.Enrolled, Path]:
    key = geminisign.Enrolled("one", "sk-ssh-ed25519@openssh.com", b"key", "a2V5", "SHA256:test")
    revoked = tmp_path / "revoked"
    revoked.write_text("# existing\n")
    monkeypatch.setattr(hooks, "MODEL_REVOKED", revoked)
    monkeypatch.setattr(geminisign, "read_trust_file", lambda path, uid, what: path.read_bytes())
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: pytest.fail("unexpected subprocess"))
    return key, revoked


def test_revoke_script_and_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, setup_keys: tuple[geminisign.Enrolled, Path]
) -> None:
    key, revoked = setup_keys
    monkeypatch.setattr(geminisign, "load_roster", lambda *a, **kw: geminisign.Roster((key,), frozenset(), True))
    out, err = io.StringIO(), io.StringIO()
    assert cli.main(["approve", "keys", "revoke", "one"], env={"HOME": str(tmp_path)}, out=out, err=err) == 0
    script = next((tmp_path / ".local/state/safo").glob("key-revoke-one-*.sh"))
    assert stat.S_IMODE(script.stat().st_mode) == 0o700
    assert f"bash {script}" in out.getvalue()
    assert "sk-ssh-ed25519@openssh.com a2V5" in script.read_text()
    fake = tmp_path / "sudo"
    fake.write_text(
        '#!/bin/sh\ncase "$1" in sha256sum|cp|sh) ;; *) exit 99 ;; esac\n'
        'if [ "$1" = sha256sum ] && [ -e "$MARKER" ]; then printf broken >> "$2"; fi\n'
        'if [ "$1" = sh ]; then : > "$MARKER"; fi\nexec "$@"\n'
    )
    fake.chmod(0o700)
    process = subprocess.Popen(  # noqa: S603
        ["bash", str(script)],  # noqa: S607
        env={"PATH": str(tmp_path) + os.pathsep + os.environ["PATH"], "MARKER": str(tmp_path / "marker")},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    process.communicate(timeout=10)
    assert process.returncode != 0 and revoked.read_text() == "# existing\n"
    assert cli.main(["approve", "keys", "revoke", "one"], env={"HOME": str(tmp_path)}, out=io.StringIO(), err=err) == 0
    script = next(p for p in (tmp_path / ".local/state/safo").glob("key-revoke-one-*.sh") if p != script)
    fake.write_text('#!/bin/sh\ncase "$1" in sha256sum|cp|sh) exec "$@" ;; *) exit 99 ;; esac\n')
    process = subprocess.Popen(  # noqa: S603
        ["bash", str(script)],  # noqa: S607
        env={"PATH": str(tmp_path) + os.pathsep + os.environ["PATH"]},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    process.communicate(timeout=10)
    assert process.returncode == 0
    assert revoked.read_text() == "# existing\nsk-ssh-ed25519@openssh.com a2V5\n"


@pytest.mark.parametrize("label,revoked", [("missing", False), ("one", True)])
def test_revoke_refuses_inactive(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    setup_keys: tuple[geminisign.Enrolled, Path],
    label: str,
    revoked: bool,
) -> None:
    key, _ = setup_keys
    monkeypatch.setattr(
        geminisign,
        "load_roster",
        lambda *a, revoked=revoked, **kw: geminisign.Roster(
            (key,), frozenset({key.fingerprint}) if revoked else frozenset(), True
        ),
    )
    err = io.StringIO()
    assert cli.main(["approve", "keys", "revoke", label], env={"HOME": str(tmp_path)}, err=err) != 0
    assert "active key not found" in err.getvalue()


def test_check_and_future_lockout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, setup_keys: tuple[geminisign.Enrolled, Path]
) -> None:
    key, _ = setup_keys
    assert not approve.lockout_blocks(geminisign.Roster((key,), frozenset(), True), key)
    for revoked in (False, True):
        monkeypatch.setattr(
            geminisign,
            "load_roster",
            lambda *a, revoked=revoked, **kw: geminisign.Roster(
                (key,), frozenset({key.fingerprint}) if revoked else frozenset(), True
            ),
        )
        out = io.StringIO()
        code = cli.main(
            ["approve", "keys", "revoke", "--check", "one"], env={"HOME": str(tmp_path)}, out=out, err=io.StringIO()
        )
        assert (code == 0) == revoked
        if revoked:
            assert "revoked" in out.getvalue()
