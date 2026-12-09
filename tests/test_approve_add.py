# SPDX-License-Identifier: Apache-2.0
"""Enrollment refuses duplicate labels before invoking external commands."""

import io
from pathlib import Path

import pytest

from safo import cli, geminisign, hooks
from safo.modes import approve


def test_add_duplicate_label_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    key = geminisign.Enrolled("existing", "sk-ssh-ed25519@openssh.com", b"key", "a2V5", "SHA256:test")
    monkeypatch.setattr(geminisign, "load_roster", lambda *a, **kw: geminisign.Roster((key,), frozenset(), True))
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(approve.subprocess, "run", lambda *a, **kw: pytest.fail("unexpected keygen"))
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", tmp_path / "signers")
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(["approve", "keys", "add", "--label", "existing"], env={"HOME": str(tmp_path)}, out=out, err=err)
    assert code != 0 and "duplicate label" in err.getvalue()


def test_add_and_script_rollback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import base64
    import os
    import stat
    import subprocess

    def field(value: bytes) -> bytes:
        return len(value).to_bytes(4, "big") + value

    blob = field(b"sk-ssh-ed25519@openssh.com") + field(b"x" * 32) + field(b"ssh:test")
    public = "sk-ssh-ed25519@openssh.com " + base64.b64encode(blob).decode() + " ignored\n"
    roster = tmp_path / "roster"
    roster.write_text("# existing\n")
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", roster)
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(geminisign, "load_roster", lambda *a, **kw: geminisign.Roster((), frozenset(), True))
    monkeypatch.setattr(geminisign, "read_trust_file", lambda path, uid, what: path.read_bytes())
    handle = tmp_path / "handle"

    def keygen(argv: list[str], *, env: dict[str, str], check: bool) -> subprocess.CompletedProcess[str]:
        assert argv == ["ssh-keygen", "-t", "ed25519-sk", "-O", "verify-required", "-f", str(handle)]
        assert env["SSH_ASKPASS_REQUIRE"] == "never" and "SSH_ASKPASS" not in env and not check
        handle.write_text("handle")
        Path(str(handle) + ".pub").write_text(public)
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(approve.subprocess, "run", keygen)
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(
        ["approve", "keys", "add", "--label", "backup", "--key", str(handle)],
        env={"HOME": str(tmp_path)},
        out=out,
        err=err,
    )
    assert code == 0, err.getvalue()
    script = next((tmp_path / ".local" / "state" / "safo").glob("key-enroll-backup-*.sh"))
    assert stat.S_IMODE(script.stat().st_mode) == 0o700
    contents = script.read_text()
    assert "sudo cp -p" in contents and "read-back" in contents and "restore" in contents
    assert "# safo: backup require-pin" in contents and "backup enrolled " in contents
    assert "passphrase" not in contents and "PIN" not in contents
    fake = tmp_path / "sudo"
    fake.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = sha256sum ] && [ -e "$MARKER" ]; then printf broken >> "$2"; fi\n'
        'if [ "$1" = sh ]; then : > "$MARKER"; fi\nexec "$@"\n'
    )
    fake.chmod(0o700)
    real_run = subprocess.run
    # The module function was patched, so use Popen directly to exercise only the fake sudo.
    process = subprocess.Popen(  # noqa: S603
        ["bash", str(script)],  # noqa: S607
        env={"PATH": str(tmp_path) + os.pathsep + os.environ["PATH"], "MARKER": str(tmp_path / "marker")},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    process.communicate(timeout=10)
    assert process.returncode != 0 and roster.read_text() == "# existing\n"
    assert real_run is keygen
