# SPDX-License-Identifier: Apache-2.0
"""Enrollment refuses duplicate labels before invoking external commands."""

import io
import subprocess
from pathlib import Path

import pytest

from safo import cli, geminisign, hooks
from safo.modes import approve


@pytest.fixture(autouse=True)
def _forbid_subprocess(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: pytest.fail("unexpected subprocess"))


def test_add_duplicate_label_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    key = geminisign.Enrolled("existing", "sk-ssh-ed25519@openssh.com", b"key", "a2V5", "SHA256:test")
    monkeypatch.setattr(geminisign, "load_roster", lambda *a, **kw: geminisign.Roster((key,), frozenset(), True))
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: pytest.fail("unexpected keygen"))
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

    monkeypatch.setattr(subprocess, "run", keygen)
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
    assert "# safo: backup require-pin" in contents and " enrolled " in contents
    addition = contents.split("printf %s '", 1)[1].split("' | sudo", 1)[0]
    keys = tuple(geminisign.parse_signers(addition, enroll_namespace=geminisign.MODEL_APPROVAL_NAMESPACE))
    monkeypatch.setattr(geminisign, "load_roster", lambda *a, **kw: geminisign.Roster(keys, frozenset(), True))
    listed = io.StringIO()
    assert cli.main(["approve", "keys", "list"], env={"HOME": str(tmp_path)}, out=listed) == 0
    date = approve._clock().date().isoformat()
    assert listed.getvalue() == f"LABEL FINGERPRINT STATE ENROLLED\nbackup {keys[0].fingerprint} active {date}\n"
    assert "passphrase" not in contents and "PIN" not in contents
    fake = tmp_path / "sudo"
    fake.write_text(
        "#!/bin/sh\n"
        'case "$1" in sha256sum|cp|sh) ;; *) exit 99 ;; esac\n'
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


def test_add_rejects_existing_handle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    handle = tmp_path / "handle"
    handle.write_text("existing")
    monkeypatch.setattr(geminisign, "load_roster", lambda *a, **kw: geminisign.Roster((), frozenset(), True))
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: pytest.fail("unexpected subprocess"))
    err = io.StringIO()
    code = cli.main(["approve", "keys", "add", "--key", str(handle)], env={"HOME": str(tmp_path)}, err=err)
    assert code != 0 and "unused" in err.getvalue()


def test_add_rejects_wrong_key_type(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    handle = tmp_path / "handle"
    monkeypatch.setattr(geminisign, "load_roster", lambda *a, **kw: geminisign.Roster((), frozenset(), True))
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)

    def fake(argv: list[str], **kwargs: object) -> object:
        from subprocess import CompletedProcess

        assert argv == ["ssh-keygen", "-t", "ed25519-sk", "-O", "verify-required", "-f", str(handle)]
        Path(str(handle) + ".pub").write_text("ssh-ed25519 a2V5\n")
        return CompletedProcess(argv, 0)

    monkeypatch.setattr(subprocess, "run", fake)
    err = io.StringIO()
    code = cli.main(["approve", "keys", "add", "--key", str(handle)], env={"HOME": str(tmp_path)}, err=err)
    assert code != 0 and "security key" in err.getvalue()


def test_add_rejects_duplicate_fingerprint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import base64
    from subprocess import CompletedProcess

    def field(value: bytes) -> bytes:
        return len(value).to_bytes(4, "big") + value

    blob = field(b"sk-ssh-ed25519@openssh.com") + field(b"x" * 32) + field(b"ssh:test")
    encoded = base64.b64encode(blob).decode()
    existing = geminisign.Enrolled("old", "sk-ssh-ed25519@openssh.com", blob, encoded, "SHA256:test")
    monkeypatch.setattr(geminisign, "load_roster", lambda *a, **kw: geminisign.Roster((existing,), frozenset(), True))
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    handle = tmp_path / "handle"

    def fake(argv: list[str], **kwargs: object) -> CompletedProcess[str]:
        assert argv == ["ssh-keygen", "-t", "ed25519-sk", "-O", "verify-required", "-f", str(handle)]
        Path(str(handle) + ".pub").write_text(f"sk-ssh-ed25519@openssh.com {encoded}\n")
        return CompletedProcess(argv, 0)

    monkeypatch.setattr(subprocess, "run", fake)
    err = io.StringIO()
    code = cli.main(
        ["approve", "keys", "add", "--label", "new", "--key", str(handle)], env={"HOME": str(tmp_path)}, err=err
    )
    assert code != 0 and "duplicate fingerprint" in err.getvalue()


@pytest.mark.parametrize(
    "present,pin,comment,success",
    [
        (True, True, "enrolled 2026-12-08", True),
        (False, True, "enrolled 2026-12-08", False),
        (True, False, "enrolled 2026-12-08", False),
        (True, True, "enrolled invalid", False),
    ],
)
def test_check_enrollment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, present: bool, pin: bool, comment: str, success: bool
) -> None:
    import base64

    def field(value: bytes) -> bytes:
        return len(value).to_bytes(4, "big") + value

    blob = field(b"sk-ssh-ed25519@openssh.com") + field(b"x" * 32) + field(b"ssh:test")
    encoded = base64.b64encode(blob).decode()
    namespace = geminisign.MODEL_APPROVAL_NAMESPACE
    roster = (
        f'{"# safo: new require-pin" if pin else ""}\nnew namespaces="{namespace}" '
        f"sk-ssh-ed25519@openssh.com {encoded} {comment}\n"
        if present
        else ""
    )
    from dataclasses import replace

    if present and not pin:
        roster = "# safo: new require-pin\n" + roster
    keys = tuple(geminisign.parse_signers(roster, enroll_namespace=namespace))
    if keys and not pin:
        keys = (replace(keys[0], require_pin=False),)
    monkeypatch.setattr(geminisign, "load_roster", lambda *a, **kw: geminisign.Roster(keys, frozenset(), True))
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: pytest.fail("unexpected subprocess"))
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(["approve", "keys", "add", "--check", "new"], env={"HOME": str(tmp_path)}, out=out, err=err)
    assert (code == 0) == success
    if success:
        assert out.getvalue() == f"new {keys[0].fingerprint} enrolled 2026-12-08\n"
    else:
        assert not out.getvalue()
