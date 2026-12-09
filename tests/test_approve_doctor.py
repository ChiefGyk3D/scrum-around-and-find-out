# SPDX-License-Identifier: Apache-2.0
"""Read-only diagnostics for model signing keys."""

import base64
import io
import os
import subprocess
from pathlib import Path

import pytest

from safo import cli, geminisign, hooks
from safo.agentsfile import AgentsFile
from safo.modes import approve


def test_doctor_healthy_and_missing_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tmp_path.chmod(0o700)
    ssh = tmp_path / ".ssh"
    ssh.mkdir(mode=0o700)
    signers = tmp_path / "signers"
    revoked = tmp_path / "revoked"
    lines = []
    for n in (1, 2):

        def field(value: bytes) -> bytes:
            return len(value).to_bytes(4, "big") + value

        blob = field(b"sk-ssh-ed25519@openssh.com") + field(bytes([n]) * 32) + field(b"ssh:test")
        encoded = base64.b64encode(blob).decode()
        lines.append(
            f'# safo: key{n} require-pin\nkey{n} namespaces="{geminisign.MODEL_APPROVAL_NAMESPACE}" '
            f"sk-ssh-ed25519@openssh.com {encoded} user@host\n"
        )
        (ssh / f"safo-model-approval-{n}.pub").write_text(f"sk-ssh-ed25519@openssh.com {encoded} user@host\n")
    signers.write_text("".join(lines))
    revoked.write_text("")
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", signers)
    monkeypatch.setattr(hooks, "MODEL_REVOKED", revoked)
    monkeypatch.setattr(approve, "TRUST_OWNER_UID", os.getuid())
    monkeypatch.setattr(approve, "TRUST_WALK_ROOT", tmp_path)
    monkeypatch.setattr(geminisign, "read_trust_file", lambda path, uid, what: path.read_bytes())
    monkeypatch.setattr(approve, "load_agents_for", lambda *args: AgentsFile((), (), (), ()))
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    monkeypatch.setattr(approve.shutil, "which", lambda name, **kwargs: "/usr/bin/ssh-keygen")

    def run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        if argv[0] == "sudo":
            assert argv == ["sudo", "-k", "-n", "--", "/bin/sh", "-s", "--"]
            return subprocess.CompletedProcess(argv, 1, stderr="a password is required")
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="OpenSSH_9.6p1, test")

    monkeypatch.setattr(approve.subprocess, "run", run)
    before = set(tmp_path.rglob("*"))
    out = io.StringIO()
    assert cli.main(["approve", "doctor"], env={"HOME": str(tmp_path)}, out=out, err=io.StringIO()) == 0, out.getvalue()
    assert "FAIL" not in out.getvalue() and "WARN" not in out.getvalue()
    assert "user@host" not in out.getvalue()
    assert set(tmp_path.rglob("*")) == before
    revoked.write_text(geminisign.fingerprint_of(base64.b64decode(lines[1].split()[-2])) + "\n")
    out = io.StringIO()
    assert cli.main(["approve", "doctor"], env={"HOME": str(tmp_path)}, out=out, err=io.StringIO()) == 0, out.getvalue()
    assert "only one usable key" in out.getvalue()
    assert "physical device; see docs/key-approval-recovery.md" in out.getvalue()
    original_is_file = Path.is_file
    monkeypatch.setattr(
        Path, "is_file", lambda path: False if path.name == "key-approval-recovery.md" else original_is_file(path)
    )
    out = io.StringIO()
    assert cli.main(["approve", "doctor"], env={"HOME": str(tmp_path)}, out=out, err=io.StringIO()) == 0
    assert "recovery guide not found locally: docs/key-approval-recovery.md" in out.getvalue()
