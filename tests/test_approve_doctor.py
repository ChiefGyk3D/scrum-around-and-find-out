# SPDX-License-Identifier: Apache-2.0
"""Read-only diagnostics for model signing keys."""

import base64
import io
import os
import shutil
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
        (ssh / f"safo-model-approval-{n}").write_text("handle")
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
    monkeypatch.setattr(shutil, "which", lambda name, **kwargs: "/usr/bin/ssh-keygen")

    def run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        if argv[0] == "sudo":
            assert argv == ["sudo", "-k", "-n", "--", "/bin/sh", "-s", "--"]
            return subprocess.CompletedProcess(argv, 1, stderr="a password is required")
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="OpenSSH_9.6p1, test")

    monkeypatch.setattr(subprocess, "run", run)
    before = set(tmp_path.rglob("*"))
    out = io.StringIO()
    assert cli.main(["approve", "doctor"], env={"HOME": str(tmp_path)}, out=out, err=io.StringIO()) == 0, out.getvalue()
    assert "FAIL" not in out.getvalue() and "WARN note: no root policy floor" in out.getvalue()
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


@pytest.fixture
def layout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, object]:
    tmp_path.chmod(0o700)
    trust = tmp_path / "trust"
    trust.mkdir(mode=0o700)
    ssh = tmp_path / ".ssh"
    ssh.mkdir(mode=0o700)
    signers, revoked = trust / "signers", trust / "revoked"
    rows = []
    for number in (1, 2):

        def field(value: bytes) -> bytes:
            return len(value).to_bytes(4, "big") + value

        blob = field(b"sk-ssh-ed25519@openssh.com") + field(bytes([number]) * 32) + field(b"ssh:test")
        encoded = base64.b64encode(blob).decode()
        rows.append(
            f'# safo: key{number} require-pin\nkey{number} namespaces="{geminisign.MODEL_APPROVAL_NAMESPACE}" '
            f"sk-ssh-ed25519@openssh.com {encoded} user@host\n"
        )
        (ssh / f"safo-model-approval-{number}").write_text("handle")
        (ssh / f"safo-model-approval-{number}.pub").write_text(f"sk-ssh-ed25519@openssh.com {encoded}\n")
    signers.write_text("".join(rows))
    revoked.write_text("")
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", signers)
    monkeypatch.setattr(hooks, "MODEL_REVOKED", revoked)
    monkeypatch.setattr(approve, "TRUST_OWNER_UID", os.getuid())
    monkeypatch.setattr(approve, "TRUST_WALK_ROOT", tmp_path)
    monkeypatch.setattr(geminisign, "read_trust_file", lambda path, uid, what: path.read_bytes())
    monkeypatch.setattr(approve, "load_agents_for", lambda *args: AgentsFile((), (), (), ()))
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 2)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    monkeypatch.setattr(shutil, "which", lambda name, **kwargs: "/fake/ssh-keygen")

    def fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        assert argv in (["sudo", "-k", "-n", "--", "/bin/sh", "-s", "--"], ["ssh-keygen", "-V"], ["ssh", "-V"])
        return subprocess.CompletedProcess(
            argv, 1, stderr="a password is required" if argv[0] == "sudo" else "OpenSSH_9.6p1"
        )

    monkeypatch.setattr(subprocess, "run", fake_run)
    return {"home": tmp_path, "trust": trust, "signers": signers, "revoked": revoked, "ssh": ssh, "rows": rows}


def _doctor_run(layout: dict[str, object]) -> tuple[int, str]:
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(["approve", "doctor"], env={"HOME": str(layout["home"]), "PATH": "/fake"}, out=out, err=err)
    return code, out.getvalue() + err.getvalue()


def test_doctor_failures_and_privacy(layout: dict[str, object]) -> None:
    trust = layout["trust"]
    assert isinstance(trust, Path)
    trust.chmod(0o700 | 0o020)
    code, output = _doctor_run(layout)
    assert code != 0 and "FAIL" in output and "trust" in output
    assert str(layout["home"]) not in output
    assert "user@host" not in output and "123456" not in output and "passphrase-secret" not in output


def test_doctor_roster_failures(layout: dict[str, object]) -> None:
    signers = layout["signers"]
    assert isinstance(signers, Path)
    for contents, expected in (
        ("", "no usable key has a local handle on this machine: nothing can sign here"),
        ("bad\n", "roster missing or malformed"),
    ):
        signers.write_text(contents)
        code, output = _doctor_run(layout)
        assert code != 0 and f"FAIL {expected}" in output
    signers.unlink()
    code, output = _doctor_run(layout)
    assert code != 0 and "FAIL roster missing or malformed" in output


def test_doctor_one_usable_and_missing_handle(layout: dict[str, object]) -> None:
    signers, ssh, rows = layout["signers"], layout["ssh"], layout["rows"]
    assert isinstance(signers, Path) and isinstance(ssh, Path) and isinstance(rows, list)
    signers.write_text(rows[0])
    (ssh / "safo-model-approval-1.pub").unlink()
    code, output = _doctor_run(layout)
    assert code == 1
    assert "no usable key has a local handle on this machine" in output
    assert "WARN local handle missing or unusable" in output


@pytest.mark.parametrize("option", ['valid-before="20000101Z"', 'valid-after="20990101Z"'])
def test_doctor_invalid_key_window(layout: dict[str, object], option: str) -> None:
    signers, rows = layout["signers"], layout["rows"]
    assert isinstance(signers, Path) and isinstance(rows, list)
    signers.write_text(rows[0] + rows[1].replace('" sk-ssh', f'",{option} sk-ssh'))
    code, output = _doctor_run(layout)
    assert code == 0 and "WARN only one usable key" in output


def test_doctor_policy_and_tools(layout: dict[str, object], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("invalid", frozenset()))
    monkeypatch.setattr(shutil, "which", lambda name, **kwargs: None)
    code, output = _doctor_run(layout)
    assert code != 0 and "FAIL policy: invalid" in output and "FAIL ssh-keygen unavailable" in output


@pytest.mark.parametrize(
    "returncode,stderr,expected", [(0, "", "key changes are refused"), (2, "probe error", "sudo probe failed")]
)
def test_doctor_sudo_warnings(
    layout: dict[str, object], monkeypatch: pytest.MonkeyPatch, returncode: int, stderr: str, expected: str
) -> None:
    def fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        if argv[0] == "sudo":
            return subprocess.CompletedProcess(argv, returncode, stderr=stderr)
        assert argv == ["ssh-keygen", "-V"]
        return subprocess.CompletedProcess(argv, 0, stderr="OpenSSH_9.6p1")

    monkeypatch.setattr(subprocess, "run", fake_run)
    code, output = _doctor_run(layout)
    assert code == 0 and f"WARN {expected}" in output


def test_doctor_token_warning(layout: dict[str, object], monkeypatch: pytest.MonkeyPatch) -> None:
    from dataclasses import replace

    from safo.agentsfile import Hooks

    monkeypatch.setattr(
        approve,
        "load_agents_for",
        lambda *args: replace(AgentsFile((), (), (), ()), hooks=Hooks(approval_method="token")),
    )
    code, output = _doctor_run(layout)
    assert code == 0 and "WARN configured method: token" in output and "weaker_than_enrolled" in output


def test_doctor_read_only_and_parser(layout: dict[str, object]) -> None:
    import argparse

    home = layout["home"]
    assert isinstance(home, Path)
    before = {p: (p.stat().st_mtime_ns, p.stat().st_mode) for p in [home, *home.rglob("*")]}
    code, output = _doctor_run(layout)
    assert code == 0 and all(
        line.startswith(("OK ", "WARN note: no root policy floor")) for line in output.splitlines()
    )
    assert (
        "user@host" not in output
        and str(home) not in output
        and "123456" not in output
        and "passphrase-secret" not in output
    )
    assert before == {p: (p.stat().st_mtime_ns, p.stat().st_mode) for p in [home, *home.rglob("*")]}
    parser = argparse.ArgumentParser()
    approve.add_arguments(parser)
    assert parser.parse_args(["abc123def456abc1"]).challenge == "abc123def456abc1"
    assert parser.parse_args(["doctor"]).challenge == "doctor"


def test_doctor_local_readiness(layout: dict[str, object]) -> None:
    ssh, home = layout["ssh"], layout["home"]
    assert isinstance(ssh, Path) and isinstance(home, Path)
    first, second = ssh / "safo-model-approval-1.pub", ssh / "safo-model-approval-2.pub"
    first_data, second_data = first.read_text(), second.read_text()
    first.unlink()
    second.unlink()
    code, output = _doctor_run(layout)
    assert code == 1 and "no usable key has a local handle on this machine: nothing can sign here" in output
    first.write_text(first_data)
    code, output = _doctor_run(layout)
    assert code == 0 and "only one usable key" in output and "usable and present on this machine" in output
    second.write_text(second_data)
    code, output = _doctor_run(layout)
    assert code == 0 and "OK multiple usable keys" in output
    second.unlink()
    selected = home / "external-key.pub"
    selected.write_text(second_data)
    out = io.StringIO()
    code = cli.main(
        ["approve", "doctor"],
        env={"HOME": str(home), "PATH": "/fake", "SAFO_APPROVAL_KEY": str(selected)},
        out=out,
        err=io.StringIO(),
    )
    assert code == 0 and "OK multiple usable keys" in out.getvalue()


def test_doctor_method_source(layout: dict[str, object], monkeypatch: pytest.MonkeyPatch) -> None:
    import safo.agentsfile as agentsfile

    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    home = layout["home"]
    assert isinstance(home, Path)
    directory = home / ".config" / "safo"
    directory.mkdir(parents=True)
    base, overlay = directory / "agents.yaml", directory / "agents.local.yaml"
    base.write_text("hooks:\n  approval_method: key\n")
    overlay.write_text("hooks:\n  approval_method: token\n")
    assert "source: ~/.config/safo/agents.local.yaml" in _doctor_run(layout)[1]
    overlay.write_text("{}\n")
    assert "source: ~/.config/safo/agents.yaml" in _doctor_run(layout)[1]
    base.write_text("{}\n")
    assert "source: default" in _doctor_run(layout)[1]


def test_doctor_explains_physical_token_mapping(layout: dict[str, object]) -> None:
    code, output = _doctor_run(layout)
    assert code == 0
    assert "local public handle found: key1" in output and "local public handle found: key2" in output
    assert "cannot see which physical token holds which key" in output
    assert "sign test per key with one token attached" in output
    assert "user@host" not in output


def test_doctor_warns_enrolled_without_floor(layout: dict[str, object]) -> None:
    code, output = _doctor_run(layout)
    assert code == 0
    assert "WARN note: no root policy floor is set;" in output
    assert "a program running as you can still edit this file" in output


def test_doctor_floor_guidance_and_honored(layout: dict[str, object], monkeypatch: pytest.MonkeyPatch) -> None:
    assert "safo approve policy --floor key" in _doctor_run(layout)[1]
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("key", frozenset()))
    assert "OK key policy floor is set and honored" in _doctor_run(layout)[1]
