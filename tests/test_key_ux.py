# SPDX-License-Identifier: Apache-2.0
"""Standalone key approval behavior and offline OpenSSH round trips."""

import base64
import inspect
import json
import os
import signal
import stat
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

import pytest

from safo import bounded, trust
from safo import key_ux as ux

DIGEST = "ab" * 32
REQUEST = ux.ApprovalRequest("deploy", "build", DIGEST, "stage")
ARGS = ["--action", "deploy", "--digest", DIGEST, "--scope", "stage"]


@pytest.fixture(autouse=True)
def mapped_system_owners(monkeypatch: pytest.MonkeyPatch) -> None:
    """Model only known system inodes when the user namespace hides root ownership."""
    if os.stat("/").st_uid != 65534:
        return
    system = set()
    for path in ("/", "/tmp", "/home", "/usr", "/usr/bin", "/usr/bin/ssh-keygen"):
        if os.path.exists(path):
            info = os.lstat(path)
            system.add((info.st_dev, info.st_ino))
    original = os.fstat

    def owner(info: os.stat_result) -> int:
        if info.st_uid == 65534 and (info.st_dev, info.st_ino) in system:
            return 0
        return info.st_uid

    def fstat(fd: int) -> os.stat_result:
        info = original(fd)
        if info.st_uid != owner(info):
            fields = list(info)
            fields[4] = 0
            return os.stat_result(fields)
        return info

    monkeypatch.setattr(trust, "_owner_uid", owner)
    monkeypatch.setattr(os, "fstat", fstat)


@pytest.mark.parametrize("firmware", ["5.8.0", "5.8.1", "5.9.0", "6.0.0"])
def test_preference(firmware: str) -> None:
    assert ux.select_backend(firmware).backend == "ctap23_preview"
    assert ux.select_backend(firmware, prefer_ctap23=False).backend == "fido2_ssh_keygen"


@pytest.mark.parametrize("firmware", ["5.7.4", "5.7.0", "5.4.3", None])
def test_fallback(firmware: str | None) -> None:
    assert ux.select_backend(firmware).backend == "fido2_ssh_keygen"
    assert ux.select_backend(firmware, ctap_versions=["FIDO_2_3"]).backend == "ctap23_preview"
    assert ux.select_backend(firmware, extensions=["previewSign"]).backend == "ctap23_preview"
    assert ux.detect_tier((5, 8, 0)) == ux.detect_tier(versions=["FIDO_2_3"])


@pytest.mark.parametrize(("timeout", "expected"), [("bad", 60), ("1", 5), ("70", 70), ("121", 120)])
def test_prompt(monkeypatch: pytest.MonkeyPatch, timeout: str, expected: int) -> None:
    monkeypatch.setenv("SAFO_GUARD_TIMEOUT", timeout)
    request = replace(REQUEST, target="\x1b[31mbui\nld\x1b[0m\r\x00\u202e\u2028")
    assert ux.format_prompt(request) == (
        "APPROVE deploy on build [scope=stage, digest=abababababab]\n"
        f"Touch security key within {expected}s (FIDO2 via ssh-keygen; single-use, expires in 120s)"
    )
    assert ux.issue_receipt(request).target == "build"


def test_bounds() -> None:
    assert len(REQUEST.nonce) == 32
    assert ux.ApprovalRequest("deploy", "build", DIGEST, "stage").nonce != REQUEST.nonce
    for value in ("", "a" * 65, "bad\n", "../../"):
        with pytest.raises(ux.KeyUxError):
            replace(REQUEST, action=value)
        with pytest.raises(ux.KeyUxError):
            replace(REQUEST, scope=value)
    for value in ("\n", "a" * 161):
        with pytest.raises(ux.KeyUxError):
            replace(REQUEST, target=value)
    for ttl in (14, 901):
        with pytest.raises(ux.KeyUxError):
            replace(REQUEST, ttl_seconds=ttl)
    with pytest.raises(ux.KeyUxError):
        replace(REQUEST, target_digest="z" * 64)
    with pytest.raises(ux.KeyUxError):
        replace(REQUEST, nonce="a" * 31)


def test_concurrent_claim(tmp_path: Path) -> None:
    store = ux.ReplayStore(tmp_path / "replay")

    def claim(_: int) -> bool:
        try:
            store.claim(REQUEST.nonce, 120, 120)
        except ux.KeyUxError as exc:
            assert str(exc) == "receipt already used"
            return False
        return True

    with ThreadPoolExecutor(max_workers=4) as pool:
        assert sum(pool.map(claim, range(8))) == 1
    store.claim("1" * 32, 150, 121)
    ledger = store.directory / "used.json"
    assert stat.S_IMODE(store.directory.stat().st_mode) == 0o700
    assert stat.S_IMODE(ledger.stat().st_mode) == 0o600
    assert bounded.loads(ledger.read_bytes()) == {"1" * 32: 150}
    ledger.write_bytes(b"broken")
    with pytest.raises(ux.KeyUxError):
        store.claim(REQUEST.nonce, 220, 130)
    ledger.unlink()
    ledger.symlink_to(tmp_path / "missing")
    with pytest.raises(OSError):
        store.claim(REQUEST.nonce, 220, 130)


@pytest.fixture
def key(tmp_path: Path) -> Path:
    path = tmp_path / "key"
    subprocess.run(  # noqa: S603 - fixed test key generator
        ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(path)], timeout=10, check=True
    )
    (tmp_path / "allowed").write_text("tester " + path.with_suffix(".pub").read_text())
    return path


@pytest.mark.needs_ssh_keygen
def test_roundtrip(tmp_path: Path, key: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = ux.issue_receipt(REQUEST, now=100).canonical()
    assert data == json.dumps(bounded.loads(data), sort_keys=True, separators=(",", ":")).encode()
    with pytest.raises(ux.KeyUxError, match="FIDO2"):
        ux.sign_payload_ssh(data, key)
    # Only substitute the physical presence check. OpenSSH signs and verifies the actual bytes.
    with monkeypatch.context() as patch:
        patch.setattr(ux, "_hardware_signature", lambda _: None)
        sig = ux.sign_payload_ssh(data, key)

    def verify(
        payload: bytes = data,
        signature: bytes = sig,
        action: str = "deploy",
        digest: str = DIGEST,
        scope: str = "stage",
        now: int = 100,
    ) -> ux.ApprovalReceipt:
        return ux.verify_receipt(
            payload,
            signature,
            expected_action=action,
            expected_target_digest=digest,
            expected_scope=scope,
            allowed_signers=tmp_path / "allowed",
            principal="tester",
            replay_dir=tmp_path / "ledger",
            now=now,
        )

    with pytest.raises(ux.KeyUxError, match="FIDO2"):
        verify()
    monkeypatch.setattr(ux, "_hardware_signers", lambda _: None)
    with pytest.raises(ux.KeyUxError, match="FIDO2"):
        verify()
    # Keep software-key round trips confined to this test.
    monkeypatch.setattr(ux, "_hardware_signature", lambda _: None)
    with pytest.raises(ux.KeyUxError, match="match"):
        verify(action="other")
    with pytest.raises(ux.KeyUxError, match="match"):
        verify(digest="0" * 64)
    with pytest.raises(ux.KeyUxError, match="match"):
        verify(scope="prod")
    for now in (69, 221):
        with pytest.raises(ux.KeyUxError, match="expired"):
            verify(now=now)
    for bad in (b'{"schema":1,' + data[1:], data + b" ", data.replace(b"100", b"NaN"), data.replace(b"100", b"100.0")):
        with pytest.raises(ux.KeyUxError, match="JSON"):
            verify(payload=bad)
    with pytest.raises(ux.KeyUxError, match="ssh-keygen"):
        verify(signature=sig[:50] + (b"A" if sig[50] != 65 else b"B") + sig[51:])
    with pytest.raises(ux.KeyUxError, match="ssh-keygen"):
        verify(payload=data.replace(b"build", b"other"))
    assert verify(now=220).nonce == REQUEST.nonce
    with pytest.raises(ux.KeyUxError, match="receipt already used"):
        verify(now=220)


@pytest.mark.parametrize(
    "hint", [["--firmware", "5.7.0"], ["--ctap-version", "FIDO_2_3"], ["--extension", "previewSign"]]
)
def test_unverified_hints(hint: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    label = "caller-asserted (unverified)"
    assert ux.run_cli(["detect", "--json", *hint]) == 0
    assert bounded.loads(capsys.readouterr().out)["source"] == label
    assert ux.run_cli(["detect", *hint]) == 0
    assert label in capsys.readouterr().out
    assert ux.run_cli(["prompt", *ARGS, "--target", "build", *hint]) == 0
    assert label in capsys.readouterr().out


@pytest.mark.parametrize(("input_tty", "output_tty"), [(False, True), (True, False), (False, False)])
def test_sign_requires_terminal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    input_tty: bool,
    output_tty: bool,
) -> None:
    monkeypatch.setattr(sys.stdin, "isatty", lambda: input_tty)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: output_tty)
    monkeypatch.setattr(ux, "sign_payload_ssh", lambda *a, **kw: pytest.fail("unexpected signing"))
    out = tmp_path / "approval"
    assert ux.run_cli(["sign", *ARGS, "--target", "build", "--key", "key", "--out", str(out)]) == 2
    result = capsys.readouterr()
    assert "interactive terminal" in result.err
    assert not result.out and not out.exists() and not out.with_suffix(".sig").exists()


def test_cli(capsys: pytest.CaptureFixture[str]) -> None:
    assert ux.run_cli(["detect", "--json", "--firmware", "5.8.0"]) == 0
    assert bounded.loads(capsys.readouterr().out)["backend"] == "ctap23_preview"
    assert ux.run_cli(["prompt", *ARGS, "--target", "build"]) == 0
    assert len(capsys.readouterr().out.splitlines()) == 2
    assert ux.run_cli(["prompt", *ARGS, "--target", "build", "--ttl", "1"]) == 2
    assert ux.run_cli(["verify"]) == 2


@pytest.mark.needs_ssh_keygen
def test_cli_sign_verify(
    key: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(ux, "_hardware_signature", lambda _: None)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    out = tmp_path / "approval"
    sig = out.with_suffix(".sig")
    assert (
        ux.run_cli(["sign", *ARGS, "--firmware", "5.8.0", "--target", "build", "--key", str(key), "--out", str(out)])
        == 0
    )
    assert len(capsys.readouterr().out.splitlines()) == 2
    assert bounded.loads(out.read_bytes())["backend"] == "fido2_ssh_keygen"
    assert stat.S_IMODE(out.stat().st_mode) == stat.S_IMODE(sig.stat().st_mode) == 0o600
    args = [
        "verify",
        *ARGS,
        "--receipt",
        str(out),
        "--sig",
        str(sig),
        "--allowed-signers",
        str(tmp_path / "allowed"),
        "--principal",
        "tester",
        "--json",
    ]
    ledger = tmp_path / "ledger"
    monkeypatch.setenv("SAFO_KEY_UX_REPLAY_DIR", str(ledger))
    assert ux.run_cli(args) == 2
    assert "FIDO2" in capsys.readouterr().err
    assert ux.run_cli([*args, "--allow-software-key"]) == 2
    assert "unrecognized arguments: --allow-software-key" in capsys.readouterr().err
    assert not ledger.exists()
    monkeypatch.setattr(ux, "_hardware_signers", lambda _: None)
    monkeypatch.delenv("SAFO_KEY_UX_REPLAY_DIR")
    assert ux.run_cli(args) == 2
    assert "replay directory must be explicitly configured" in capsys.readouterr().err
    monkeypatch.setenv("SAFO_KEY_UX_REPLAY_DIR", str(ledger))
    assert ux.run_cli(args) == 0
    assert bounded.loads(capsys.readouterr().out) == {"valid": True}
    assert (ledger / "used.json").is_file()
    monkeypatch.setenv("SAFO_KEY_UX_REPLAY_DIR", str(tmp_path / "other"))
    assert ux.run_cli([*args, "--replay-dir", str(ledger)]) == 2
    assert "receipt already used" in capsys.readouterr().err


def test_verify_requires_replay_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("SAFO_KEY_UX_REPLAY_DIR", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    args = ["verify", *ARGS, "--principal", "tester", "--json"]
    for name in ("receipt", "sig", "allowed-signers"):
        path = tmp_path / name
        path.write_bytes(b"unused")
        args.extend(["--" + name, str(path)])
    assert ux.run_cli(args) == 2
    result = capsys.readouterr()
    assert bounded.loads(result.out) == {"valid": False}
    assert (
        result.err.strip()
        == "replay directory must be explicitly configured via --replay-dir or SAFO_KEY_UX_REPLAY_DIR"
    )


def test_verification_has_no_hardware_opt_out() -> None:
    for verify in (ux.verify_receipt, ux.verify_payload_ssh):
        assert "require_hardware_key" not in inspect.signature(verify).parameters


def test_presence_flag() -> None:
    def string(data: bytes) -> bytes:
        return len(data).to_bytes(4) + data

    def armor(flags: int) -> bytes:
        algorithm = string(b"sk-ssh-ed25519@openssh.com")
        public = algorithm + string(bytes(32)) + string(b"ssh:")
        signature = algorithm + string(bytes(64)) + bytes([flags]) + bytes(4)
        wire = (
            b"SSHSIG"
            + (1).to_bytes(4)
            + string(public)
            + string(b"safo-key-ux-v1")
            + string(b"")
            + string(b"sha512")
            + string(signature)
        )
        return b"-----BEGIN SSH SIGNATURE-----\n" + base64.b64encode(wire) + b"\n-----END SSH SIGNATURE-----\n"

    ux._hardware_signature(armor(1))
    with pytest.raises(ux.KeyUxError, match="touch"):
        ux._hardware_signature(armor(0))


@pytest.mark.needs_ssh_keygen
def test_ssh_environment(monkeypatch: pytest.MonkeyPatch, key: Path) -> None:
    from unittest.mock import patch

    for name in ("LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "PYTHONPATH", "PATH"):
        monkeypatch.setenv(name, "untrusted")
    with patch.object(subprocess, "run", wraps=subprocess.run) as run:
        assert ux._ssh(["sign", "-f", str(key)], b"test", 10)
    assert run.call_args.kwargs["env"] == {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "LC_ALL": "C",
        "SSH_ASKPASS_REQUIRE": "never",
    }


@pytest.mark.needs_ssh_keygen
def test_untrusted_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(trust, "_owner_uid", lambda info: 123 if stat.S_ISREG(info.st_mode) else 0)
    with pytest.raises(ux.KeyUxError, match="unsafe ssh-keygen executable"):
        ux._ssh_keygen_bin()


@pytest.mark.parametrize(
    "line",
    [
        b"tester ssh-ed25519 AAAA",
        b"tester ssh-ed25519 AAAA sk-ssh-ed25519@openssh.com",
        b'tester namespaces="safo-key-ux-v1" ssh-ed25519 AAAA sk-ssh-ed25519@openssh.com',
        b"tester cert-authority sk-ssh-ed25519@openssh.com AAAA",
        b'tester namespaces="one,two",cert-authority sk-ssh-ed25519@openssh.com AAAA',
        b"tester sk-ssh-ed25519@openssh.com AAAA",
    ],
)
def test_signer_policy(line: bytes) -> None:
    with pytest.raises(ux.KeyUxError):
        ux._hardware_signers(line)


@pytest.mark.parametrize("algorithm", [b"sk-ssh-ed25519@openssh.com", b"sk-ecdsa-sha2-nistp256@openssh.com"])
def test_signer_options(algorithm: bytes) -> None:
    def string(data: bytes) -> bytes:
        return len(data).to_bytes(4) + data

    public = string(bytes(32)) if algorithm == ux._ED25519 else string(b"nistp256") + string(b"\x04" + bytes(64))
    blob = base64.b64encode(string(algorithm) + public + string(b"ssh:"))
    line = b'# comment\n\ntester,other namespaces="one,two" ' + algorithm + b" " + blob + b" comment"
    ux._hardware_signers(line)
    for prefix in (b"cert-authority ", b'cert-authority,namespaces="one" ', b"ssh-ed25519 AAAA "):
        with pytest.raises(ux.KeyUxError):
            ux._hardware_signers(b"tester " + prefix + algorithm + b" " + blob)
    with pytest.raises(ux.KeyUxError):
        ux._hardware_signers(line + b"\nother ssh-ed25519 AAAA")


@pytest.mark.parametrize("kind", ["link", "writable", "oversized", "symlink", "fifo"])
def test_untrusted_signers(tmp_path: Path, kind: str) -> None:
    path = tmp_path / "signers"
    if kind == "fifo":
        os.mkfifo(path)
    elif kind == "symlink":
        path.symlink_to(tmp_path / "missing")
    else:
        path.write_bytes(bytes(65537) if kind == "oversized" else b"key")
        if kind == "link":
            os.link(path, tmp_path / "alias")
        elif kind == "writable":
            path.chmod(0o620)
    with pytest.raises(ux.KeyUxError):
        ux._signers(path)


@pytest.mark.parametrize("kind", ["symlink", "writable"])
def test_replay_parent(tmp_path: Path, kind: str) -> None:
    parent = tmp_path / "parent"
    if kind == "symlink":
        parent.symlink_to(tmp_path)
    else:
        parent.mkdir()
        parent.chmod(0o777)
    with pytest.raises((ux.KeyUxError, OSError)):
        ux.ReplayStore(parent / "ledger").claim(REQUEST.nonce, 120, 100)
    assert not (parent / "ledger").exists()


def test_ledger_capacity(tmp_path: Path) -> None:
    store = ux.ReplayStore(tmp_path / "ledger")
    store.directory.mkdir(mode=0o700)
    ledger = store.directory / "used.json"
    ledger.write_bytes(bytes(65537))
    ledger.chmod(0o600)
    with pytest.raises(ux.KeyUxError, match="bounded"):
        store.claim(REQUEST.nonce, 200, 100)
    assert ledger.read_bytes() == bytes(65537)
    entries = {f"{i:032x}": 120 for i in range(65535 // 39)}
    original = json.dumps(entries, separators=(",", ":")).encode()
    ledger.write_bytes(original)
    with pytest.raises(ux.KeyUxError, match="full"):
        store.claim(REQUEST.nonce, 200, 120)
    assert ledger.read_bytes() == original
    store.claim(REQUEST.nonce, 200, 121)
    assert bounded.loads(ledger.read_bytes()) == {REQUEST.nonce: 200}


@pytest.mark.parametrize("fifo", ["receipt", "sig"])
def test_fifo_refusal(tmp_path: Path, fifo: str, capsys: pytest.CaptureFixture[str]) -> None:
    args = ["verify", *ARGS, "--principal", "tester", "--allowed-signers", str(tmp_path / "allowed")]
    for name in ("receipt", "sig"):
        path = tmp_path / name
        if name == fifo:
            os.mkfifo(path)
        else:
            path.write_bytes(b"regular")
        args.extend(["--" + name, str(path)])

    def timed_out(*_: object) -> None:
        pytest.fail("blocked opening FIFO")

    previous = signal.signal(signal.SIGALRM, timed_out)
    try:
        signal.alarm(2)
        assert ux.run_cli(args) == 2
        assert "bounded regular file" in capsys.readouterr().err
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def test_verify_uses_private_snapshot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = tmp_path / "allowed"
    source.write_bytes(b"original")
    copies: list[Path] = []

    def inspect(args: list[str], payload: bytes, timeout: int) -> bytes:
        copy = Path(args[args.index("-f") + 1])
        source.write_bytes(b"changed")
        assert copy.read_bytes() == b"original"
        assert stat.S_IMODE(copy.stat().st_mode) == 0o600
        copies.append(copy)
        return b""

    monkeypatch.setattr(ux, "_ssh", inspect)
    monkeypatch.setattr(ux, "_hardware_signers", lambda _: None)
    monkeypatch.setattr(ux, "_hardware_signature", lambda _: None)
    ux.verify_payload_ssh(b"data", b"sig", allowed_signers=source, principal="tester")
    assert len(copies) == 1 and not copies[0].exists()
