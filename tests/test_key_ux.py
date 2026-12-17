# SPDX-License-Identifier: Apache-2.0
"""Standalone key approval behavior and offline OpenSSH round trips."""

import base64
import json
import stat
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

import pytest

from safo import key_ux as ux

DIGEST = "ab" * 32
REQUEST = ux.ApprovalRequest("deploy", "build", DIGEST, "stage")
ARGS = ["--action", "deploy", "--digest", DIGEST, "--scope", "stage"]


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


@pytest.mark.parametrize(("timeout", "expected"), [("bad", 20), ("1", 5), ("70", 60)])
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
    assert json.loads(ledger.read_bytes()) == {"1" * 32: 150}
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
    assert data == json.dumps(json.loads(data), sort_keys=True, separators=(",", ":")).encode()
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


def test_cli(capsys: pytest.CaptureFixture[str]) -> None:
    assert ux.run_cli(["detect", "--json", "--firmware", "5.8.0"]) == 0
    assert json.loads(capsys.readouterr().out)["backend"] == "ctap23_preview"
    assert ux.run_cli(["prompt", *ARGS, "--target", "build"]) == 0
    assert len(capsys.readouterr().out.splitlines()) == 2
    assert ux.run_cli(["prompt", *ARGS, "--target", "build", "--ttl", "1"]) == 2
    assert ux.run_cli(["verify"]) == 2


@pytest.mark.needs_ssh_keygen
def test_cli_sign_verify(
    key: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(ux, "_hardware_signature", lambda _: None)
    out = tmp_path / "approval"
    sig = out.with_suffix(".sig")
    assert (
        ux.run_cli(["sign", *ARGS, "--firmware", "5.8.0", "--target", "build", "--key", str(key), "--out", str(out)])
        == 0
    )
    assert len(capsys.readouterr().out.splitlines()) == 2
    assert json.loads(out.read_bytes())["backend"] == "fido2_ssh_keygen"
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
        "--replay-dir",
        str(tmp_path / "ledger"),
        "--json",
    ]
    assert ux.run_cli(args) == 0
    assert json.loads(capsys.readouterr().out) == {"valid": True}
    assert ux.run_cli(args) == 2
    assert "receipt already used" in capsys.readouterr().err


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
