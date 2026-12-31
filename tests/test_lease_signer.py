# SPDX-License-Identifier: Apache-2.0
"""Lease signatures through the real roster, SSHSIG parser and revocation checks."""

import base64
import hashlib
import os
from pathlib import Path

import pytest

from geminidata import fake_sk_armor, fake_sk_key
from safo import geminisign
from safo.approvalbroker import lease_signer
from safo.modes import approve


def test_lease_capability_hints() -> None:
    detect = lease_signer.detect_capabilities
    assert detect("enrolled 2026-10-10").firmware_generation == "pre-5.8"
    assert detect("firmware=bad").firmware_generation == "pre-5.8"
    assert detect("firmware=5.7.3").firmware_generation == "5.7"
    assert not detect("firmware=5.7.3").ctap23
    assert detect("firmware=5.10.0").firmware_generation == "5.8"
    assert detect("extensions=previewSign").ctap23
    assert detect("versions=FIDO_2_3").ctap23
    current = detect("firmware=5.8.0 algorithms=ES256,EdDSA,ES384 attestation=packed")
    assert current.ctap23 and current.firmware_generation == "5.8"
    assert current.algorithms == ("ES256", "EdDSA", "ES384")
    assert current.attestation == ("packed",)


def test_lease_hardware_binding_and_revocation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    blob, public = fake_sk_key()
    fingerprint = geminisign.fingerprint_of(blob)
    handle = tmp_path / "handle.pub"
    key = f"sk-ssh-ed25519@openssh.com {public}"
    handle.write_text(key + "\n")
    trust = geminisign.Trust(tmp_path / "roster", tmp_path / "revoked", uid=os.getuid())
    trust.signers.write_text(
        f'# safo: spare require-pin\nspare namespaces="{geminisign.MODEL_APPROVAL_NAMESPACE}" {key} firmware=5.7.1\n'
    )
    trust.revoked.write_text("")
    monkeypatch.setenv("SAFO_APPROVAL_KEY", str(handle))
    monkeypatch.setattr(lease_signer, "_trust", lambda: trust)
    monkeypatch.setattr(geminisign, "read_trust_file", lambda path, uid, what: path.read_bytes())
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(geminisign, "ssh_keygen", lambda: "unused")
    signed: list[bytes] = []

    def sign(path: str, data: bytes, namespace: str, env: object, *, timeout: float) -> str:
        assert path == str(handle) and namespace == "safo-approval-lease-v1" and timeout > 0
        signed.append(data)
        return fake_sk_armor(blob, 5, namespace=namespace)

    def verify(exe: str, line: str, data: bytes, armor: str, *args: object) -> str | None:
        original = fake_sk_armor(blob, 5, namespace=geminisign.LEASE_NAMESPACE)
        return fingerprint if data in signed and armor == original else None

    monkeypatch.setattr(geminisign, "sign", sign)
    monkeypatch.setattr(geminisign, "_ssh_keygen_verify", verify)
    signer = lease_signer.HardwareSigner()
    payload = b'{"scope":["example"]}'
    meta = signer.sign(payload)
    assert meta["canonical_digest"] == hashlib.sha256(payload).hexdigest()
    assert meta["key_fingerprint"] == fingerprint
    assert meta["firmware_generation"] == "5.7"
    assert signer.verify(payload, meta)
    detached = base64.b64decode(meta["signature"], validate=True)
    assert blob not in detached and b"SSHSIG" not in detached
    assert public not in str(meta)
    assert not signer.verify(payload, dict(meta, signature="invalid"))
    with pytest.raises(ValueError):
        lease_signer._detach(fake_sk_armor(blob, 5), blob)
    with pytest.raises(ValueError):
        lease_signer._detach(fake_sk_armor(blob, 5, namespace=geminisign.LEASE_NAMESPACE), fake_sk_key(2)[0])
    assert not signer.verify(payload, dict(meta, firmware_generation="5.8"))
    assert not signer.verify(payload, dict(meta, key_fingerprint="SHA256:" + "A" * 43))
    assert not signer.verify(b"other", dict(meta, canonical_digest=hashlib.sha256(b"other").hexdigest()))
    assert not signer.verify(payload, dict(meta, signature=fake_sk_armor(blob, 5)))
    for flags in (1, 4):
        armor = fake_sk_armor(blob, flags, namespace=geminisign.LEASE_NAMESPACE)
        assert not signer.verify(payload, dict(meta, signature=lease_signer._detach(armor, blob)))
    trust.revoked.write_text(fingerprint + "\n")
    assert not signer.verify(payload, meta)
    with pytest.raises(ValueError):
        signer.sign(payload)
    assert len(signed) == 1
