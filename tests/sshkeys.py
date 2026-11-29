# SPDX-License-Identifier: Apache-2.0
"""Software ed25519 keys in the OpenSSH file format, made in process with the `cryptography` package (a locked dev
dependency through the passkeys extra), so a test needs no OpenSSH client to have a key. What a key made here can and
cannot prove is the same as before: it is a software key, never the hardware key the approvals use."""

from __future__ import annotations

from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def write_ed25519(path: Path, *, comment: str = "") -> Path:
    """Write `path` (private, mode 0600) and `path`.pub (public, mode 0644); return `path`."""
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()
    )
    public = key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    path.write_bytes(private)
    path.chmod(0o600)
    pub = Path(f"{path}.pub")
    pub.write_bytes(public + (f" {comment}".encode() if comment else b"") + b"\n")
    pub.chmod(0o644)
    return path
