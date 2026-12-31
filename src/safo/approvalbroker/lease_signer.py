# SPDX-License-Identifier: Apache-2.0
"""Hardware-backed lease authorization with a separate SSH signature namespace."""

from __future__ import annotations

import argparse
import base64
import hashlib
import os
import re
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from safo import gemini, geminisign, hooks, key_ux
from safo.context import LocalContext
from safo.errors import ConfigError
from safo.modes import approve


class LeaseSigner(Protocol):
    """The store supplies canonical lease bytes and keeps the returned metadata."""

    def sign(self, payload: bytes) -> dict[str, str]: ...
    def verify(self, payload: bytes, meta: dict[str, str]) -> bool: ...


@dataclass(frozen=True)
class Capabilities:
    firmware_generation: str
    ctap23: bool
    algorithms: tuple[str, ...]
    attestation: tuple[str, ...]


def detect_capabilities(comment: str) -> Capabilities:
    """Read optional key-specific inventory hints. These never relax approval policy."""
    fields: dict[str, str] = {}
    for token in comment.split():
        name, _, value = token.partition("=")
        if name in {"firmware", "versions", "extensions", "algorithms", "attestation"}:
            fields[name] = value if name not in fields else ""

    def values(name: str) -> tuple[str, ...]:
        return tuple(item for item in fields.get(name, "").split(",") if re.fullmatch(r"[a-zA-Z0-9_.+-]{1,32}", item))

    firmware = fields.get("firmware") or None
    try:
        tier = key_ux.detect_tier(firmware, versions=values("versions"), extensions=values("extensions"))
    except key_ux.KeyUxError:
        return Capabilities("pre-5.8", False, (), ())
    generation = "pre-5.8"
    if firmware:
        version = tuple(map(int, firmware.split(".")))
        if version >= (5, 8, 0):
            generation = "5.8"
        elif version[:2] == (5, 7):
            generation = "5.7"
    return Capabilities(generation, tier.backend == key_ux.PREVIEW, values("algorithms"), values("attestation"))


def _trust() -> geminisign.Trust:
    if any(approve.trust_path_problem(path) for path in (hooks.MODEL_SIGNERS, hooks.MODEL_REVOKED)):
        raise ValueError("untrusted approval roster or revocation list")
    return geminisign.Trust(hooks.MODEL_SIGNERS, hooks.MODEL_REVOKED)


def _candidates(ctx: LocalContext, deadline: float) -> list[tuple[str, str, geminisign.Enrolled]]:
    args = argparse.Namespace(key=None, agents=None, agents_local=None)
    if not approve._explicit_key(ctx, args):
        return approve._scan_candidates(ctx, args, deadline=deadline, max_handles=approve.GUARD_SCAN_MAX_HANDLES)[0]

    handle = approve._signing_key(ctx, args)
    public = Path(handle if handle.endswith(".pub") else handle + ".pub")
    directory = os.open(public.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        blob = approve._read_pub_blob(directory, public.name)
    finally:
        os.close(directory)
    trust = _trust()
    roster = geminisign.load_roster(trust, enroll_namespace=geminisign.MODEL_APPROVAL_NAMESPACE)
    return [
        (handle, key.label, key)
        for key in roster.keys
        if key.blob == blob and not geminisign.unusable_reason(key, trust, roster)
    ]


def _signed_bytes(meta: dict[str, str]) -> bytes:
    # The digest commits to every byte of the canonical lease, including its nonce and limits.
    return geminisign.canonical(
        {k: meta[k] for k in ("canonical_digest", "firmware_generation", "key_fingerprint")}
    ).encode("ascii")


def _ssh_string(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def _prefix(blob: bytes) -> bytes:
    # SSHSIG v1 through the empty reserved field. Only the hash and signature follow.
    return (
        b"SSHSIG\x00\x00\x00\x01"
        + _ssh_string(blob)
        + _ssh_string(geminisign.LEASE_NAMESPACE.encode("ascii"))
        + _ssh_string(b"")
    )


def _detach(armor: str, blob: bytes) -> str:
    info = geminisign.parse_signature(armor)
    if info.blob != blob or info.namespace != geminisign.LEASE_NAMESPACE:
        raise ValueError("unexpected lease signer or namespace")
    raw = base64.b64decode("".join(armor.strip().splitlines()[1:-1]), validate=True)
    prefix = _prefix(blob)
    if not raw.startswith(prefix):
        raise ValueError("invalid SSH signature header")
    return base64.b64encode(raw[len(prefix) :]).decode("ascii")


def _restore(trust: geminisign.Trust, meta: dict[str, str]) -> str:
    detached = meta["signature"]
    if len(detached) > geminisign.SIGNATURE_BYTES:
        raise ValueError("oversize lease signature")
    tail = base64.b64decode(detached, validate=True)
    if base64.b64encode(tail).decode("ascii") != detached:
        raise ValueError("noncanonical lease signature")
    roster = geminisign.load_roster(trust, enroll_namespace=geminisign.MODEL_APPROVAL_NAMESPACE)
    key = next((k for k in roster.keys if k.hardware and k.fingerprint == meta["key_fingerprint"]), None)
    if key is None or roster.is_revoked(key):
        raise ValueError("lease signer unavailable")
    body = base64.b64encode(_prefix(key.blob) + tail).decode("ascii")
    lines = "\n".join(body[start : start + 70] for start in range(0, len(body), 70))
    return f"-----BEGIN SSH SIGNATURE-----\n{lines}\n-----END SSH SIGNATURE-----\n"


class HardwareSigner:
    """Require an enrolled, currently valid hardware key, user presence and verification."""

    def sign(self, payload: bytes) -> dict[str, str]:
        digest = hashlib.sha256(payload).hexdigest()
        deadline = time.monotonic() + key_ux._timeout()
        ctx = LocalContext(sys.stderr, os.environ, approve._clock())
        try:
            env = approve._signing_environment(
                ctx.env, "lease", digest, "", gui=False, no_gui=True, tty=approve._terminal_available()
            )
            for handle, _, key in _candidates(ctx, deadline):
                if not key.hardware or approve._handle_path_problem(handle):
                    continue
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                meta = {
                    "key_fingerprint": key.fingerprint,
                    "firmware_generation": detect_capabilities(key.comment).firmware_generation,
                    "canonical_digest": digest,
                }
                try:
                    armor = geminisign.sign(
                        handle, _signed_bytes(meta), geminisign.LEASE_NAMESPACE, env, timeout=remaining
                    )
                    meta["signature"] = _detach(armor, key.blob)
                except (gemini.RefusedError, ValueError):
                    continue
                if self.verify(payload, meta):
                    return meta
        except (OSError, ConfigError, gemini.RefusedError, ValueError):
            raise ValueError("hardware signing unavailable") from None
        raise ValueError("no enrolled hardware key signed the lease")

    def verify(self, payload: bytes, meta: dict[str, str]) -> bool:
        if (
            type(meta) is not dict
            or set(meta) != {"key_fingerprint", "firmware_generation", "canonical_digest", "signature"}
            or any(type(value) is not str for value in meta.values())
            or meta["firmware_generation"] not in {"5.7", "5.8", "pre-5.8"}
            or not geminisign.FINGERPRINT.fullmatch(meta["key_fingerprint"])
            or meta["canonical_digest"] != hashlib.sha256(payload).hexdigest()
        ):
            return False
        try:
            trust = _trust()
            verified = geminisign.verify(
                trust, _signed_bytes(meta), _restore(trust, meta), namespace=geminisign.LEASE_NAMESPACE
            )
        except (OSError, ValueError, ConfigError, gemini.RefusedError):
            return False
        return (
            verified.hardware
            and verified.user_present is True
            and verified.user_verified is True
            and verified.fingerprint == meta["key_fingerprint"]
        )
