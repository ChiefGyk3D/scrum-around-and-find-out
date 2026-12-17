# SPDX-License-Identifier: Apache-2.0
"""Standalone approval previews and single-use OpenSSH security-key receipts."""

from __future__ import annotations

import argparse
import base64
import contextlib
import fcntl
import io
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import NoReturn

from safo import bounded, output

NAMESPACE = "safo-key-ux-v1"
SSH = "fido2_ssh_keygen"
PREVIEW = "ctap23_preview"
_SLUG = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}")
_NONCE = re.compile(r"[0-9a-f]{32}")
_ANSI = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")


class KeyUxError(ValueError):
    """The requested approval cannot be granted."""


@dataclass(frozen=True)
class KeyCapability:
    backend: str
    label: str
    explanation: str


_FIDO = KeyCapability(SSH, "FIDO2 via ssh-keygen", "Use a FIDO2 Ed25519 security key with OpenSSH.")
_CTAP = KeyCapability(
    PREVIEW, "CTAP 2.3 previewSign", "Prefer CTAP 2.3 action signing. Stage 1 signs via FIDO2 OpenSSH."
)


def select_backend(
    firmware: str | None,
    *,
    ctap_versions: Sequence[str] = (),
    extensions: Sequence[str] = (),
    prefer_ctap23: bool = True,
) -> KeyCapability:
    recent = False
    if firmware is not None:
        if not re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}", firmware):
            raise KeyUxError("expected firmware major.minor.patch")
        recent = tuple(map(int, firmware.split("."))) >= (5, 8, 0)
    if prefer_ctap23 and (recent or "FIDO_2_3" in ctap_versions or "previewSign" in extensions):
        return _CTAP
    return _FIDO


def detect_tier(
    firmware: str | tuple[int, int, int] | None = None, *, versions: Sequence[str] = (), extensions: Sequence[str] = ()
) -> KeyCapability:
    version = ".".join(map(str, firmware)) if isinstance(firmware, tuple) else firmware
    return select_backend(version, ctap_versions=versions, extensions=extensions)


def _timeout() -> int:
    try:
        return min(60, max(5, int(os.environ.get("SAFO_GUARD_TIMEOUT", "20"))))
    except ValueError:
        return 20


@dataclass(frozen=True)
class ApprovalRequest:
    action: str
    target: str
    target_digest: str
    scope: str
    ttl_seconds: int = 120
    nonce: str = field(default_factory=lambda: secrets.token_hex(16))

    def __post_init__(self) -> None:
        for name in ("action", "scope", "target", "target_digest", "nonce"):
            if not isinstance(getattr(self, name), str):
                raise KeyUxError(f"invalid {name}")
        if not _SLUG.fullmatch(self.action) or not _SLUG.fullmatch(self.scope):
            raise KeyUxError("invalid action or scope")
        if len(self.target) > 1024:
            raise KeyUxError("target too long")
        target = "".join(c for c in _ANSI.sub("", self.target) if c.isprintable()).strip()
        if not 1 <= len(target) <= 160:
            raise KeyUxError("target must contain 1 to 160 printable characters")
        object.__setattr__(self, "target", target)
        if not re.fullmatch(r"[0-9a-fA-F]{64}", self.target_digest) or not _NONCE.fullmatch(self.nonce):
            raise KeyUxError("invalid digest or nonce")
        if type(self.ttl_seconds) is not int or not 15 <= self.ttl_seconds <= 900:
            raise KeyUxError("TTL must be 15 to 900 seconds")


def format_prompt(request: ApprovalRequest, capability: KeyCapability = _FIDO) -> str:
    timeout = min(_timeout(), request.ttl_seconds)
    return (
        f"APPROVE {request.action} on {request.target} [scope={request.scope}, digest={request.target_digest[:12]}]\n"
        f"Touch security key within {timeout}s ({capability.label}; single-use, expires in {request.ttl_seconds}s)"
    )


def _canonical(data: object) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def _parse(data: bytes) -> dict[str, object]:
    try:
        obj = bounded.loads(data, 65_536)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise KeyUxError("invalid JSON") from exc
    if not isinstance(obj, dict) or _canonical(obj) != data:
        raise KeyUxError("noncanonical JSON")
    if any(isinstance(v, float) for v in obj.values()):
        raise KeyUxError("invalid JSON")
    return obj


@dataclass(frozen=True)
class ApprovalReceipt:
    backend: str
    action: str
    target: str
    target_digest: str
    scope: str
    nonce: str
    issued_at: int
    expires_at: int
    schema: int = 1

    def canonical(self) -> bytes:
        return _canonical(asdict(self))


def issue_receipt(request: ApprovalRequest, *, now: int | None = None) -> ApprovalReceipt:
    issued = int(time.time()) if now is None else now
    return ApprovalReceipt(
        SSH,
        request.action,
        request.target,
        request.target_digest,
        request.scope,
        request.nonce,
        issued,
        issued + request.ttl_seconds,
    )


def _hardware_signature(signature: bytes) -> None:
    """Check the SSHSIG key type and signed user-presence flag. OpenSSH verifies the signature itself."""
    lines = signature.strip().splitlines()
    if len(lines) < 3 or lines[0] != b"-----BEGIN SSH SIGNATURE-----" or lines[-1] != b"-----END SSH SIGNATURE-----":
        raise KeyUxError("invalid SSH signature")
    wire = io.BytesIO(base64.b64decode(b"".join(lines[1:-1]), validate=True))

    def string(stream: io.BytesIO) -> bytes:
        size = stream.read(4)
        length = int.from_bytes(size)
        data = stream.read(length)
        if len(size) != 4 or len(data) != length:
            raise KeyUxError("invalid SSH signature")
        return data

    if wire.read(10) != b"SSHSIG\x00\x00\x00\x01":
        raise KeyUxError("invalid SSH signature")
    public = io.BytesIO(string(wire))
    namespace = string(wire)
    string(wire)  # reserved
    string(wire)  # hash algorithm
    signed = io.BytesIO(string(wire))
    algorithm = b"sk-ssh-ed25519@openssh.com"
    if namespace != NAMESPACE.encode() or string(public) != algorithm or string(signed) != algorithm:
        raise KeyUxError("expected a FIDO2 Ed25519 signature in the approval namespace")
    if len(string(signed)) != 64 or wire.read(1):
        raise KeyUxError("invalid SSH signature")
    if not int.from_bytes(signed.read(1)) & 1:
        raise KeyUxError("security key touch required")
    if len(signed.read()) != 4:  # authenticator counter
        raise KeyUxError("invalid SSH counter")


def _ssh_keygen_bin() -> str:
    found = shutil.which("ssh-keygen", path="/usr/local/bin:/usr/bin:/bin")
    if not found:
        raise KeyUxError("ssh-keygen not found in trusted system directories")
    return found


def _ssh(args: list[str], payload: bytes, timeout: int) -> bytes:
    binary = _ssh_keygen_bin()
    try:
        result = subprocess.run(  # noqa: S603 - trusted system binary and argument list
            [binary, "-Y", *args, "-n", NAMESPACE],
            input=payload,
            capture_output=True,
            shell=False,
            timeout=timeout,
            check=True,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise KeyUxError("ssh-keygen failed or timed out") from exc
    return result.stdout


def sign_payload_ssh(payload: bytes, key: Path, *, ttl_seconds: int = 900) -> bytes:
    signature = _ssh(["sign", "-f", str(key)], payload, min(_timeout(), ttl_seconds))
    _hardware_signature(signature)
    return signature


def _new_file(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
    except OSError:
        path.unlink()
        raise


def verify_payload_ssh(payload: bytes, signature: bytes, *, allowed_signers: Path, principal: str) -> None:
    _hardware_signature(signature)
    with tempfile.TemporaryDirectory() as folder:
        sig_path = Path(folder) / "receipt.sig"
        _new_file(sig_path, signature)
        _ssh(["verify", "-f", str(allowed_signers), "-I", principal, "-s", str(sig_path)], payload, _timeout())


@contextlib.contextmanager
def _private_fd(name: str | Path, flags: int, directory: int | None = None) -> Iterator[int]:
    fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=directory)
    try:
        info = os.fstat(fd)
        mode = (stat.S_IFDIR | 0o700) if flags & os.O_DIRECTORY else (stat.S_IFREG | 0o600)
        if info.st_uid != os.geteuid() or info.st_mode != mode:
            raise KeyUxError("unsafe replay store ownership or permissions")
        yield fd
    finally:
        os.close(fd)


@dataclass(frozen=True)
class ReplayStore:
    directory: Path

    def claim(self, nonce: str, expires_at: int, now: int | None = None) -> None:
        self.directory.mkdir(mode=0o700, exist_ok=True)
        # Lock the directory inode, which survives replacement of the ledger.
        with _private_fd(self.directory, os.O_RDONLY | os.O_DIRECTORY) as root:
            for _ in range(100):
                try:
                    fcntl.flock(root, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    time.sleep(0.01)
            else:
                raise KeyUxError("replay store busy")
            if now is None:
                now = int(time.time())
            if now > expires_at:
                raise KeyUxError("receipt expired")
            name = "used.json"
            entries: dict[str, object] = {}
            try:
                with _private_fd(name, os.O_RDONLY, root) as fd, os.fdopen(fd, "rb", closefd=False) as handle:
                    entries = _parse(handle.read())
            except FileNotFoundError:
                pass
            active: dict[str, int] = {}
            for token, expiry in entries.items():
                if not _NONCE.fullmatch(token) or type(expiry) is not int or expiry < 0:
                    raise KeyUxError("invalid replay ledger")
                if expiry >= now:
                    active[token] = expiry
            if nonce in active:
                raise KeyUxError("receipt already used")
            active[nonce] = expires_at
            temp = secrets.token_hex(16) + ".tmp"
            with _private_fd(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, root) as fd:
                try:
                    with os.fdopen(fd, "wb", closefd=False) as handle:
                        handle.write(_canonical(active))
                    os.fsync(fd)
                    os.replace(temp, name, src_dir_fd=root, dst_dir_fd=root)
                    os.fsync(root)
                finally:
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(temp, dir_fd=root)


def verify_receipt(
    receipt_bytes: bytes,
    sig_bytes: bytes,
    *,
    expected_action: str,
    expected_target_digest: str,
    expected_scope: str,
    allowed_signers: Path,
    principal: str,
    replay_dir: Path,
    now: int | None = None,
) -> ApprovalReceipt:
    if len(receipt_bytes) > 8192 or len(sig_bytes) > 16384:
        raise KeyUxError("oversized approval")
    obj = _parse(receipt_bytes)
    issued, expires = obj.get("issued_at"), obj.get("expires_at")
    if type(issued) is not int or type(expires) is not int or issued < 0:
        raise KeyUxError("invalid timestamps")
    if (obj.get("action"), obj.get("target_digest"), obj.get("scope")) != (
        expected_action,
        expected_target_digest,
        expected_scope,
    ):
        raise KeyUxError("approval does not match request")
    target, nonce = obj.get("target"), obj.get("nonce")
    if not isinstance(target, str) or not isinstance(nonce, str):
        raise KeyUxError("missing target or nonce")
    request = ApprovalRequest(expected_action, target, expected_target_digest, expected_scope, expires - issued, nonce)
    receipt = issue_receipt(request, now=issued)
    if receipt.canonical() != receipt_bytes:
        raise KeyUxError("invalid receipt schema or backend")

    current = int(time.time()) if now is None else now
    if issued > current + 30 or current > expires:
        raise KeyUxError("receipt expired or not yet valid")
    verify_payload_ssh(receipt_bytes, sig_bytes, allowed_signers=allowed_signers, principal=principal)
    ReplayStore(replay_dir).claim(nonce, expires, now)
    return receipt


class _Parser(argparse.ArgumentParser):
    def _print_message(self, message: str | None, file: object = None) -> None:
        for line in (message or "").split("\n"):
            if line:
                output.write(sys.stderr if file is None else sys.stdout, line)

    def error(self, message: str) -> NoReturn:
        raise KeyUxError(message)


def _parser() -> _Parser:
    parser = _Parser(prog="safo-key-ux")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("detect", "prompt", "sign", "verify"):
        sub = commands.add_parser(name, allow_abbrev=False)
        if name != "verify":
            sub.add_argument("--firmware")
            sub.add_argument("--ctap-version", action="append", default=[])
            sub.add_argument("--extension", action="append", default=[])
        if name != "detect":
            for arg in ("action", "digest", "scope"):
                sub.add_argument("--" + arg, required=True)
        if name in ("detect", "verify"):
            sub.add_argument("--json", action="store_true")
        else:
            sub.add_argument("--target", required=True)
            sub.add_argument("--ttl", type=int, default=120)
        if name == "sign":
            sub.add_argument("--key", type=Path, required=True)
            sub.add_argument("--out", type=Path, required=True)
        if name == "verify":
            for arg in ("receipt", "sig", "allowed-signers", "replay-dir"):
                sub.add_argument("--" + arg, type=Path, required=True)
            sub.add_argument("--principal", required=True)
    return parser


def _read(path: Path, limit: int) -> bytes:
    with path.open("rb") as handle:
        return handle.read(limit + 1)


def run_cli(argv: Sequence[str] | None = None) -> int:
    args = None
    try:
        args = _parser().parse_args(argv)
        if args.command == "verify":
            verify_receipt(
                _read(args.receipt, 8192),
                _read(args.sig, 16384),
                expected_action=args.action,
                expected_target_digest=args.digest,
                expected_scope=args.scope,
                allowed_signers=args.allowed_signers,
                principal=args.principal,
                replay_dir=args.replay_dir,
            )
            output.write(sys.stdout, '{"valid":true}' if args.json else "Approval verified and consumed")
            return 0
        tier = select_backend(
            args.firmware,
            ctap_versions=args.ctap_version,
            extensions=args.extension,
        )
        if args.command == "detect":
            output.write(sys.stdout, json.dumps(asdict(tier)) if args.json else f"{tier.backend}: {tier.explanation}")
            return 0
        request = ApprovalRequest(args.action, args.target, args.digest, args.scope, args.ttl)
        for line in format_prompt(request, tier if args.command == "prompt" else _FIDO).splitlines():
            output.write(sys.stdout, line)
        if args.command == "sign":
            sys.stdout.flush()
            receipt = issue_receipt(request)
            data = receipt.canonical()
            signature = sign_payload_ssh(data, args.key, ttl_seconds=request.ttl_seconds)
            _new_file(args.out, data)
            try:
                _new_file(Path(str(args.out) + ".sig"), signature)
            except OSError:
                args.out.unlink()
                raise
        return 0
    except (ValueError, OSError) as exc:
        if args and getattr(args, "json", False):
            output.write(sys.stdout, '{"valid":false}' if args.command == "verify" else '{"error":"invalid firmware"}')
        output.write(sys.stderr, str(exc))
        return 2


if __name__ == "__main__":
    sys.exit(run_cli())
