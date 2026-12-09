# SPDX-License-Identifier: Apache-2.0
"""Read-only model key listing."""

import base64
import io
from pathlib import Path

import pytest

from safo import cli, gemini, geminisign, hooks


def _key(byte: int) -> tuple[str, str]:
    def field(data: bytes) -> bytes:
        return len(data).to_bytes(4, "big") + data

    blob = field(b"ssh-ed25519") + field(bytes([byte]) * 32)
    return base64.b64encode(blob).decode(), geminisign.fingerprint_of(blob)


def test_keys_list_and_failures(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    first, fp1 = _key(1)
    second, fp2 = _key(2)
    signers, revoked = tmp_path / "signers", tmp_path / "revoked"
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", signers)
    monkeypatch.setattr(hooks, "MODEL_REVOKED", revoked)
    namespace = geminisign.MODEL_APPROVAL_NAMESPACE
    roster = (
        f'# safo: one require-pin\n# safo: two require-pin\none namespaces="{namespace}" '
        f'ssh-ed25519 {first} 2026-12-08\ntwo namespaces="{namespace}" ssh-ed25519 {second}\n'
    )
    files = {signers: roster.encode(), revoked: (fp2 + "\n").encode()}

    def read(path: Path, uid: int, what: str) -> bytes:
        assert uid == 0
        assert what in ("allowed-signers file", "revocation list")
        if path not in files:
            raise gemini.RefusedError("private detail")
        return files[path]

    monkeypatch.setattr(geminisign, "read_trust_file", read)

    def run() -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        code = cli.main(["approve", "keys", "list"], env={"HOME": str(tmp_path)}, out=out, err=err)
        return code, out.getvalue(), err.getvalue()

    assert run() == (0, f"one {fp1} active 2026-12-08\ntwo {fp2} revoked unknown\n", "")
    files[signers] = b""
    assert run() == (0, "", "")
    del files[signers]
    code, out, err = run()
    assert code != 0 and out == "" and "model key roster unavailable" in err and "private detail" not in err
    files[signers] = b"malformed\n"
    code, out, err = run()
    assert code != 0 and out == "" and "model key roster unavailable" in err
    files[signers] = roster.encode()

    def wrong_owner(path: Path, uid: int, what: str) -> bytes:
        raise gemini.RefusedError("wrong owner")

    monkeypatch.setattr(geminisign, "read_trust_file", wrong_owner)
    code, out, err = run()
    assert code != 0 and out == "" and "model key roster unavailable" in err
