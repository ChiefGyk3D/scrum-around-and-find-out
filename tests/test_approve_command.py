# SPDX-License-Identifier: Apache-2.0
"""Terminal review and expiry checks for model approval."""

import datetime as dt
import io
from pathlib import Path

import pytest

from safo import cli, geminisign, keyapproval
from safo.modes import approve


class Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


def test_output_must_be_terminal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    now = dt.datetime.now(dt.UTC).replace(microsecond=0)
    store = keyapproval.Store(tmp_path / ".local/state/safo/model-approvals", tmp_path / "s", tmp_path / "r")
    challenge = store.challenge("model-a", "brief", now)
    signed: list[bool] = []

    def sign(*args: object) -> str:
        signed.append(True)
        return "signature"

    monkeypatch.setattr(geminisign, "sign", sign)
    result = cli.main(
        ["approve", challenge.id],
        env={"HOME": str(tmp_path), "SAFO_APPROVAL_KEY": "/key"},
        out=io.StringIO(),
        err=io.StringIO(),
        stdin=Terminal("y\nreason\n"),
        now=now,
    )
    assert result != 0 and not signed


def test_expiry_during_signing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    now = dt.datetime.now(dt.UTC).replace(microsecond=0)
    store = keyapproval.Store(tmp_path / ".local/state/safo/model-approvals", tmp_path / "s", tmp_path / "r")
    challenge = store.challenge("model-a", "brief", now)
    times = iter([now + dt.timedelta(minutes=14), now + dt.timedelta(minutes=15)])
    monkeypatch.setattr(approve, "_clock", lambda: next(times), raising=False)
    monkeypatch.setattr(geminisign, "sign", lambda *a: "signature")
    result = cli.main(
        ["approve", challenge.id],
        env={"HOME": str(tmp_path), "SAFO_APPROVAL_KEY": "/key"},
        out=Terminal(),
        err=io.StringIO(),
        stdin=Terminal("y\nreason\n"),
        now=now,
    )
    assert result != 0
    assert not any((store.directory / p).is_file() for p in store.directory.iterdir())


def test_prefix_resolution_and_fresh_lifetime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    now = dt.datetime.now(dt.UTC).replace(microsecond=0)
    store = keyapproval.Store(tmp_path / ".local/state/safo/model-approvals", tmp_path / "s", tmp_path / "r")
    monkeypatch.setattr(keyapproval, "digest", lambda model, prompt: "a" * 16 + prompt * 48)
    first = store.challenge("model-a", "b", now)
    store.challenge("model-a", "c", now)
    signed: list[bytes] = []

    def sign(key: str, payload: bytes, *args: object) -> str:
        signed.append(payload)
        return "signature"

    monkeypatch.setattr(geminisign, "sign", sign)
    monkeypatch.setattr(approve, "_clock", lambda: now + dt.timedelta(minutes=10))
    env = {"HOME": str(tmp_path)}
    for ident in (first.id, "a" * 11, "f" * 16):
        err = io.StringIO()
        assert (
            cli.main(["approve", ident], env=env, out=Terminal(), err=err, stdin=Terminal("y\nreason\n"), now=now) != 0
        )
        assert "--list" in err.getvalue()
    key = tmp_path / "key"
    key.touch(mode=0o600)
    (tmp_path / "key.pub").touch()
    env["SAFO_APPROVAL_KEY"] = str(key)
    assert (
        cli.main(
            ["approve", first.brief_digest[:17]],
            env=env,
            out=Terminal(),
            err=io.StringIO(),
            stdin=Terminal("y\nreason\n"),
            now=now,
        )
        == 0
    )
    record = keyapproval.parse(signed[0].decode())
    assert record.created == now + dt.timedelta(minutes=10)
    assert record.expires_at == now + dt.timedelta(minutes=15)


def test_record_expiry_uses_shared_lifetime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    import json

    now = dt.datetime.now(dt.UTC).replace(microsecond=0)
    store = keyapproval.Store(tmp_path / ".local/state/safo/model-approvals", tmp_path / "s", tmp_path / "r")
    challenge = store.challenge("model-a", "brief", now)
    key = tmp_path / "key"
    key.touch(mode=0o600)
    (tmp_path / "key.pub").touch()
    signed: list[bytes] = []
    monkeypatch.setattr(keyapproval, "CHALLENGE_LIFE_MINUTES", 30)
    monkeypatch.setattr(approve, "_clock", lambda: now)

    def sign(key: str, payload: bytes, *args: object) -> str:
        signed.append(payload)
        return "signature"

    monkeypatch.setattr(geminisign, "sign", sign)
    monkeypatch.setattr(keyapproval.Store, "put", lambda self, payload, signature: "id")
    assert (
        cli.main(
            ["approve", challenge.brief_digest[:16]],
            env={"HOME": str(tmp_path), "SAFO_APPROVAL_KEY": str(key)},
            out=Terminal(),
            err=io.StringIO(),
            stdin=Terminal("y\nreason\n"),
            now=now,
        )
        == 0
    )
    assert json.loads(signed[0])["expires_at"] == (now + dt.timedelta(minutes=30)).isoformat().replace("+00:00", "Z")
