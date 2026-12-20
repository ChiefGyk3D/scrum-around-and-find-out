# SPDX-License-Identifier: Apache-2.0
"""Terminal review and expiry checks for model approval."""

import datetime as dt
import io
import os
from pathlib import Path
from typing import Any

import pytest

from safo import askpass, cli, geminisign, keyapproval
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


def test_terminal_streams_without_controlling_terminal_use_dialog(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = dt.datetime.now(dt.UTC).replace(microsecond=0)
    store = keyapproval.Store(tmp_path / ".local/state/safo/model-approvals", tmp_path / "s", tmp_path / "r")
    challenge = store.challenge("model-a", "brief", now)
    key = tmp_path / "key"
    key.touch(mode=0o600)
    (tmp_path / "key.pub").touch()
    environments: list[dict[str, str]] = []

    def sign(key: str, payload: bytes, namespace: str, env: dict[str, str]) -> str:
        environments.append(env)
        return "signature"

    original_open = os.open

    def no_controlling_terminal(
        path: str | bytes | os.PathLike[str] | os.PathLike[bytes],
        flags: int,
        *args: Any,
        **kwargs: Any,
    ) -> int:
        if path == "/dev/tty":
            raise OSError("no controlling terminal")
        return original_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", no_controlling_terminal)
    monkeypatch.setattr(askpass, "askpass_path", lambda: "/helper")
    monkeypatch.setattr(askpass, "choose_backend", lambda *args: "zenity")
    monkeypatch.setattr(approve, "_clock", lambda: now)
    monkeypatch.setattr(geminisign, "sign", sign)
    monkeypatch.setattr(keyapproval.Store, "put", lambda self, payload, signature: "id")
    assert (
        cli.main(
            ["approve", challenge.brief_digest[:16]],
            env={"HOME": str(tmp_path), "SAFO_APPROVAL_KEY": str(key), "DISPLAY": ":0"},
            out=Terminal(),
            err=io.StringIO(),
            stdin=Terminal("y\nreason\n"),
            now=now,
        )
        == 0
    )
    assert environments[0]["SSH_ASKPASS_REQUIRE"] == "force"
    assert environments[0]["SSH_ASKPASS"] == "/helper"


def test_terminal_wrapper_has_no_mode_default() -> None:
    import ast

    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    wrapper = next(
        node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name == "no_controlling_terminal"
    )
    assert not wrapper.args.defaults


def test_challenge_diagnostics_and_list(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    now = dt.datetime(2026, 1, 1, tzinfo=dt.UTC)
    store = keyapproval.Store(tmp_path / ".local/state/safo/model-approvals", tmp_path / "s", tmp_path / "r")
    expired = store.challenge("model-a", "old", now)
    pending = store.challenge("model-a", "new", now + dt.timedelta(minutes=10))
    at = now + dt.timedelta(minutes=18)
    env = {"HOME": str(tmp_path)}

    def call(*args: str) -> tuple[int, str, str]:
        out, err = Terminal(), io.StringIO()
        result = cli.main(["approve", *args], env=env, out=out, err=err, stdin=Terminal("n\n"), now=at)
        return result, out.getvalue(), err.getvalue()

    assert f"challenge {expired.id[:8]} expired 3 minutes ago" in call(expired.id)[2]
    assert "no challenge matches that prefix; use --list" in call("f" * 16)[2]
    listed = call("--list")[1]
    assert pending.id in listed and "7 min left" in listed
    assert expired.id in listed and "expired 3 minutes ago" in listed
    monkeypatch.setattr(keyapproval, "digest", lambda model, prompt: "a" * 16 + prompt * 48)
    store.challenge("model-a", "b", at)
    store.challenge("model-a", "c", at)
    assert "use --list and a longer prefix" in call("a" * 16)[2]


def test_latest_selection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    now = dt.datetime(2026, 1, 1, tzinfo=dt.UTC)
    store = keyapproval.Store(tmp_path / ".local/state/safo/model-approvals", tmp_path / "s", tmp_path / "r")
    env = {"HOME": str(tmp_path)}
    monkeypatch.setattr(approve, "_signing_key", lambda *args: "/key")

    def call(at: dt.datetime, *args: str) -> tuple[str, str]:
        out, err = Terminal(), io.StringIO()
        cli.main(["approve", "--latest", *args], env=env, out=out, err=err, stdin=Terminal("n\n"), now=at)
        return out.getvalue(), err.getvalue()

    assert "no pending challenge; use --list" in call(now)[1]
    old = store.challenge("model-a", "old excerpt", now)
    out, err = call(now)
    assert old.id in out and "old excerpt" in out and "declined" in err
    new = store.challenge("model-b", "new excerpt", now + dt.timedelta(minutes=1))
    out, err = call(now + dt.timedelta(minutes=2))
    assert new.id in out and "new excerpt" in out and "declined" in err
    assert "cannot" in call(now, old.id)[1]
    assert "no pending challenge; use --list" in call(now + dt.timedelta(minutes=20))[1]
