# SPDX-License-Identifier: Apache-2.0
"""The model approval record accepts only the exact signed representation."""

from pathlib import Path

import pytest

from safo import geminisign, keyapproval
from safo.gemini import RefusedError


def test_record_requires_exact_canonical_ascii() -> None:
    record = {
        "version": 1,
        "purpose": geminisign.MODEL_APPROVAL_NAMESPACE,
        "model": "model-a",
        "brief_digest": "a" * 64,
        "reason_sha256": "b" * 64,
        "created": "2026-12-06T12:00:00Z",
        "expires_at": "2026-12-06T12:15:00Z",
        "nonce": "c" * 32,
    }
    text = geminisign.canonical(record)
    assert keyapproval.parse(text).model == "model-a"
    with pytest.raises(ValueError):
        keyapproval.parse(geminisign.canonical({**record, "session": "session-a"}))
    for bad in (text + " ", text.replace('"version":1', '"version":true'), text.replace("model-a", "modél-a")):
        with pytest.raises(ValueError):
            keyapproval.parse(bad)


def test_model_approval_store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import datetime as dt

    now = dt.datetime(2026, 12, 6, 12, 1, tzinfo=dt.UTC)
    payload = geminisign.canonical(
        {
            "version": 1,
            "purpose": geminisign.MODEL_APPROVAL_NAMESPACE,
            "model": "model-a",
            "brief_digest": "a" * 64,
            "reason_sha256": "b" * 64,
            "created": "2026-12-06T12:00:00Z",
            "expires_at": "2026-12-06T12:15:00Z",
            "nonce": "c" * 32,
        }
    )
    monkeypatch.setattr(
        geminisign, "verify", lambda *args, **kwargs: geminisign.Verified("key", "fp", "sk", True, True, True)
    )
    store = keyapproval.Store(tmp_path, tmp_path / "signers", tmp_path / "revoked")
    ident = store.put(payload, "signature")
    assert store.find_valid("model-b", "a" * 64, now) is None
    assert store.find_valid("model-a", "b" * 64, now) is None
    (tmp_path / keyapproval.USED_LOG).write_text("f" * 32 + "\n")
    (tmp_path / keyapproval.USED_LOG).chmod(0o600)
    approval = store.find_valid("model-a", "a" * 64, now)
    assert approval is not None
    assert approval.id == ident
    assert approval.signer == "key"
    assert store.consume(ident)
    assert not store.consume(ident)
    assert store.find_valid("model-a", "a" * 64, now) is None


def test_store_refuses_untrusted_and_unsafe_entries(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import datetime as dt
    import os

    now = dt.datetime(2026, 12, 6, 12, 1, tzinfo=dt.UTC)
    payload = geminisign.canonical(
        {
            "version": 1,
            "purpose": geminisign.MODEL_APPROVAL_NAMESPACE,
            "model": "model-a",
            "brief_digest": "a" * 64,
            "reason_sha256": "b" * 64,
            "created": "2026-12-06T12:00:00Z",
            "expires_at": "2026-12-06T12:15:00Z",
            "nonce": "d" * 32,
        }
    )
    store = keyapproval.Store(tmp_path, tmp_path / "signers", tmp_path / "revoked")
    ident = store.put(payload, "signature")
    monkeypatch.setattr(
        geminisign, "verify", lambda *a, **k: geminisign.Verified("k", "f", "software", False, None, None)
    )
    assert store.find_valid("model-a", "a" * 64, now) is None
    monkeypatch.setattr(geminisign, "verify", lambda *a, **k: geminisign.Verified("k", "f", "sk", True, True, False))
    assert store.find_valid("model-a", "a" * 64, now) is None
    monkeypatch.setattr(geminisign, "verify", lambda *a, **k: geminisign.Verified("k", "f", "sk", True, True, True))
    os.link(tmp_path / ident, tmp_path / "linked")
    assert store.find_valid("model-a", "a" * 64, now) is None


def test_store_expiry_corruption_revocation_and_race(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import datetime as dt
    from concurrent.futures import ThreadPoolExecutor

    now = dt.datetime(2026, 12, 6, 12, 1, tzinfo=dt.UTC)
    payload = geminisign.canonical(
        {
            "version": 1,
            "purpose": geminisign.MODEL_APPROVAL_NAMESPACE,
            "model": "model-a",
            "brief_digest": "a" * 64,
            "reason_sha256": "b" * 64,
            "created": "2026-12-06T12:00:00Z",
            "expires_at": "2026-12-06T12:15:00Z",
            "nonce": "e" * 32,
        }
    )
    store = keyapproval.Store(tmp_path, tmp_path / "signers", tmp_path / "revoked")
    ident = store.put(payload, "signature")
    (tmp_path / ("f" * 32)).write_text("broken")
    (tmp_path / ("a" * 32)).symlink_to(tmp_path / ident)

    def revoked(*args: object, **kwargs: object) -> None:
        raise RefusedError("revoked")

    monkeypatch.setattr(geminisign, "verify", revoked)
    assert store.find_valid("model-a", "a" * 64, now) is None
    monkeypatch.setattr(geminisign, "verify", lambda *a, **k: geminisign.Verified("k", "f", "sk", True, True, True))
    assert store.find_valid("model-a", "a" * 64, now + dt.timedelta(minutes=15)) is None
    approval = store.find_valid("model-a", "a" * 64, now)
    assert approval is not None
    assert approval.id == ident
    with ThreadPoolExecutor(max_workers=2) as executor:
        assert sorted(executor.map(store.consume, [ident, ident])) == [False, True]
    assert (tmp_path / keyapproval.USED_LOG).read_text().splitlines() == [ident]
    with pytest.raises(ValueError):
        store.put(payload, "signature")


def test_approve_terminal_guard_and_signed_record(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import datetime as dt
    import hashlib
    import io

    from safo import cli

    class Terminal(io.StringIO):
        def isatty(self) -> bool:
            return True

    signed: list[tuple[str, bytes, str]] = []

    def sign(key: str, payload: bytes, namespace: str, env: object) -> str:
        signed.append((key, payload, namespace))
        return "stand-in signature"

    monkeypatch.setattr(geminisign, "sign", sign)
    from safo.modes import approve

    monkeypatch.setattr(approve, "_clock", lambda: dt.datetime(2026, 12, 6, 12, tzinfo=dt.UTC))
    (tmp_path / "key").touch()
    (tmp_path / "key.pub").touch()
    env = {"HOME": str(tmp_path), "SAFO_APPROVAL_KEY": str(tmp_path / "key")}
    now = dt.datetime(2026, 12, 6, 12, tzinfo=dt.UTC)
    out, err = Terminal(), io.StringIO()
    store = keyapproval.Store(
        tmp_path / ".local/state/safo/model-approvals", tmp_path / "signers", tmp_path / "revoked"
    )
    challenge = store.challenge("model-a", "issue: example\nhello\\nworld\x1b\r", now)
    assert "\\u001b" in challenge.excerpt
    assert cli.main(["approve", "--list"], env=env, out=out, err=err, now=now + dt.timedelta(minutes=2)) == 0
    assert out.getvalue().strip() == f"{challenge.id} model-a {challenge.brief_digest[:16]} 2 minutes"
    out.seek(0)
    out.truncate()
    assert cli.main(["approve", challenge.id], env=env, out=out, err=err, stdin=io.StringIO(), now=now) != 0
    assert not signed
    assert cli.main(["approve", challenge.id], env=env, out=out, err=err, stdin=Terminal("y\nbrief\n"), now=now) == 0
    assert "issue: example\n    hello\n    world\\u001b\\r" in out.getvalue()
    assert challenge.issue in out.getvalue()
    record = keyapproval.parse(signed[0][1].decode("ascii"))
    assert record.reason_sha256 == hashlib.sha256(b"brief").hexdigest()
    assert record.brief_digest == challenge.brief_digest
    assert signed[0][2] == geminisign.MODEL_APPROVAL_NAMESPACE
    assert record.nonce in out.getvalue() and "stand-in signature" not in out.getvalue()
    assert (tmp_path / ".local/state/safo/model-approvals" / record.nonce).is_file()
    assert not store.challenges(now + dt.timedelta(minutes=15))


def test_replay_refused_after_marker_deleted_and_record_restored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import datetime as dt

    now = dt.datetime(2026, 12, 6, 12, 1, tzinfo=dt.UTC)
    payload = geminisign.canonical(
        {
            "version": 1,
            "purpose": geminisign.MODEL_APPROVAL_NAMESPACE,
            "model": "model-a",
            "brief_digest": "a" * 64,
            "reason_sha256": "b" * 64,
            "created": "2026-12-06T12:00:00Z",
            "expires_at": "2026-12-06T12:15:00Z",
            "nonce": "c" * 32,
        }
    )
    monkeypatch.setattr(geminisign, "verify", lambda *a, **k: geminisign.Verified("k", "f", "sk", True, True, True))
    store = keyapproval.Store(tmp_path, tmp_path / "signers", tmp_path / "revoked")
    ident = store.put(payload, "signature")
    saved = (tmp_path / ident).read_bytes()
    assert store.consume(ident)
    (tmp_path / "consumed" / ident).unlink()
    (tmp_path / ident).write_bytes(saved)
    (tmp_path / ident).chmod(0o600)
    assert store.find_valid("model-a", "a" * 64, now) is None


def test_used_log_safety_and_rotation(tmp_path: Path) -> None:
    import datetime as dt

    store = keyapproval.Store(tmp_path, tmp_path / "signers", tmp_path / "revoked")
    log = tmp_path / keyapproval.USED_LOG
    now = dt.datetime.now(dt.UTC)
    log.symlink_to(tmp_path / "missing")
    with pytest.raises(keyapproval.StoreUnavailable):
        store.find_valid("model-a", "a" * 64, now)
    log.unlink()
    log.mkdir()
    with pytest.raises(keyapproval.StoreUnavailable):
        store.find_valid("model-a", "a" * 64, now)
    log.rmdir()
    log.write_bytes(b"x" * keyapproval.USED_LOG_CAP)
    log.chmod(0o600)
    with store._directory() as fd:
        store._used_append(fd, "a" * 32)
        assert store._used_read(fd) == frozenset({"a" * 32})
    assert (tmp_path / (keyapproval.USED_LOG + ".1")).stat().st_size == keyapproval.USED_LOG_CAP
    log.chmod(0)
    with pytest.raises(keyapproval.StoreUnavailable):
        store.find_valid("model-a", "a" * 64, now)


def test_damaged_nonce_log_fails_closed(tmp_path: Path) -> None:
    store = keyapproval.Store(tmp_path, tmp_path / "signers", tmp_path / "revoked")
    log = tmp_path / keyapproval.USED_LOG
    for data in (b"bad\n", b"a" * 32, b"a" * 64 + b"\n"):
        log.write_bytes(data)
        log.chmod(0o600)
        with store._directory() as fd, pytest.raises(keyapproval.StoreUnavailable):
            store._used_read(fd)


def test_nonce_rotation_before_overflow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(keyapproval, "USED_LOG_CAP", 65)
    store = keyapproval.Store(tmp_path, tmp_path / "signers", tmp_path / "revoked")
    with store._directory() as fd:
        store._used_append(fd, "a" * 32)
        store._used_append(fd, "b" * 32)
        assert store._used_read(fd) == frozenset({"b" * 32})


def test_challenge_digest_collisions_preserved(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import datetime as dt

    store = keyapproval.Store(tmp_path, tmp_path / "signers", tmp_path / "revoked")
    monkeypatch.setattr(keyapproval, "digest", lambda model, prompt: "a" * 12 + prompt * 52)
    now = dt.datetime.now(dt.UTC)
    first = store.challenge("model-a", "b", now)
    second = store.challenge("model-a", "c", now)
    assert len(first.id) == 16
    assert {item.brief_digest for item in store.challenges(now)} == {first.brief_digest, second.brief_digest}


def test_approve_missing_key_before_prompt(tmp_path: Path) -> None:
    import datetime as dt
    import io

    from safo import cli

    class Terminal(io.StringIO):
        def isatty(self) -> bool:
            return True

        def readline(self, *args: object, **kwargs: object) -> str:  # type: ignore[override]
            raise AssertionError("prompt called before key validation")

    now = dt.datetime.now(dt.UTC).replace(microsecond=0)
    store = keyapproval.Store(
        tmp_path / ".local/state/safo/model-approvals", tmp_path / "signers", tmp_path / "revoked"
    )
    challenge = store.challenge("model-a", "issue: example", now)
    out, err = Terminal(), io.StringIO()
    assert (
        cli.main(["approve", challenge.id], env={"HOME": str(tmp_path)}, out=out, err=err, stdin=Terminal(), now=now)
        != 0
    )
    assert "--key" in err.getvalue() and "SAFO_APPROVAL_KEY" in err.getvalue()
    assert "hooks.approval_key_file" in err.getvalue()
    assert "Approve this dispatch?" not in out.getvalue()


def test_approval_key_sources_and_invalid_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import argparse
    import datetime as dt
    import io
    from dataclasses import replace

    from agentsdata import agents_with
    from safo.context import LocalContext
    from safo.errors import ConfigError
    from safo.modes import approve
    from safo.modes.approve import _signing_key

    keys = [tmp_path / name for name in ("first", "second", "third")]
    for key in keys:
        key.touch()
        Path(str(key) + ".pub").touch()
    config = tmp_path / "agents.yaml"
    config.touch()
    doc = agents_with()
    doc = replace(doc, hooks=replace(doc.hooks, approval_key_file=str(keys[2])))
    monkeypatch.setattr(approve, "load_agents_for", lambda ctx, args: doc)
    args = argparse.Namespace(key=str(keys[0]), agents=str(config), agents_local="")
    ctx = LocalContext(
        io.StringIO(), {"HOME": str(tmp_path), "SAFO_APPROVAL_KEY": str(keys[1])}, dt.datetime.now(dt.UTC)
    )
    assert _signing_key(ctx, args) == str(keys[0])
    args.key = ""
    assert _signing_key(ctx, args) == str(keys[1])
    ctx = LocalContext(io.StringIO(), {"HOME": str(tmp_path)}, dt.datetime.now(dt.UTC))
    assert _signing_key(ctx, args) == str(keys[2])
    for invalid in ("relative", str(tmp_path / "missing"), str(tmp_path), str(tmp_path / "no-public")):
        (tmp_path / "no-public").touch()
        args.key = invalid
        with pytest.raises(ConfigError, match=r"--key.*SAFO_APPROVAL_KEY.*hooks\.approval_key_file"):
            _signing_key(ctx, args)


def test_approve_list_without_key(tmp_path: Path) -> None:
    import io

    from safo import cli

    assert cli.main(["approve", "--list"], env={"HOME": str(tmp_path)}, out=io.StringIO(), err=io.StringIO()) == 0


def test_public_signing_key_validation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import argparse
    import datetime as dt
    import io
    import os

    from safo.context import LocalContext
    from safo.errors import ConfigError
    from safo.modes import approve

    public = tmp_path / "key.pub"
    public.touch(mode=0o600)
    ctx = LocalContext(io.StringIO(), {"HOME": str(tmp_path)}, dt.datetime.now(dt.UTC))
    args = argparse.Namespace(key=str(public), agents="", agents_local="")
    assert approve._signing_key(ctx, args) == str(public)
    for invalid in ("relative.pub", str(tmp_path / "missing.pub"), str(tmp_path)):
        args.key = invalid
        with pytest.raises(ConfigError):
            approve._signing_key(ctx, args)
    args.key = str(public)
    monkeypatch.setattr(os, "getuid", lambda: public.stat().st_uid + 1)
    with pytest.raises(ConfigError):
        approve._signing_key(ctx, args)
