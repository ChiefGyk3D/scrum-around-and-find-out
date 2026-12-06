# SPDX-License-Identifier: Apache-2.0
"""The model approval record accepts only the exact signed representation."""

import pytest

from safo import geminisign, keyapproval


def test_record_requires_exact_canonical_ascii() -> None:
    record = {
        "version": 1,
        "purpose": geminisign.MODEL_APPROVAL_NAMESPACE,
        "model": "model-a",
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


def test_model_approval_store(tmp_path, monkeypatch) -> None:
    import datetime as dt

    now = dt.datetime(2026, 12, 6, 12, 1, tzinfo=dt.UTC)
    payload = geminisign.canonical(
        {
            "version": 1,
            "purpose": geminisign.MODEL_APPROVAL_NAMESPACE,
            "model": "model-a",
            "reason_sha256": "b" * 64,
            "created": "2026-12-06T12:00:00Z",
            "expires_at": "2026-12-06T12:15:00Z",
            "nonce": "c" * 32,
        }
    )
    monkeypatch.setattr(
        geminisign, "verify", lambda *args, **kwargs: geminisign.Verified("key", "fp", "sk", True, True, False)
    )
    store = keyapproval.Store(tmp_path, tmp_path / "signers", tmp_path / "revoked")
    ident = store.put(payload, "signature")
    assert store.find_valid("model-b", now) is None
    assert store.find_valid("model-a", now).id == ident
    assert store.consume(ident)
    assert not store.consume(ident)
    assert store.find_valid("model-a", now) is None


def test_store_refuses_untrusted_and_unsafe_entries(tmp_path, monkeypatch) -> None:
    import datetime as dt
    import os

    now = dt.datetime(2026, 12, 6, 12, 1, tzinfo=dt.UTC)
    payload = geminisign.canonical(
        {
            "version": 1,
            "purpose": geminisign.MODEL_APPROVAL_NAMESPACE,
            "model": "model-a",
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
    assert store.find_valid("model-a", now) is None
    monkeypatch.setattr(geminisign, "verify", lambda *a, **k: geminisign.Verified("k", "f", "sk", True, True, False))
    os.link(tmp_path / ident, tmp_path / "linked")
    assert store.find_valid("model-a", now) is None


def test_store_expiry_corruption_revocation_and_race(tmp_path, monkeypatch) -> None:
    import datetime as dt
    from concurrent.futures import ThreadPoolExecutor

    now = dt.datetime(2026, 12, 6, 12, 1, tzinfo=dt.UTC)
    payload = geminisign.canonical(
        {
            "version": 1,
            "purpose": geminisign.MODEL_APPROVAL_NAMESPACE,
            "model": "model-a",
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

    def revoked(*args, **kwargs):
        raise geminisign.RefusedError("revoked")

    monkeypatch.setattr(geminisign, "verify", revoked)
    assert store.find_valid("model-a", now) is None
    monkeypatch.setattr(geminisign, "verify", lambda *a, **k: geminisign.Verified("k", "f", "sk", True, True, False))
    assert store.find_valid("model-a", now + dt.timedelta(minutes=15)) is None
    assert store.find_valid("model-a", now).id == ident
    with ThreadPoolExecutor(max_workers=2) as executor:
        assert sorted(executor.map(store.consume, [ident, ident])) == [False, True]
    with pytest.raises(ValueError):
        store.put(payload, "signature")
