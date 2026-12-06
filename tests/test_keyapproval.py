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
