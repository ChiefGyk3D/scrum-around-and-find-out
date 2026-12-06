# SPDX-License-Identifier: Apache-2.0
"""The model approval record accepts only the exact signed representation."""

import pytest

from safo import geminisign, keyapproval


def test_record_requires_exact_canonical_ascii() -> None:
    record = {
        "version": 1,
        "purpose": geminisign.MODEL_APPROVAL_NAMESPACE,
        "model": "model-a",
        "session": "session-a",
        "brief_sha256": "a" * 64,
        "reason_sha256": "b" * 64,
        "created": "2026-12-06T12:00:00Z",
        "expires_at": "2026-12-06T12:15:00Z",
        "nonce": "c" * 32,
    }
    text = geminisign.canonical(record)
    assert keyapproval.parse(text).model == "model-a"
    for bad in (text + " ", text.replace('"version":1', '"version":true'), text.replace("model-a", "modél-a")):
        with pytest.raises(ValueError):
            keyapproval.parse(bad)
