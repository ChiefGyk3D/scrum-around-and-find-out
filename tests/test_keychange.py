# SPDX-License-Identifier: Apache-2.0
"""Canonical key change records remain distinct from model approvals."""

import datetime as dt

import pytest

from safo import keyapproval, keychange


def test_roundtrip_and_confusion() -> None:
    now = dt.datetime(2026, 12, 8, tzinfo=dt.UTC)
    record = keychange.Record(
        "add", "backup", "SHA256:" + "A" * 43, "/roster", "a" * 64, "b" * 64, now + dt.timedelta(minutes=5), "c" * 32
    )
    raw = keychange.encode(record, now)
    assert keychange.parse(raw, now) == record
    with pytest.raises(ValueError):
        keyapproval.parse(raw.decode("ascii"))
    with pytest.raises(ValueError):
        keychange.parse(b"{}", now)
    for malformed in (
        raw + b"\n",
        raw[:-1],
        raw.replace(b"add\n", b"ADD\n"),
        raw.replace(b"a" * 64, b"a" * 63),
        raw.replace(b"c" * 32, b"c" * 31),
    ):
        with pytest.raises(ValueError):
            keychange.parse(malformed, now)
    with pytest.raises(ValueError):
        keychange.encode(record, now - dt.timedelta(seconds=1))
