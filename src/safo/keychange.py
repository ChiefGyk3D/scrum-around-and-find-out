# SPDX-License-Identifier: Apache-2.0
"""Canonical, short-lived key-change authorization records."""

from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass

from safo import geminisign
from safo.broker.records import parse_stamp


@dataclass(frozen=True)
class Record:
    action: str
    label: str
    fingerprint: str
    target: str
    before: str
    after: str
    expires_at: dt.datetime
    nonce: str


def encode(record: Record, now: dt.datetime) -> bytes:
    """Serialize only a valid record, including its final newline."""
    stamp = record.expires_at.strftime("%Y-%m-%dT%H:%M:%SZ")
    raw = (
        "\n".join(
            (
                "safo-key-change-v1",
                record.action,
                record.label,
                record.fingerprint,
                record.target,
                record.before,
                record.after,
                stamp,
                record.nonce,
            )
        )
        + "\n"
    ).encode("ascii")
    if parse(raw, now) != record:
        raise ValueError("invalid key change record")
    return raw


def parse(raw: bytes, now: dt.datetime) -> Record:
    """Accept exactly the signed text and a future expiry within five minutes."""
    try:
        if type(raw) is not bytes or len(raw) > 4096 or not raw.endswith(b"\n"):
            raise ValueError
        lines = raw.decode("ascii").split("\n")
        if len(lines) != 10 or lines[0] != "safo-key-change-v1" or lines[-1] != "":
            raise ValueError
        _, action, label, fingerprint, target, before, after, stamp, nonce, _ = lines
        expiry = parse_stamp(stamp)
        if (
            action not in ("add", "revoke", "remove")
            or not geminisign.LABEL.fullmatch(label)
            or not geminisign.FINGERPRINT.fullmatch(fingerprint)
            or not target.startswith("/")
            or any(ord(c) < 33 or ord(c) > 126 for c in target)
            or not re.fullmatch(r"[0-9a-f]{64}", before)
            or not re.fullmatch(r"[0-9a-f]{64}", after)
            or not re.fullmatch(r"[0-9a-f]{32}", nonce)
            or expiry is None
            or stamp != expiry.strftime("%Y-%m-%dT%H:%M:%SZ")
            or not now < expiry <= now + dt.timedelta(minutes=5)
        ):
            raise ValueError
        return Record(action, label, fingerprint, target, before, after, expiry, nonce)
    except (ValueError, UnicodeError, TypeError, OverflowError):
        raise ValueError("invalid key change record") from None
