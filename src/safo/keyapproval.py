# SPDX-License-Identifier: Apache-2.0
"""Strict parsing for signed model approvals; a parsed record is not an authorization."""

from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass

from safo import bounded, gemini, geminisign
from safo.broker.records import parse_stamp

MAX_RECORD_BYTES = 4096
_FIELDS = {"version", "purpose", "model", "session", "brief_sha256", "reason_sha256", "created", "expires_at", "nonce"}
_HEX = re.compile(r"[0-9a-f]{64}")
_NONCE = re.compile(r"[0-9a-f]{32,64}")
_SESSION = re.compile(r"[A-Za-z0-9_-]{1,128}")


@dataclass(frozen=True)
class Record:
    model: str
    session: str
    brief_sha256: str
    reason_sha256: str
    created: dt.datetime
    expires_at: dt.datetime
    nonce: str


def parse(text: object) -> Record:
    """Parse the exact ASCII text that must later be verified."""
    if type(text) is not str or not 0 < len(text) <= MAX_RECORD_BYTES or not text.isascii():
        raise ValueError("invalid approval record")
    try:
        data = bounded.loads(text, MAX_RECORD_BYTES)
        if type(data) is not dict or set(data) != _FIELDS or geminisign.canonical(data) != text:
            raise ValueError
        if type(data["version"]) is not int or data["version"] != 1:
            raise ValueError
        if data["purpose"] != geminisign.MODEL_APPROVAL_NAMESPACE:
            raise ValueError
        for key, pattern in (
            ("model", gemini.MODEL_NAME),
            ("session", _SESSION),
            ("brief_sha256", _HEX),
            ("reason_sha256", _HEX),
            ("nonce", _NONCE),
        ):
            if type(data[key]) is not str or pattern.fullmatch(data[key]) is None:
                raise ValueError
        created, expires = parse_stamp(data["created"]), parse_stamp(data["expires_at"])
        if created is None or expires is None or not created < expires <= created + dt.timedelta(minutes=15):
            raise ValueError
        return Record(
            data["model"], data["session"], data["brief_sha256"], data["reason_sha256"], created, expires, data["nonce"]
        )
    except (ValueError, TypeError, RecursionError):
        raise ValueError("invalid approval record") from None
