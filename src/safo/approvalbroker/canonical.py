# SPDX-License-Identifier: Apache-2.0
"""Strict canonical JSON primitives for the approval broker."""

from __future__ import annotations

import json
import unicodedata
from typing import Any

MAX_REQUEST_BYTES = 256 * 1024
MAX_TEXT_BYTES = 64 * 1024
MAX_DEPTH = 16
MAX_INTEGER = 2**53
DENIED = frozenset(
    [0x00AD, 0x034F, 0x061C, 0x180E, 0xFEFF, *range(0x200B, 0x2010), *range(0x202A, 0x202F), *range(0x2060, 0x2070)]
)


class Refusal(ValueError):
    """A fixed refusal without client content."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _integer(value: str) -> int:
    if value == "-0":
        raise Refusal("number")
    number = int(value)
    if not -MAX_INTEGER <= number <= MAX_INTEGER:
        raise Refusal("number")
    return number


def _bad_number(value: str) -> Any:
    raise Refusal("number")


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise Refusal("duplicate")
        result[key] = value
    return result


def _text(value: str) -> None:
    try:
        encoded = value.encode("utf-8")
    except UnicodeError:
        raise Refusal("unicode") from None
    if len(encoded) > MAX_TEXT_BYTES or unicodedata.normalize("NFC", value) != value:
        raise Refusal("unicode")
    for char in value:
        n = ord(char)
        if (
            n in DENIED
            or (unicodedata.category(char) == "Cc" and char not in "\n\t")
            or 0xFDD0 <= n <= 0xFDEF
            or n & 0xFFFF in (0xFFFE, 0xFFFF)
        ):
            raise Refusal("unicode")


def _validate(value: Any, depth: int = 0) -> None:
    if isinstance(value, (dict, list)):
        depth += 1
        if depth > MAX_DEPTH:
            raise Refusal("depth")
        if isinstance(value, dict):
            for key, item in value.items():
                _text(key)
                _validate(item, depth)
        else:
            for item in value:
                _validate(item, depth)
    elif isinstance(value, str):
        _text(value)


def _encode(value: Any) -> str:
    if isinstance(value, dict):
        return (
            "{"
            + ",".join(_encode(k) + ":" + _encode(value[k]) for k in sorted(value, key=lambda s: s.encode("utf-16be")))
            + "}"
        )
    if isinstance(value, list):
        return "[" + ",".join(_encode(item) for item in value) + "]"
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def _parse_value(data: bytes) -> Any:
    if len(data) > MAX_REQUEST_BYTES:
        raise Refusal("too_large")
    try:
        text = data.decode("utf-8", "strict")
        value = json.loads(
            text, object_pairs_hook=_pairs, parse_int=_integer, parse_float=_bad_number, parse_constant=_bad_number
        )
        _validate(value)
        if _encode(value).encode("utf-8") != data:
            raise Refusal("noncanonical")
        return value
    except Refusal:
        raise
    except (ValueError, UnicodeError, RecursionError):
        raise Refusal("bad_json") from None
