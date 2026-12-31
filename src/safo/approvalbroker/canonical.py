# SPDX-License-Identifier: Apache-2.0
"""Strict canonical JSON primitives for the approval broker."""

from __future__ import annotations

import json
import unicodedata
from typing import Any, cast

MAX_REQUEST_BYTES = 256 * 1024
MAX_TEXT_BYTES = 64 * 1024
MAX_DEPTH = 16
MAX_INTEGER = 2**53
DEFAULT_IGNORABLE_RANGES = (
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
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
            any(start <= n <= end for start, end in DEFAULT_IGNORABLE_RANGES)
            or unicodedata.category(char) in {"Cf", "Zl", "Zp", "Cs", "Co", "Cn"}
            or (unicodedata.category(char) == "Zs" and char != " ")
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


# Version 1 wire limits. Depth counts containers below each tool object.
SCHEMA_VERSION = 1
MAX_MODEL_CHARS = 128
MAX_ROUTE_CHARS = 64
MAX_MESSAGES = 64
MAX_TOOLS = 16
MAX_DESCRIPTION_BYTES = 4096
MAX_TOOL_NAME_CHARS = 64
MAX_TOOL_DEPTH = 8
MAX_TOOL_KEYS = 256
MAX_TEMPERATURE_MILLI = 2000
MAX_TOP_P_MILLI = 1000
MAX_OUTPUT_TOKENS = 200000
MAX_CLIENT_CHARS = 64
MAX_ISSUE_CHARS = 200
MAX_TASK_CHARS = 128
MAX_EXPIRY_SECONDS = 900
REQUEST_KEYS = frozenset(
    (
        "version",
        "model",
        "route",
        "system",
        "messages",
        "tools",
        "attachments",
        "sampling",
        "output_max_tokens",
        "caller",
        "created",
        "expires",
    )
)


def _object(value: Any, keys: set[str] | frozenset[str]) -> dict[str, Any]:
    if not isinstance(value, dict) or value.keys() != keys:
        raise Refusal("schema")
    return value


def _string(value: Any, maximum: int, pattern: str | None = None, *, byte_limit: bool = False) -> None:
    import re

    if not isinstance(value, str) or (len(value.encode("utf-8")) if byte_limit else len(value)) > maximum:
        raise Refusal("schema")
    if pattern is not None and re.fullmatch(pattern, value, flags=re.ASCII) is None:
        raise Refusal("schema")


def _range(value: Any, minimum: int, maximum: int) -> None:
    if type(value) is not int or not minimum <= value <= maximum:
        raise Refusal("schema")


def _tool_schema(value: Any, depth: int = 1) -> int:
    if depth > MAX_TOOL_DEPTH:
        raise Refusal("schema")
    count = 0
    if isinstance(value, dict):
        count = len(value)
        for key, item in value.items():
            if not isinstance(key, str):
                raise Refusal("schema")
            count += _tool_schema(item, depth + 1) if isinstance(item, (dict, list)) else _tool_scalar(item)
    elif isinstance(value, list):
        for item in value:
            count += _tool_schema(item, depth + 1) if isinstance(item, (dict, list)) else _tool_scalar(item)
    if count > MAX_TOOL_KEYS:
        raise Refusal("schema")
    return count


def _tool_scalar(value: Any) -> int:
    if value is not None and type(value) not in (str, int, bool):
        raise Refusal("schema")
    return 0


def validate_schema(value: Any) -> None:
    """Refuse anything outside the version 1 request contract."""
    import re
    from datetime import datetime

    if isinstance(value, dict) and "lease" in value:
        request = _object(value, REQUEST_KEYS | {"lease"})
        lease = _object(request["lease"], {"lease_id", "cost_usd", "nonce"})
        _string(lease["lease_id"], 32, "[0-9a-f]{32}")
        _string(lease["cost_usd"], 17)
        _string(lease["nonce"], 32, "[0-9a-f]{32}")
    else:
        request = _object(value, REQUEST_KEYS)
    _range(request["version"], SCHEMA_VERSION, SCHEMA_VERSION)
    _string(request["model"], MAX_MODEL_CHARS, r"[a-z0-9][a-z0-9._-]*")
    _string(request["route"], MAX_ROUTE_CHARS, r"[a-z0-9][a-z0-9._-]*")
    _string(request["system"], MAX_TEXT_BYTES, byte_limit=True)
    messages = request["messages"]
    if not isinstance(messages, list) or not 1 <= len(messages) <= MAX_MESSAGES:
        raise Refusal("schema")
    for item in messages:
        message = _object(item, {"content", "role"})
        _string(message["content"], MAX_TEXT_BYTES, byte_limit=True)
        if message["role"] not in ("user", "assistant") or not isinstance(message["role"], str):
            raise Refusal("schema")
    tools = request["tools"]
    if not isinstance(tools, list) or len(tools) > MAX_TOOLS:
        raise Refusal("schema")
    names: set[str] = set()
    for item in tools:
        tool = _object(item, {"description", "name", "schema"})
        _string(tool["description"], MAX_DESCRIPTION_BYTES, byte_limit=True)
        _string(tool["name"], MAX_TOOL_NAME_CHARS, r"[A-Za-z0-9_-]+")
        if tool["name"].casefold() in names or not isinstance(tool["schema"], dict):
            raise Refusal("schema")
        names.add(tool["name"].casefold())
        _tool_schema(tool["schema"])
    if not isinstance(request["attachments"], list) or request["attachments"]:
        raise Refusal("schema")
    sampling = _object(request["sampling"], {"temperature_milli", "top_p_milli"})
    _range(sampling["temperature_milli"], 0, MAX_TEMPERATURE_MILLI)
    _range(sampling["top_p_milli"], 0, MAX_TOP_P_MILLI)
    _range(request["output_max_tokens"], 1, MAX_OUTPUT_TOKENS)
    caller = _object(request["caller"], {"client", "issue", "task"})
    _string(caller["client"], MAX_CLIENT_CHARS, r"[a-z0-9][a-z0-9._-]*")
    _string(caller["issue"], MAX_ISSUE_CHARS)
    _string(caller["task"], MAX_TASK_CHARS)
    times = []
    for key in ("created", "expires"):
        timestamp = request[key]
        if (
            not isinstance(timestamp, str)
            or re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", timestamp) is None
        ):
            raise Refusal("schema")
        try:
            times.append(datetime.strptime(timestamp, "%Y-%m-%dT%H:%M:%SZ"))
        except ValueError:
            raise Refusal("schema") from None
    seconds = (times[1] - times[0]).total_seconds()
    if not 0 < seconds <= MAX_EXPIRY_SECONDS:
        raise Refusal("schema")


def parse_request(data: bytes) -> dict[str, Any]:
    """Parse canonical bytes and enforce the complete request schema."""
    value = _parse_value(data)
    validate_schema(value)
    return cast(dict[str, Any], value)


def _display(value: Any) -> str:
    if isinstance(value, str):
        parts = []
        for char in value:
            if char in ("\\", '"'):
                parts.append("\\" + char)
            elif char == "\n":
                parts.append(r"\n")
            elif not 0x20 <= ord(char) <= 0x7E:
                parts.append(f"\\u{{{ord(char):04X}}}")
            else:
                parts.append(char)
        return '"' + "".join(parts) + '"'
    if isinstance(value, dict):
        return (
            "{"
            + ",".join(
                _display(k) + ":" + _display(value[k]) for k in sorted(value, key=lambda k: k.encode("utf-16be"))
            )
            + "}"
        )
    if isinstance(value, list):
        return "[" + ",".join(_display(item) for item in value) + "]"
    return json.dumps(value, separators=(",", ":"), allow_nan=False)


def display_lines(request: dict[str, Any]) -> list[str]:
    """Render each top-level field as an unambiguous printable ASCII line."""
    return [_display(key) + ":" + _display(request[key]) for key in sorted(request, key=lambda k: k.encode("utf-16be"))]


def parse_lease_request(data: bytes) -> dict[str, Any]:
    """Separate, closed wire schema. No caller-supplied identity, storage or policy."""
    return _lease_schema(_parse_value(data))


def parse_client_request(data: bytes) -> dict[str, Any]:
    """Accept either complete schema on the client lane, without changing model-only callers."""
    value = _parse_value(data)
    if isinstance(value, dict) and "action" in value:
        return _lease_schema(value)
    validate_schema(value)
    return cast(dict[str, Any], value)


def _lease_schema(value: Any) -> dict[str, Any]:
    request = _object(value, {"action", "nonce", "params", "version"})
    _range(request["version"], 1, 1)
    _string(request["nonce"], 32, "[0-9a-f]{32}")
    action = request["action"]
    _string(action, 32)
    params = request["params"]
    if action == "lease_grant":
        if not isinstance(_object(params, {"record"})["record"], dict):
            raise Refusal("schema")
    elif action == "lease_list":
        _object(params, set())
    elif action == "lease_revoke":
        _object(params, {"lease_id"})
    elif action in {"lease_verify", "lease_consume"}:
        _object(params, {"lease_id", "scope", "issue", "cost_usd"})
        _string(params["scope"], 64)
        _string(params["issue"], MAX_ISSUE_CHARS)
        _string(params["cost_usd"], 17)
    else:
        raise Refusal("schema")
    if "lease_id" in params:
        _string(params["lease_id"], 32, "[0-9a-f]{32}")
    return request
