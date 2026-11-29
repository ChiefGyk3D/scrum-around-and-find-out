# SPDX-License-Identifier: Apache-2.0
"""One fail-closed boundary for untrusted model replies.

Rejections expose only stable reason codes and structural metadata. The raw
model reply is never attached to an exception or counter.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from safo import bounded

MAX_DEPTH = 64

Kind = Literal["string", "text", "label", "integer", "object", "array", "boolean"]
TopKind = Literal["object", "array"]


class ModelOutputRejected(ValueError):
    """An untrusted reply failed a named rule, without retaining that reply."""

    def __init__(self, reason: str, *, field_name: str | None = None, count: int | None = None) -> None:
        self.reason = reason
        self.field_name = field_name
        self.count = count
        details = []
        if field_name is not None:
            details.append(f"field={field_name}")
        if count is not None:
            details.append(f"count={count}")
        super().__init__(reason + (" (" + ", ".join(details) + ")" if details else ""))


@dataclass(frozen=True)
class Field:
    """One field in an object reply schema."""

    name: str
    kind: Kind
    allowed: tuple[str, ...] = ()
    max_chars: int | None = None
    required: bool = True


@dataclass(frozen=True)
class Schema:
    """A small closed schema for a top-level JSON value."""

    fields: tuple[Field, ...]
    top_kind: TopKind = "object"
    allow_extra: bool = False


@dataclass
class RejectionCounter:
    """Aggregate stable reason codes without retaining model text."""

    _counts: Counter[str] = field(default_factory=Counter, repr=False)

    def add(self, rejection: ModelOutputRejected) -> None:
        self._counts[rejection.reason] += 1

    @property
    def counts(self) -> dict[str, int]:
        return dict(self._counts)


def _check_depth(text: str) -> None:
    depth = 0
    quoted = escaped = False
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "[{":
            depth += 1
            if depth > MAX_DEPTH:
                raise ModelOutputRejected("too_deep", count=depth)
        elif char in "]}":
            depth = max(0, depth - 1)


_FENCE = re.compile(r"\A```(?:json)?[ \t]*\r?\n(?P<body>[\s\S]*?)\r?\n```\Z", re.IGNORECASE)


def _decode(text: str) -> Any:
    """Decode through the one strict loader; size and depth were checked before this call."""
    reason: str
    try:
        return bounded.loads(text, limit=len(text))
    except bounded.DuplicateKeyError:
        reason = "duplicate_key"
    except json.JSONDecodeError:
        reason = "invalid_json"
    except ValueError:  # bounded.loads raises a plain ValueError for NaN and Infinity
        reason = "nonfinite_number"
    raise ModelOutputRejected(reason)


def parse_json_reply(text: str, *, schema: Schema, max_bytes: int) -> Any:
    """Parse exact JSON, or retry once after removing one exact outer fence."""
    size = len(text.encode("utf-8"))
    if size > max_bytes:
        raise ModelOutputRejected("too_large", count=size)
    _check_depth(text)
    try:
        value = _decode(text)
    except ModelOutputRejected as first:
        if first.reason != "invalid_json" or (match := _FENCE.fullmatch(text)) is None:
            raise
        body = match.group("body")
        _check_depth(body)
        value = _decode(body)
    return _validate_schema(value, schema)


def _validate_schema(value: Any, schema: Schema) -> Any:
    if schema.top_kind == "array":
        if not isinstance(value, list):
            raise ModelOutputRejected("wrong_top_level")
        return value
    if not isinstance(value, dict):
        raise ModelOutputRejected("wrong_top_level")
    declared = {item.name: item for item in schema.fields}
    if not schema.allow_extra:
        extras = set(value) - set(declared)
        if extras:
            raise ModelOutputRejected("unexpected_field", count=len(extras))
    for item in schema.fields:
        if item.name not in value:
            if item.required:
                raise ModelOutputRejected("missing_field", field_name=item.name)
            continue
        _validate_field(value[item.name], item)
    return value


def _validate_field(value: Any, spec: Field) -> None:
    if spec.kind == "label":
        closed_label(value, spec.allowed)
    elif spec.kind in {"string", "text"}:
        if not isinstance(value, str):
            raise ModelOutputRejected("wrong_field_type", field_name=spec.name)
        if spec.max_chars is not None:
            if spec.kind == "text":
                bounded_text(value, spec.max_chars)
            elif len(value) > spec.max_chars:
                raise ModelOutputRejected("text_too_long", field_name=spec.name, count=len(value))
    elif spec.kind == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            raise ModelOutputRejected("wrong_field_type", field_name=spec.name)
    elif spec.kind == "boolean":
        if not isinstance(value, bool):
            raise ModelOutputRejected("wrong_field_type", field_name=spec.name)
    elif spec.kind == "object":
        if not isinstance(value, dict):
            raise ModelOutputRejected("wrong_field_type", field_name=spec.name)
    elif spec.kind == "array":
        if not isinstance(value, list):
            raise ModelOutputRejected("wrong_field_type", field_name=spec.name)
    else:
        raise ModelOutputRejected("unknown_field_kind", field_name=spec.name)


def closed_label(value: object, allowed: Sequence[str]) -> str:
    """Return a string only when it is an exact member of a closed list."""
    if not isinstance(value, str) or value not in allowed:
        raise ModelOutputRejected("label_not_allowed")
    return value


_SCHEME = re.compile(r"(?i)\b(?:[a-z][a-z0-9+.-]*://|mailto:|tel:|data:|javascript:|file:)")
_WWW = re.compile(r"(?i)(?<![\w])www\.")
_DOMAIN = re.compile(r"(?i)(?<![\w@])(?:[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?\.)+(?:[a-z]{2,63})(?:[/?:#]|\b)")
_DEFANGED = re.compile(r"(?i)(?:\bhxxps?://|(?:[a-z0-9-]+\[\.\])+(?:[a-z]{2,63})\b)")
# Any "<" that opens a tag, end tag, markup declaration or processing instruction,
# plus both comment closers ("-->" and the "--!>" form). Requiring a closing ">"
# was the bug: an unterminated tag or a bare "--!>" passed the filter.
_HTML = re.compile(r"<[!/?a-zA-Z]|-->|--!>")
_IMAGE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
_AUTOLINK = re.compile(r"<[^>]+>")
_MARKDOWN = re.compile(
    r"(?m)(?:^\s{0,3}(?:#{1,6}\s|>\s?|[-+*]\s|\d+[.)]\s)|\*\*[^*]+\*\*|__[^_]+__|~~[^~]+~~|\[[^]]+\]\([^)]*\))"
)
# Command substitution, command separators (";", "&&", and "||" through the "|" rule),
# any pipe, and redirections. Every pipe is rejected, not only pipes into a shell.
_SHELL = re.compile(r"`|\$\(|\$\{|[;|]|&&|(?:^|\s)(?:\d*>>?|\d*<<?)\s*\S")
_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")


def bounded_text(value: object, max_chars: int, *, allow_links: bool = False, allow_markup: bool = False) -> str:
    """Accept bounded plain text only; permissions for links and markup are independent."""
    if not isinstance(value, str):
        raise ModelOutputRejected("wrong_text_type")
    if len(value) > max_chars:
        raise ModelOutputRejected("text_too_long", count=len(value))
    if _BIDI.search(value):
        raise ModelOutputRejected("bidi_override")
    if any(unicodedata.category(char) == "Cc" for char in value):
        raise ModelOutputRejected("control_character")
    if not allow_markup and _IMAGE.search(value):
        raise ModelOutputRejected("markup")
    if not allow_links and any(pattern.search(value) for pattern in (_SCHEME, _WWW, _DOMAIN, _DEFANGED)):
        raise ModelOutputRejected("link")
    if not allow_markup and any(pattern.search(value) for pattern in (_HTML, _IMAGE, _AUTOLINK, _MARKDOWN)):
        raise ModelOutputRejected("markup")
    if _SHELL.search(value):
        raise ModelOutputRejected("shell_construct")
    return value
