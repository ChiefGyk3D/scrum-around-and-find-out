# SPDX-License-Identifier: Apache-2.0
"""Predicate selectivity validation and untrusted SIEM record sanitization helpers."""

from __future__ import annotations

import base64
import re
import urllib.parse
from types import MappingProxyType
from typing import Any

_UNSEL_RE = re.compile(r"^(?:[*%?.+\s]+|true|1\s*={1,2}\s*1|match_all|all)$", re.IGNORECASE)
_WILD_CLAUSE_RE = re.compile(r"^[A-Za-z0-9_.-]+\s*[:=]\s*[*%?.+]+$")
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_INLINE_SECRET_RE = re.compile(
    r"(?i)\b(?:bearer\s+[A-Za-z0-9._~+/=-]{6,}"
    r"|(?:password|passwd|api[_-]?key|secret|token)\s*[:=]\s*\S+"
    r"|sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9_]{8,}|AKIA[0-9A-Z]{16})"
)


def _split_top_level(expr: str, op: str) -> list[str]:
    parts, depth, start, n, m, i = list[str](), 0, 0, len(expr), len(op), 0
    while i < n:
        depth += 1 if expr[i] == "(" else (-1 if expr[i] == ")" else 0)
        left_ok = i == 0 or not (expr[i - 1].isalnum() or expr[i - 1] == "_")
        right_ok = i + m >= n or not (expr[i + m].isalnum() or expr[i + m] == "_")
        if depth == 0 and expr[i : i + m].upper() == op and left_ok and right_ok:
            parts.append(expr[start:i].strip())
            start = i = i + m
            continue
        i += 1
    return [*parts, expr[start:].strip()]


def is_selective_predicate(expr: str) -> bool:
    """Return True only when every top-level OR branch contains a selective non-wildcard clause."""
    s = expr.strip()
    while True:
        depth, wraps = 0, s.startswith("(") and s.endswith(")")
        for i, ch in enumerate(s):
            depth += 1 if ch == "(" else (-1 if ch == ")" else 0)
            if depth < 0:
                return False
            wraps = wraps and (depth > 0 or i == len(s) - 1)
        if depth != 0:
            return False
        if not wraps:
            break
        s = s[1:-1].strip()
    if not s or not any(c.isalnum() for c in s) or _UNSEL_RE.fullmatch(s) or _WILD_CLAUSE_RE.fullmatch(s):
        return False
    ors = _split_top_level(s, "OR")
    if len(ors) > 1:
        return all(is_selective_predicate(branch) for branch in ors)
    ands = _split_top_level(s, "AND")
    return any(is_selective_predicate(clause) for clause in ands) if len(ands) > 1 else True


def token_variants(tok: str) -> tuple[str, ...]:
    """Return verbatim, URL-encoded, base64, URL-safe base64, and hex forms for reflection scrubbing."""
    raw = tok.encode("utf-8")
    b64 = base64.b64encode(raw).decode("ascii")
    b64u = base64.urlsafe_b64encode(raw).decode("ascii")
    hx = raw.hex()
    return tuple(
        dict.fromkeys(
            (tok, urllib.parse.quote(tok, safe=""), b64, b64.rstrip("="), b64u, b64u.rstrip("="), hx, hx.upper())
        )
    )


def sanitize_value(val: Any, variants: tuple[str, ...]) -> Any:
    """Recursively sanitize untrusted SIEM values into deeply immutable, redacted structures."""
    if isinstance(val, str):
        s = "".join(ch if 0x20 <= ord(ch) < 0x7F else " " for ch in _ANSI_RE.sub("", val))
        for variant in variants:
            if variant and variant in s:
                s = s.replace(variant, "[REDACTED]")
        return _INLINE_SECRET_RE.sub("[REDACTED]", s)
    if isinstance(val, list):
        return tuple(sanitize_value(item, variants) for item in val)
    if isinstance(val, dict):
        return MappingProxyType({str(sanitize_value(k, variants)): sanitize_value(v, variants) for k, v in val.items()})
    return val
