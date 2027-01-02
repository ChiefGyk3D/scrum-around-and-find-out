# SPDX-License-Identifier: Apache-2.0
"""Closed structured predicate validation, bounded response parsing, and SIEM record sanitization."""

from __future__ import annotations

import base64
import http.client
import re
import urllib.parse
import zlib
from collections.abc import Callable
from enum import Enum
from types import MappingProxyType
from typing import Any

from safo import bounded

_CLAUSE_RE = re.compile(
    r'^(?P<field>[A-Za-z][A-Za-z0-9_.-]{0,63})\s*(?:!=|:|=)\s*(?P<val>"[^"\\*?%]{1,256}"|[A-Za-z0-9_./:@+-]{1,128})$'
)
_UNSEL_VALS = frozenset({"*", "all", "any", "true", "false", "1", "0", "match_all"})
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_PCT_HEX_RE = re.compile(r"%([0-9A-Fa-f]{2})")
_INLINE_SECRET_RE = re.compile(
    r"(?i)\b(?:bearer\s+[A-Za-z0-9._~+/=-]{6,}"
    r"|(?:password|passwd|api[_-]?key|secret|token)\s*[:=]\s*\S+"
    r"|sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9_]{8,}|AKIA[0-9A-Z]{16})"
)


class Completeness(Enum):
    COMPLETE, PARTIAL, INCOMPLETE, TRUNCATED = "complete", "partial", "incomplete", "truncated"


class SiemError(ValueError):
    """Sanitized read-only SIEM refusal that never carries secrets or raw server output."""

    def __init__(self, message: str) -> None:
        clean = "".join(ch if 0x20 <= ord(ch) < 0x7F else " " for ch in str(message)).strip()[:240]
        super().__init__(clean or "SIEM operation refused")


class _BudgetStop(Exception):
    def __init__(self, completeness: Completeness, reason: str, wire_bytes: int = 0) -> None:
        self.completeness, self.reason, self.wire_bytes = completeness, reason, wire_bytes
        super().__init__(reason)


def _req(cond: bool, msg: str) -> None:
    if not cond:
        raise SiemError(msg)


def _split_top_level(expr: str, op: str) -> list[str]:
    parts, depth, in_q, start, n, m, i = list[str](), 0, False, 0, len(expr), len(op), 0
    while i < n:
        ch = expr[i]
        if ch == '"':
            in_q = not in_q
        elif not in_q:
            depth += 1 if ch == "(" else (-1 if ch == ")" else 0)
            left_ok = i == 0 or not (expr[i - 1].isalnum() or expr[i - 1] == "_")
            right_ok = i + m >= n or not (expr[i + m].isalnum() or expr[i + m] == "_")
            if depth == 0 and expr[i : i + m].upper() == op and left_ok and right_ok:
                parts.append(expr[start:i].strip())
                start = i = i + m
                continue
        i += 1
    return [*parts, expr[start:].strip()]


def _strip_balanced_parens(expr: str) -> str | None:
    s = expr.strip()
    while True:
        depth, in_q, wraps = 0, False, s.startswith("(") and s.endswith(")")
        for i, ch in enumerate(s):
            if ch == '"':
                in_q = not in_q
            elif not in_q:
                depth += 1 if ch == "(" else (-1 if ch == ")" else 0)
                if depth < 0:
                    return None
                wraps = wraps and (depth > 0 or i == len(s) - 1)
        if depth != 0 or in_q:
            return None
        if not wraps:
            return s
        s = s[1:-1].strip()


def is_selective_predicate(expr: str) -> bool:
    """Validate a closed structured predicate grammar; refuse wildcards, scripts, and free-form commands."""
    s = _strip_balanced_parens(expr)
    if not s:
        return False
    ors = _split_top_level(s, "OR")
    if len(ors) > 1:
        return all(is_selective_predicate(branch) for branch in ors)
    ands = _split_top_level(s, "AND")
    if len(ands) > 1:
        return all(is_selective_predicate(clause) for clause in ands)
    match = _CLAUSE_RE.fullmatch(s)
    if match is None:
        return False
    raw_val = match.group("val")
    inner = raw_val[1:-1].strip() if raw_val.startswith('"') else raw_val
    return bool(inner) and inner.lower() not in _UNSEL_VALS


def token_variants(tok: str) -> tuple[str, ...]:
    """Return verbatim, percent-encoded (upper/lower), base64, URL-safe base64, and hex forms."""
    raw = tok.encode("utf-8")
    b64 = base64.b64encode(raw).decode("ascii")
    b64u = base64.urlsafe_b64encode(raw).decode("ascii")
    hx = raw.hex()
    pct_up = urllib.parse.quote(tok, safe="")
    pct_lo = _PCT_HEX_RE.sub(lambda m: m.group(0).lower(), pct_up)
    return tuple(dict.fromkeys((tok, pct_up, pct_lo, b64, b64.rstrip("="), b64u, b64u.rstrip("="), hx, hx.upper())))


def sanitize_value(val: Any, variants: tuple[str, ...]) -> Any:
    """Recursively sanitize untrusted SIEM values into deeply immutable, redacted structures."""
    if isinstance(val, str):
        s = "".join(ch if 0x20 <= ord(ch) < 0x7F else " " for ch in _ANSI_RE.sub("", val))
        if "%" in s:
            s_norm = _PCT_HEX_RE.sub(lambda m: m.group(0).upper(), s)
            if s_norm != s and any(v in s_norm for v in variants if "%" in v):
                s = s_norm
        for variant in variants:
            if variant and variant in s:
                s = s.replace(variant, "[REDACTED]")
        return _INLINE_SECRET_RE.sub("[REDACTED]", s)
    if isinstance(val, list):
        return tuple(sanitize_value(item, variants) for item in val)
    if isinstance(val, dict):
        return MappingProxyType({str(sanitize_value(k, variants)): sanitize_value(v, variants) for k, v in val.items()})
    return val


def read_and_parse_response(
    resp: http.client.HTTPResponse, max_w: int, max_d: int, dl: float, clock: Callable[[], float]
) -> tuple[dict[str, Any], int, int]:
    """Stream, decompress with bomb/EOF protection, verify Content-Length, and parse bounded JSON."""
    cl_vals = resp.headers.get_all("Content-Length") or []
    declared_len: int | None = None
    if cl_vals:
        parsed_cls: set[int] = set()
        for raw_cl in cl_vals:
            _req(raw_cl.strip().isdigit(), "upstream sent invalid Content-Length")
            parsed_cls.add(int(raw_cl.strip()))
        _req(len(parsed_cls) == 1, "upstream sent conflicting Content-Length")
        declared_len = next(iter(parsed_cls))
        if declared_len > max_w:
            raise _BudgetStop(Completeness.TRUNCATED, "byte_limit_exceeded", 0)
    enc = (resp.getheader("Content-Encoding") or "identity").strip().lower()
    _req(enc in ("identity", "gzip", "deflate"), "upstream sent unsupported Content-Encoding")
    wbits = 16 + zlib.MAX_WBITS if enc == "gzip" else zlib.MAX_WBITS
    decomp: Any = None if enc == "identity" else zlib.decompressobj(wbits)
    wire, dec, chunks = 0, 0, list[bytes]()
    try:
        while raw := resp.read(min(16_384, max_w - wire + 1)):
            if dl - clock() <= 0:
                raise _BudgetStop(Completeness.INCOMPLETE, "deadline_exceeded", wire)
            wire += len(raw)
            if wire > max_w:
                raise _BudgetStop(Completeness.TRUNCATED, "byte_limit_exceeded", max_w)
            out = decomp.decompress(raw, max_d - dec + 1) if decomp is not None else raw
            if (decomp is not None and decomp.unconsumed_tail) or dec + len(out) > max_d:
                raise _BudgetStop(Completeness.TRUNCATED, "byte_limit_exceeded", wire)
            dec, chunks = dec + len(out), [*chunks, out]
        if dl - clock() <= 0:
            raise _BudgetStop(Completeness.INCOMPLETE, "deadline_exceeded", wire)
        if declared_len is not None and wire != declared_len:
            raise _BudgetStop(Completeness.INCOMPLETE, "truncated_body", wire)
        if decomp is not None:
            tail = decomp.flush(max_d - dec + 1)
            if dec + len(tail) > max_d:
                raise _BudgetStop(Completeness.TRUNCATED, "byte_limit_exceeded", wire)
            _req(decomp.eof and not decomp.unused_data, "upstream sent truncated or trailing compressed payload")
            dec, chunks = dec + len(tail), [*chunks, tail]
    except zlib.error:
        raise SiemError("upstream sent corrupt compressed payload") from None
    try:
        data = bounded.loads(b"".join(chunks), limit=max_d)
    except (UnicodeDecodeError, ValueError):
        raise SiemError("upstream returned malformed JSON payload") from None
    _req(isinstance(data, dict), "upstream response must be a JSON object")
    recs, th, nc = data.get("records"), data.get("total_hits"), data.get("next_cursor")
    _req(isinstance(recs, list) and all(isinstance(i, dict) for i in recs), "upstream response missing valid records")
    _req(th is None or (type(th) is int and th >= 0), "upstream response has invalid total_hits")
    _req(nc is None or (isinstance(nc, str) and bool(nc) and len(nc) <= 512), "upstream response invalid next_cursor")
    return data, wire, dec
