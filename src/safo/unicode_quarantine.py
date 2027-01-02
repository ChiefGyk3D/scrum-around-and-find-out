# SPDX-License-Identifier: Apache-2.0
"""Deterministic Tier-0 Unicode and terminal-escape quarantine for untrusted text.

Pure-Python, 100% offline sanitizer with zero external dependencies. Strips invisible
smuggling channels (Unicode Tags, bidi overrides/isolates, zero-width format characters,
non-leading BOMs, soft hyphens, and ANSI/VT100 escape sequences) from untrusted tool,
MCP, retrieval, or browser text and provides cryptographic nonce delimiter wrapping.
"""

from __future__ import annotations

import math
import re
import secrets
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from safo.errors import SafoError

DEFAULT_MAX_DEPTH = 32
DEFAULT_MAX_NODES = 10_000
DEFAULT_MAX_TEXT_BYTES = 1_048_576
_MAX_NONCE_RETRIES = 8

_LABEL_RE = re.compile(r"^[A-Z0-9_-]{1,32}$")

# Matches 7-bit and 8-bit ANSI/VT100 CSI, OSC, DCS/SOS/PM/APC, 2-byte ESC, and lone ESC/C1 introducers.
_ANSI_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)"
    r"|\x9d[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)"
    r"|\x1b[PX^_][^\x1b\x9c]*(?:\x1b\\|\x9c)"
    r"|[\x90\x98\x9e\x9f][^\x1b\x9c]*(?:\x1b\\|\x9c)?"
    r"|\x1b[@-Z\\-_]"
    r"|[\x1b\x9b\x9d]"
)


class QuarantineError(SafoError):
    """Untrusted input violated quarantine type, encoding, or resource bounds."""


@dataclass(frozen=True)
class QuarantineResult:
    """Outcome of quarantining one string; reports counts only, never raw hostile text."""

    cleaned_text: str
    stripped_tags: int
    stripped_bidi: int
    stripped_zero_width: int
    stripped_ansi: int
    modified: bool

    @property
    def total_stripped(self) -> int:
        return self.stripped_tags + self.stripped_bidi + self.stripped_zero_width + self.stripped_ansi


@dataclass(frozen=True)
class WrappedPayload:
    """Untrusted text enclosed in fresh random delimiters that the payload cannot close."""

    wrapped_text: str
    nonce: str
    open_delimiter: str
    close_delimiter: str
    quarantine: QuarantineResult


@dataclass(frozen=True)
class JsonQuarantineResult:
    """Outcome of recursively quarantining a JSON-compatible value."""

    value: Any
    stripped_tags: int
    stripped_bidi: int
    stripped_zero_width: int
    stripped_ansi: int
    nodes_visited: int
    modified: bool

    @property
    def total_stripped(self) -> int:
        return self.stripped_tags + self.stripped_bidi + self.stripped_zero_width + self.stripped_ansi


def _require_positive_int(value: int, name: str) -> None:
    if type(value) is not int or value <= 0:
        raise QuarantineError(f"{name} must be a positive integer")


def _check_text_bounds(text: str, max_bytes: int) -> int:
    if not isinstance(text, str):
        raise QuarantineError("expected a string for quarantine")
    _require_positive_int(max_bytes, "max_bytes")
    try:
        encoded_len = len(text.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise QuarantineError("text contains invalid Unicode surrogates") from exc
    if encoded_len > max_bytes:
        raise QuarantineError("text exceeds quarantine byte limit")
    return encoded_len


def _strip_ansi(text: str) -> tuple[str, int]:
    return _ANSI_RE.subn("", text)


def _strip_unicode_smuggling(text: str) -> tuple[str, int, int, int]:
    out: list[str] = []
    tags = 0
    bidi = 0
    zw = 0
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            tags += 1
            continue
        if (0x202A <= cp <= 0x202E) or (0x2066 <= cp <= 0x2069) or cp == 0x061C:
            bidi += 1
            continue
        if (0x200B <= cp <= 0x200F) or (0x2060 <= cp <= 0x2064) or cp == 0x00AD or (cp == 0xFEFF and idx > 0):
            zw += 1
            continue
        out.append(ch)
    return "".join(out), tags, bidi, zw


def quarantine_text(text: str, *, max_bytes: int = DEFAULT_MAX_TEXT_BYTES) -> QuarantineResult:
    """Deterministically strip Unicode smuggling vectors and ANSI escapes from text."""
    _check_text_bounds(text, max_bytes)
    # Strip invisible/tag/bidi characters before ANSI so zero-width-split escapes are caught.
    step1, tags, bidi, zw = _strip_unicode_smuggling(text)
    cleaned, ansi_total = _strip_ansi(step1)
    modified = (tags + bidi + zw + ansi_total) > 0
    return QuarantineResult(
        cleaned_text=cleaned,
        stripped_tags=tags,
        stripped_bidi=bidi,
        stripped_zero_width=zw,
        stripped_ansi=ansi_total,
        modified=modified,
    )


def wrap_untrusted_payload(
    payload: str,
    *,
    label: str = "UNTRUSTED_DATA",
    quarantine: bool = True,
    max_bytes: int = DEFAULT_MAX_TEXT_BYTES,
) -> WrappedPayload:
    """Wrap untrusted text in fresh random delimiters so the payload cannot break out."""
    if not isinstance(label, str) or not _LABEL_RE.fullmatch(label):
        raise QuarantineError("delimiter label must match [A-Z0-9_-]{1,32}")
    if quarantine:
        qres = quarantine_text(payload, max_bytes=max_bytes)
        body = qres.cleaned_text
    else:
        _check_text_bounds(payload, max_bytes)
        qres = QuarantineResult(
            cleaned_text=payload,
            stripped_tags=0,
            stripped_bidi=0,
            stripped_zero_width=0,
            stripped_ansi=0,
            modified=False,
        )
        body = payload

    # Neutralize any spoofed delimiter markers matching this label before wrapping.
    spoof_re = re.compile(rf"<<<(?:END_)?{re.escape(label)}:")
    safe_body = spoof_re.sub(f"< < <ESCAPED_{label}:", body)

    nonce = ""
    for _ in range(_MAX_NONCE_RETRIES):
        candidate = secrets.token_hex(16)
        if candidate not in safe_body:
            nonce = candidate
            break
    if not nonce:
        raise QuarantineError("failed to generate collision-free delimiter nonce")

    open_delim = f"<<<{label}:{nonce}>>>"
    close_delim = f"<<<END_{label}:{nonce}>>>"
    wrapped = f"{open_delim}\n{safe_body}\n{close_delim}"
    return WrappedPayload(
        wrapped_text=wrapped,
        nonce=nonce,
        open_delimiter=open_delim,
        close_delimiter=close_delim,
        quarantine=qres,
    )


def quarantine_json_value(
    value: Any,
    *,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_nodes: int = DEFAULT_MAX_NODES,
    max_text_bytes: int = DEFAULT_MAX_TEXT_BYTES,
) -> JsonQuarantineResult:
    """Recursively quarantine all string keys and values in a JSON-compatible tree."""
    _require_positive_int(max_depth, "max_depth")
    _require_positive_int(max_nodes, "max_nodes")
    _require_positive_int(max_text_bytes, "max_text_bytes")

    totals = {"tags": 0, "bidi": 0, "zw": 0, "ansi": 0, "nodes": 0, "bytes": 0}

    def _walk(node: Any, depth: int) -> Any:
        if depth > max_depth:
            raise QuarantineError("JSON value exceeds max depth")
        totals["nodes"] += 1
        if totals["nodes"] > max_nodes:
            raise QuarantineError("JSON value exceeds max node count")

        if node is None or isinstance(node, bool | int):
            return node
        if isinstance(node, float):
            if not math.isfinite(node):
                raise QuarantineError("JSON value contains non-finite float")
            return node
        if isinstance(node, str):
            byte_len = _check_text_bounds(node, max_text_bytes)
            totals["bytes"] += byte_len
            if totals["bytes"] > max_text_bytes:
                raise QuarantineError("JSON text exceeds total byte limit")
            q = quarantine_text(node, max_bytes=max_text_bytes)
            totals["tags"] += q.stripped_tags
            totals["bidi"] += q.stripped_bidi
            totals["zw"] += q.stripped_zero_width
            totals["ansi"] += q.stripped_ansi
            return q.cleaned_text
        if isinstance(node, list | tuple):
            return [_walk(item, depth + 1) for item in node]
        if isinstance(node, Mapping):
            cleaned_map: dict[str, Any] = {}
            for raw_key, raw_val in node.items():
                if not isinstance(raw_key, str):
                    raise QuarantineError("JSON object keys must be strings")
                clean_key = _walk(raw_key, depth + 1)
                if clean_key in cleaned_map:
                    raise QuarantineError("duplicate key collision after Unicode quarantine")
                cleaned_map[clean_key] = _walk(raw_val, depth + 1)
            return cleaned_map
        raise QuarantineError(f"unsupported non-JSON value type: {type(node).__name__}")

    cleaned = _walk(value, 0)
    modified = (totals["tags"] + totals["bidi"] + totals["zw"] + totals["ansi"]) > 0
    return JsonQuarantineResult(
        value=cleaned,
        stripped_tags=totals["tags"],
        stripped_bidi=totals["bidi"],
        stripped_zero_width=totals["zw"],
        stripped_ansi=totals["ansi"],
        nodes_visited=totals["nodes"],
        modified=modified,
    )
