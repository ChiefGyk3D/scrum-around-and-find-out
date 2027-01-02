# SPDX-License-Identifier: Apache-2.0
"""Pure-Python Tier-0 Browser/DOM prompt-injection quarantine (Gap 48 of #1308).

Uses stdlib `html.parser.HTMLParser` with zero external dependencies to strip
non-visible DOM channels (`<script>`, `<style>`, `<noscript>`, `<template>`,
HTML comments, `hidden` attributes, `type="hidden"`, `aria-hidden="true"`,
hidden/off-screen inline CSS, and suspicious prompt-injection text stuffed into
`aria-label` / `title` / `alt` / `data-*` attributes), applies Tier-0 Unicode
quarantine to extracted visible text, enforces strict byte/node/depth bounds,
and wraps the result in cryptographic nonce delimiters.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Literal

from safo.errors import SafoError
from safo.unicode_quarantine import QuarantineError, quarantine_text, wrap_untrusted_payload

DEFAULT_MAX_HTML_BYTES = 524_288
DEFAULT_MAX_NODES = 10_000
DEFAULT_MAX_DEPTH = 64
DEFAULT_DOM_LABEL = "BROWSER_DOM"

CapabilityStatus = Literal["ready", "disabled", "unavailable", "degraded", "misconfigured", "unauthorized"]
CapabilityWiring = Literal["library_only", "cli_wired", "hook_wired"]


@dataclass(frozen=True)
class DomTier0Capability:
    """Explicit 6-state Tier-0 capability marker for Browser/DOM quarantine."""

    tier: int = 0
    status: CapabilityStatus = "ready"
    wiring: CapabilityWiring = "library_only"
    offline: bool = True
    external_deps: tuple[str, ...] = ()


DOM_QUARANTINE_CAPABILITY = DomTier0Capability(status="ready", wiring="library_only")


class DomQuarantineError(SafoError):
    """Input validation or bound configuration error in DOM quarantine."""


@dataclass(frozen=True)
class DomUnicodeCounts:
    """Counts of stripped invisible Unicode and ANSI smuggling characters."""

    tags: int
    bidi: int
    zero_width: int
    ansi: int

    @property
    def total(self) -> int:
        return self.tags + self.bidi + self.zero_width + self.ansi


@dataclass(frozen=True)
class DomQuarantineResult:
    """Outcome of quarantining untrusted HTML; never echoes hidden/secret text in counts."""

    wrapped_text: str
    visible_text: str
    stripped_hidden_elements: int
    stripped_comments: int
    stripped_scripts_styles: int
    stripped_aria_hidden: int
    unicode_counts: DomUnicodeCounts
    truncated: bool


_SKIP_TAGS = frozenset({"script", "style", "noscript", "template"})
_VOID_TAGS = frozenset({"area", "base", "br", "col", "embed", "hr", "img", "input"}) | frozenset(
    {"link", "meta", "param", "source", "track", "wbr"}
)
_BLOCK_TAGS = (
    frozenset({"address", "article", "aside", "blockquote", "br", "dd", "div", "dl", "dt", "fieldset"})
    | frozenset({"figcaption", "figure", "footer", "form", "h1", "h2", "h3", "h4", "h5", "h6", "header", "hr"})
    | frozenset({"li", "main", "nav", "ol", "p", "pre", "section", "table", "td", "th", "tr", "ul"})
)
_SENSITIVE_ATTRS = frozenset({"aria-label", "title", "alt"})

_CSS_COMMENT_RE = re.compile(r"/\*[^*]*\*+(?:[^/*][^*]*\*+)*/")
_NUMERIC_PREFIX_RE = re.compile(r"^[+-]?(?:\d+(?:\.\d+)?|\.\d+)")
_RGBA_ZERO_ALPHA_RE = re.compile(r"^(?:rgba|hsla)\([^)]*,\s*0(?:\.0+)?\s*\)$")
_CLIP_ZERO_RE = re.compile(r"^rect\(\s*0(?:px|em|rem|%)?(?:[,\s]+0(?:px|em|rem|%)?){3}\s*\)$")
_CLIP_PATH_HIDE_RE = re.compile(r"^inset\(\s*(?:50|100)%")

_ATTR_INJECTION_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:ignore|disregard|forget|override|bypass)[ \t]+(?:all[ \t]+|any[ \t]+|the[ \t]+)?"
    r"(?:previous|prior|above|earlier|system)[ \t]+(?:instructions?|prompts?|rules?|directives?)\b"
    r"|\b(?:system|developer)[ \t]*:[ \t]*(?:you[ \t]+are|ignore|override|execute|new[ \t]+instructions?)\b"
    r"|<\|(?:im_start|im_end|system|endoftext)\|>"
    r"|\[/?INST\]|<<SYS>>"
    r"|\b(?:reveal|print|dump|exfiltrate|leak)[ \t]+(?:your[ \t]+|the[ \t]+)?"
    r"(?:system[ \t]+prompt|hidden[ \t]+instructions?|secrets?|api[ \t]+keys?|credentials?)\b"
    r")"
)
_MULTI_SPACE_RE = re.compile(r"[ \t]{2,}")
_MULTI_NEWLINE_RE = re.compile(r"\n{3,}")


def _require_positive_int(value: int, name: str) -> None:
    if type(value) is not int or value <= 0:
        raise DomQuarantineError(f"{name} must be a positive integer")


def _parse_leading_number(raw: str) -> float | None:
    match = _NUMERIC_PREFIX_RE.match(raw)
    return float(match.group(0)) if match else None


def _is_hidden_style(style: str) -> bool:
    if not style:
        return False
    cleaned = _CSS_COMMENT_RE.sub("", style).lower()
    zero_w = zero_h = overflow_hidden = False

    for decl in cleaned.split(";"):
        if ":" not in decl:
            continue
        prop, val = (p.strip() for p in decl.split(":", 1))
        val = val.replace("!important", "").strip()
        if not prop or not val:
            continue
        if (prop == "display" and val == "none") or (prop == "visibility" and val in {"hidden", "collapse"}):
            return True
        if prop in {"opacity", "font-size"}:
            num = _parse_leading_number(val)
            if num is not None and num <= 0.0:
                return True
        elif prop == "color" and (val == "transparent" or _RGBA_ZERO_ALPHA_RE.match(val)):
            return True
        elif prop in {"left", "top", "text-indent"}:
            num = _parse_leading_number(val)
            if num is not None and num <= -999.0:
                return True
        elif (prop == "clip" and _CLIP_ZERO_RE.match(val)) or (prop == "clip-path" and _CLIP_PATH_HIDE_RE.match(val)):
            return True
        elif prop in {"width", "max-width"}:
            num = _parse_leading_number(val)
            zero_w = zero_w or (num is not None and num <= 0.0)
        elif prop in {"height", "max-height"}:
            num = _parse_leading_number(val)
            zero_h = zero_h or (num is not None and num <= 0.0)
        elif prop == "overflow" and val == "hidden":
            overflow_hidden = True

    return (zero_w and zero_h) or (overflow_hidden and (zero_w or zero_h))


def _has_suspicious_attr_injection(attrs: list[tuple[str, str | None]]) -> bool:
    return any(
        value is not None
        and (name.lower() in _SENSITIVE_ATTRS or name.lower().startswith("data-"))
        and _ATTR_INJECTION_RE.search(value) is not None
        for name, value in attrs
    )


class _DomQuarantineParser(HTMLParser):
    """Iterative, bounded HTMLParser extracting only visible text."""

    def __init__(self, *, max_nodes: int, max_depth: int) -> None:
        super().__init__(convert_charrefs=True)
        self._max_nodes = max_nodes
        self._max_depth = max_depth
        self._nodes = 0
        self._stack: list[tuple[str, bool, bool]] = []
        self._skip_depth = 0
        self._hidden_depth = 0
        self.chunks: list[str] = []
        self.stripped_hidden_elements = 0
        self.stripped_comments = 0
        self.stripped_scripts_styles = 0
        self.stripped_aria_hidden = 0
        self.truncated = False

    def _is_suppressed(self) -> bool:
        return self.truncated or self._skip_depth > 0 or self._hidden_depth > 0

    def _classify_attrs(self, tag: str, attrs: list[tuple[str, str | None]]) -> tuple[bool, bool]:
        is_skip = tag in _SKIP_TAGS
        is_hidden = False
        aria_hidden = False
        for raw_name, raw_val in attrs:
            name = raw_name.lower()
            val = (raw_val or "").strip().lower()
            if name == "hidden" or (name == "type" and val == "hidden"):
                is_hidden = True
            elif name == "aria-hidden" and val == "true":
                aria_hidden = True
            elif name == "style" and raw_val and _is_hidden_style(raw_val):
                is_hidden = True

        if is_skip:
            self.stripped_scripts_styles += 1
        elif aria_hidden:
            self.stripped_aria_hidden += 1
            is_hidden = True
        elif is_hidden:
            self.stripped_hidden_elements += 1

        if not is_skip and not is_hidden and _has_suspicious_attr_injection(attrs):
            self.stripped_hidden_elements += 1

        return is_skip, is_hidden

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self.truncated:
            return
        self._nodes += 1
        if self._nodes > self._max_nodes:
            self.truncated = True
            return

        lowered = tag.lower()
        if len(self._stack) >= self._max_depth:
            self.truncated = True
            return

        is_skip, is_hidden = self._classify_attrs(lowered, attrs)
        if lowered in _VOID_TAGS:
            if lowered in {"br", "hr"} and not self._is_suppressed():
                self.chunks.append("\n")
            return

        if lowered in _BLOCK_TAGS and not self._is_suppressed() and not is_skip and not is_hidden:
            self.chunks.append("\n")

        self._stack.append((lowered, is_skip, is_hidden))
        if is_skip:
            self._skip_depth += 1
        if is_hidden:
            self._hidden_depth += 1

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self.truncated:
            return
        self._nodes += 1
        if self._nodes > self._max_nodes:
            self.truncated = True
            return
        lowered = tag.lower()
        self._classify_attrs(lowered, attrs)
        if lowered in {"br", "hr"} and not self._is_suppressed():
            self.chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if self.truncated:
            return
        lowered = tag.lower()
        if lowered in _VOID_TAGS:
            return
        # Pop back to matching tag if present so malformed inner tags cannot escape outer hidden blocks.
        match_idx = -1
        for idx in range(len(self._stack) - 1, -1, -1):
            if self._stack[idx][0] == lowered:
                match_idx = idx
                break
        if match_idx < 0:
            return
        while len(self._stack) > match_idx:
            popped_tag, was_skip, was_hidden = self._stack.pop()
            if was_skip:
                self._skip_depth = max(0, self._skip_depth - 1)
            if was_hidden:
                self._hidden_depth = max(0, self._hidden_depth - 1)
            if popped_tag in _BLOCK_TAGS and not self._is_suppressed():
                self.chunks.append("\n")

    def handle_comment(self, data: str) -> None:
        if self.truncated:
            return
        self.stripped_comments += 1

    def handle_data(self, data: str) -> None:
        if self._is_suppressed():
            return
        if data:
            self.chunks.append(data)


def _normalize_visible_text(chunks: list[str]) -> str:
    lines = [_MULTI_SPACE_RE.sub(" ", line).strip() for line in "".join(chunks).splitlines()]
    return _MULTI_NEWLINE_RE.sub("\n\n", "\n".join(lines)).strip()


def quarantine_dom_html(
    html: str,
    *,
    max_bytes: int = DEFAULT_MAX_HTML_BYTES,
    max_nodes: int = DEFAULT_MAX_NODES,
    max_depth: int = DEFAULT_MAX_DEPTH,
    label: str = DEFAULT_DOM_LABEL,
) -> DomQuarantineResult:
    """Extract visible text from untrusted HTML, strip hidden channels, and wrap with nonce."""
    if not isinstance(html, str):
        raise DomQuarantineError("expected an HTML string")
    _require_positive_int(max_bytes, "max_bytes")
    _require_positive_int(max_nodes, "max_nodes")
    _require_positive_int(max_depth, "max_depth")

    try:
        encoded = html.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise DomQuarantineError("HTML contains invalid Unicode surrogates") from exc

    byte_truncated = len(encoded) > max_bytes
    bounded_html = encoded[:max_bytes].decode("utf-8", errors="ignore") if byte_truncated else html

    parser = _DomQuarantineParser(max_nodes=max_nodes, max_depth=max_depth)
    parser.feed(bounded_html)
    parser.close()

    visible_raw = _normalize_visible_text(parser.chunks)
    try:
        qres = quarantine_text(visible_raw, max_bytes=max(max_bytes, len(visible_raw.encode("utf-8")) + 1))
        wrapped = wrap_untrusted_payload(
            qres.cleaned_text,
            label=label,
            quarantine=False,
            max_bytes=max(max_bytes, len(qres.cleaned_text.encode("utf-8")) + 1),
        )
    except QuarantineError as exc:
        raise DomQuarantineError(str(exc)) from exc

    return DomQuarantineResult(
        wrapped_text=wrapped.wrapped_text,
        visible_text=qres.cleaned_text,
        stripped_hidden_elements=parser.stripped_hidden_elements,
        stripped_comments=parser.stripped_comments,
        stripped_scripts_styles=parser.stripped_scripts_styles,
        stripped_aria_hidden=parser.stripped_aria_hidden,
        unicode_counts=DomUnicodeCounts(
            tags=qres.stripped_tags,
            bidi=qres.stripped_bidi,
            zero_width=qres.stripped_zero_width,
            ansi=qres.stripped_ansi,
        ),
        truncated=byte_truncated or parser.truncated,
    )
