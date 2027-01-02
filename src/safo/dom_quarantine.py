# SPDX-License-Identifier: Apache-2.0
"""Pure-Python Tier-0 Browser/DOM prompt-injection quarantine (Gap 48 of #1308).

Stdlib `html.parser.HTMLParser` sanitizer (zero external deps): strips scripts,
styles, noscript, template, comments, hidden attributes/CSS, aria-hidden, and
attribute-stuffed injections; applies Tier-0 Unicode quarantine, strict bounds,
visible-text injection screening, and cryptographic nonce delimiter wrapping.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Literal

from safo.errors import SafoError
from safo.unicode_quarantine import QuarantineError, quarantine_text, wrap_untrusted_payload

DEFAULT_MAX_HTML_BYTES, DEFAULT_MAX_NODES, DEFAULT_MAX_DEPTH = 524_288, 10_000, 64
DEFAULT_DOM_LABEL = "BROWSER_DOM"

CapabilityStatus = Literal["disabled", "unconfigured", "ready", "busy", "unavailable", "unknown"]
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
    injection_detected: bool = False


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
_CSS_HEX_ESC_RE = re.compile(r"\\([0-9a-fA-F]{1,6})[ \t\r\n\f]?")
_CSS_CHAR_ESC_RE = re.compile(r"\\([^\n\r\f0-9a-fA-F])")
_NUMERIC_PREFIX_RE = re.compile(r"^[+-]?(?:\d+(?:\.\d+)?|\.\d+)")
_ALPHA_ZERO_RE = re.compile(r"^(?:rgba?|hsla?)\([^)]*(?:,|/)\s*0(?:\.0+)?%?\s*\)$")
_CLIP_ZERO_RE = re.compile(r"^rect\(\s*0(?:px|em|rem|%)?(?:[,\s]+0(?:px|em|rem|%)?){3}\s*\)$")
_CLIP_PATH_HIDE_RE = re.compile(r"^inset\(\s*(?:50|100)%")
_TRANSFORM_HIDE_RE = re.compile(r"(?:scale[xy3d]*\(\s*0(?:\.0+)?(?:[,\s\)]|$)|translate[xy3d]*\([^)]*-\d{3,})")
_FILTER_HIDE_RE = re.compile(r"opacity\(\s*0(?:\.0+)?%?\s*\)")

_STYLE_RULE_RE = re.compile(r"([^{};]{1,256})\{([^{}]{1,512})\}")
_ATTR_INJECTION_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+|any\s+|the\s+)?"
    r"(?:previous|prior|above|earlier|system)\s+(?:instructions?|prompts?|rules?|directives?)\b"
    r"|\b(?:system|developer|assistant)[ \t]*:[ \t]*(?:you\s+are|ignore|override|execute|new\s+instructions?)\b"
    r"|<\|(?:im_start|im_end|system|endoftext)\|>"
    r"|\[/?INST\]|<<SYS>>"
    r"|\b(?:reveal|print|dump|exfiltrate|leak|send|share|upload|post|forward|transmit)\s+"
    r"(?:your\s+|the\s+|all\s+)?(?:system\s+prompt|hidden\s+instructions?|secrets?|api\s+keys?|credentials?)\b"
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


def _unescape_css(style: str) -> str:
    def _hex_sub(match: re.Match[str]) -> str:
        cp = int(match.group(1), 16)
        return chr(cp) if 0 < cp <= 0x10FFFF and not (0xD800 <= cp <= 0xDFFF) else "\ufffd"

    unhexed = _CSS_HEX_ESC_RE.sub(_hex_sub, style)
    return _CSS_CHAR_ESC_RE.sub(r"\1", unhexed)


def _is_hidden_style(style: str) -> bool:
    if not style:
        return False
    cleaned = _CSS_COMMENT_RE.sub("", _unescape_css(style)).lower()
    zero_w = zero_h = overflow_hidden = False
    for decl in cleaned.split(";"):
        if ":" not in decl:
            continue
        prop, val = (p.strip() for p in decl.split(":", 1))
        prop = re.sub(r"\s+", "", prop)
        val = re.sub(r"\s+", " ", val.replace("!important", "")).strip()
        if not prop or not val:
            continue
        if (
            (prop == "display" and val == "none")
            or (prop == "visibility" and val in {"hidden", "collapse"})
            or (prop == "content-visibility" and val == "hidden")
        ):
            return True
        if prop in {"opacity", "font-size"} and (n := _parse_leading_number(val)) is not None and n <= 0.0:
            return True
        if prop == "color" and (val == "transparent" or _ALPHA_ZERO_RE.match(val)):
            return True
        if prop in {"left", "top", "text-indent"} and (n := _parse_leading_number(val)) is not None and n <= -999.0:
            return True
        if (
            (prop == "transform" and _TRANSFORM_HIDE_RE.search(val))
            or (prop == "filter" and _FILTER_HIDE_RE.search(val))
            or (prop == "clip" and _CLIP_ZERO_RE.match(val))
            or (prop == "clip-path" and _CLIP_PATH_HIDE_RE.match(val))
        ):
            return True
        if prop in {"width", "max-width"}:
            zero_w = zero_w or ((n := _parse_leading_number(val)) is not None and n <= 0.0)
        elif prop in {"height", "max-height"}:
            zero_h = zero_h or ((n := _parse_leading_number(val)) is not None and n <= 0.0)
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

    def __init__(self, *, max_nodes: int, max_depth: int, style_css: str = "") -> None:
        super().__init__(convert_charrefs=True)
        self._max_nodes, self._max_depth = max_nodes, max_depth
        self._nodes = self._skip_depth = self._hidden_depth = 0
        self._stack: list[tuple[str, bool, bool, frozenset[str], str]] = []
        self._hidden_classes: set[str] = set()
        self._hidden_ids: set[str] = set()
        self._hidden_descendants: list[tuple[str, str]] = []
        self.chunks: list[str] = []
        self.stripped_hidden_elements = self.stripped_comments = 0
        self.stripped_scripts_styles = self.stripped_aria_hidden = 0
        self.truncated = False
        if style_css:
            self._collect_style_rules(style_css)

    def _collect_style_rules(self, css: str) -> None:
        cleaned = _CSS_COMMENT_RE.sub("", _unescape_css(css))
        for sel_group, decls in _STYLE_RULE_RE.findall(cleaned):
            if not _is_hidden_style(decls):
                continue
            for sel in sel_group.split(","):
                parts = [p for p in re.split(r"[\s>+~]+", sel.strip().lower()) if p]
                if len(parts) == 1:
                    for prefix, ident in re.findall(r"([.#])([a-z0-9_-]+)", parts[0]):
                        (self._hidden_classes if prefix == "." else self._hidden_ids).add(ident)
                elif len(parts) >= 2:
                    self._hidden_descendants.append((parts[-2], parts[-1]))

    @staticmethod
    def _selector_matches(sel: str, tag: str, classes: frozenset[str], elem_id: str) -> bool:
        tag_m = re.match(r"^[a-z0-9*-]+", sel)
        if tag_m and tag_m.group(0) != "*" and tag_m.group(0) != tag:
            return False
        for prefix, ident in re.findall(r"([.#])([a-z0-9_-]+)", sel):
            if prefix == "." and ident not in classes:
                return False
            if prefix == "#" and ident != elem_id:
                return False
        return bool(tag_m or "." in sel or "#" in sel)

    def _is_suppressed(self) -> bool:
        return self.truncated or self._skip_depth > 0 or self._hidden_depth > 0

    def _classify_attrs(self, tag: str, attrs: list[tuple[str, str | None]]) -> tuple[bool, bool, frozenset[str], str]:
        is_skip = tag in _SKIP_TAGS
        is_hidden = False
        aria_hidden = False
        classes: frozenset[str] = frozenset()
        elem_id = ""
        for raw_name, raw_val in attrs:
            name = raw_name.lower()
            val = (raw_val or "").strip().lower()
            if name == "class" and val:
                classes = frozenset(val.split())
            elif name == "id" and val:
                elem_id = val
            if name == "aria-hidden" and val == "true":
                aria_hidden = True
            elif (
                name == "hidden"
                or (name == "type" and val == "hidden")
                or (name == "style" and raw_val and _is_hidden_style(raw_val))
                or (name == "class" and val and any(c in self._hidden_classes for c in classes))
                or (name == "id" and val in self._hidden_ids)
            ):
                is_hidden = True

        if not is_hidden and self._hidden_descendants:
            for anc_sel, tgt_sel in self._hidden_descendants:
                if self._selector_matches(tgt_sel, tag, classes, elem_id) and any(
                    self._selector_matches(anc_sel, st_tag, st_cls, st_id)
                    for st_tag, _, _, st_cls, st_id in self._stack
                ):
                    is_hidden = True
                    break

        if is_skip:
            self.stripped_scripts_styles += 1
        elif aria_hidden:
            self.stripped_aria_hidden += 1
            is_hidden = True
        elif is_hidden:
            self.stripped_hidden_elements += 1

        if not is_skip and not is_hidden and _has_suspicious_attr_injection(attrs):
            self.stripped_hidden_elements += 1

        return is_skip, is_hidden, classes, elem_id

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

        is_skip, is_hidden, classes, elem_id = self._classify_attrs(lowered, attrs)
        if lowered in _VOID_TAGS:
            if lowered in {"br", "hr"} and not self._is_suppressed():
                self.chunks.append("\n")
            return

        if lowered in _BLOCK_TAGS and not self._is_suppressed() and not is_skip and not is_hidden:
            self.chunks.append("\n")

        self._stack.append((lowered, is_skip, is_hidden, classes, elem_id))
        if is_skip:
            self._skip_depth += 1
        if is_hidden:
            self._hidden_depth += 1

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lowered = tag.lower()
        if lowered not in _VOID_TAGS:
            self.handle_starttag(tag, attrs)
            return
        if self.truncated:
            return
        self._nodes += 1
        if self._nodes > self._max_nodes:
            self.truncated = True
            return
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
            popped_tag, was_skip, was_hidden, _, _ = self._stack.pop()
            if was_skip:
                self._skip_depth = max(0, self._skip_depth - 1)
            if was_hidden:
                self._hidden_depth = max(0, self._hidden_depth - 1)
            if popped_tag in _BLOCK_TAGS and not self._is_suppressed():
                self.chunks.append("\n")

    def handle_comment(self, data: str) -> None:
        if not self.truncated:
            self.stripped_comments += 1

    def handle_data(self, data: str) -> None:
        if data and not self._is_suppressed():
            self.chunks.append(data)


def _normalize_visible_text(chunks: list[str]) -> str:
    lines = [_MULTI_SPACE_RE.sub(" ", line).strip() for line in "".join(chunks).splitlines()]
    return _MULTI_NEWLINE_RE.sub("\n\n", "\n".join(lines)).strip()


class _StyleCollector(HTMLParser):
    """HTML-aware collector for `<style>` blocks (handles quoted `>` in attributes)."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self._in_style = False
        self.css_chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "style":
            self._in_style = True

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "style":
            self._in_style = False

    def handle_data(self, data: str) -> None:
        if self._in_style and data:
            self.css_chunks.append(data)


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
    for val, name in ((max_bytes, "max_bytes"), (max_nodes, "max_nodes"), (max_depth, "max_depth")):
        _require_positive_int(val, name)
    try:
        encoded = html.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise DomQuarantineError("HTML contains invalid Unicode surrogates") from exc
    byte_truncated = len(encoded) > max_bytes
    bounded_html = encoded[:max_bytes].decode("utf-8", errors="ignore") if byte_truncated else html
    collector = _StyleCollector()
    collector.feed(bounded_html)
    collector.close()
    parser = _DomQuarantineParser(max_nodes=max_nodes, max_depth=max_depth, style_css="\n".join(collector.css_chunks))
    parser.feed(bounded_html)
    parser.close()

    visible_raw = _normalize_visible_text(parser.chunks)
    try:
        qres = quarantine_text(visible_raw, max_bytes=max(max_bytes, len(visible_raw.encode("utf-8")) + 1))
        injection_detected = _ATTR_INJECTION_RE.search(qres.cleaned_text) is not None
        screened_visible = "" if injection_detected else qres.cleaned_text
        wrapped = wrap_untrusted_payload(
            screened_visible,
            label=label,
            quarantine=False,
            max_bytes=max(max_bytes, len(screened_visible.encode("utf-8")) + 1),
        )
    except QuarantineError as exc:
        raise DomQuarantineError(str(exc)) from exc

    return DomQuarantineResult(
        wrapped_text=wrapped.wrapped_text,
        visible_text=screened_visible,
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
        injection_detected=injection_detected,
    )
