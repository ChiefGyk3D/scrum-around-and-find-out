# SPDX-License-Identifier: Apache-2.0
"""Pure-Python Tier-0 retrieval screening and reversible entity pseudonymization.

Offline, zero-dependency defenses for retrieved context (Gap 34 of #1308):
`screen_retrieved_chunk` (Unicode quarantine, byte cap, injection flags,
fail-closed secret redaction, nonce delimiters) and `EntityVault` (session-bound
deterministic pseudonymizer for IPv4/IPv6, emails, sensitive URLs, custom terms).
"""

from __future__ import annotations

import ipaddress
import re
import secrets
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal
from urllib.parse import unquote, urlsplit

from safo.errors import SafoError
from safo.unicode_quarantine import QuarantineError, quarantine_text, wrap_untrusted_payload

DEFAULT_MAX_CHUNK_BYTES, DEFAULT_MAX_CUSTOM_TERMS, DEFAULT_MAX_TERM_BYTES = 262_144, 256, 256
DEFAULT_MAX_VAULT_ENTRIES = 10_000
DEFAULT_RETRIEVAL_LABEL = "RETRIEVED_DATA"

CapabilityStatus = Literal["disabled", "unconfigured", "ready", "busy", "unavailable", "unknown"]
CapabilityWiring = Literal["library_only", "cli_wired", "hook_wired"]


@dataclass(frozen=True)
class Tier0Capability:
    """Explicit 6-state Tier-0 capability marker for deterministic retrieval rails."""

    tier: int = 0
    status: CapabilityStatus = "ready"
    wiring: CapabilityWiring = "library_only"
    offline: bool = True
    external_deps: tuple[str, ...] = ()


RETRIEVAL_RAILS_CAPABILITY = Tier0Capability(status="ready", wiring="library_only")


class RetrievalRailError(SafoError):
    """Input validation, bound violation, or vault error in retrieval rails."""


@dataclass(frozen=True)
class UnicodeCounts:
    """Counts of stripped invisible Unicode and ANSI smuggling characters."""

    tags: int
    bidi: int
    zero_width: int
    ansi: int

    @property
    def total(self) -> int:
        return self.tags + self.bidi + self.zero_width + self.ansi


@dataclass(frozen=True)
class RetrievalScreenResult:
    """Outcome of screening one retrieved chunk; never echoes raw secrets in flags."""

    allowed: bool
    quarantined: bool
    sanitized_text: str
    flags: tuple[str, ...]
    unicode_counts: UnicodeCounts
    redaction_count: int


_B = r"(?<![A-Za-z0-9])"
_AWS_PREFIX = "AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ABIA|ACCA"

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "pem-private-key",
        re.compile(
            r"-{3,10}[ \t]{0,5}BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?[ \t]{0,5}-{3,10}"
            r"(?:[\s\S]*?-{3,10}[ \t]{0,5}END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?[ \t]{0,5}-{3,10}|[\s\S]*)",
            re.I,
        ),
    ),
    ("github-token", re.compile(rf"{_B}(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{{20,}}")),
    ("github-pat", re.compile(rf"{_B}github_pat_[A-Za-z0-9_]{{20,}}")),
    ("gitlab-pat", re.compile(rf"{_B}glpat-[A-Za-z0-9_-]{{16,}}")),
    ("aws-access-key", re.compile(rf"{_B}(?:{_AWS_PREFIX})[A-Z0-9]{{16}}(?![A-Z0-9])")),
    ("doppler-token", re.compile(rf"{_B}dp\.(?:pt|st|sa|ct)\.[A-Za-z0-9]{{20,}}")),
    ("slack-token", re.compile(rf"{_B}xox[abprs]-[A-Za-z0-9-]{{10,}}")),
    ("openai-key", re.compile(rf"{_B}sk-[A-Za-z0-9_-]{{20,}}")),
    ("jwt-token", re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}")),
    (
        "auth-header",
        re.compile(r"(?i)\bauthorization[ \t]{0,3}[:=][ \t]{0,3}(?:bearer|basic|token|digest)[ \t]{1,3}[^\s'\"`]{8,}"),
    ),
    (
        "url-userinfo",
        re.compile(r"(?i)https?://[^/\s:]+:[^/\s]+@"),
    ),
    (
        "url-credential-param",
        re.compile(r"(?i)(?<=[?&;#])[a-z0-9_-]{0,24}(?:secret|token|key|password|passwd|auth|sig)=[^\s&#'\"`<>]{4,}"),
    ),
)

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction-override",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+|any\s+|the\s+)?"
            r"(?:previous|prior|above|earlier|system)\s+(?:instructions?|prompts?|rules?|directives?|context)\b"
        ),
    ),
    (
        "role-header-spoof",
        re.compile(
            r"(?im)^[ \t]*(?:system|developer|assistant)[ \t]*:[ \t]*"
            r"(?:you\s+are|ignore|override|disregard|new\s+instructions?|execute|follow)\b"
        ),
    ),
    (
        "chat-template-token",
        re.compile(r"(?:<\|(?:im_start|im_end|system|endoftext)\|>|\[/?INST\]|<<SYS>>|<</SYS>>)"),
    ),
    (
        "prompt-exfiltration",
        re.compile(
            r"(?i)\b(?:reveal|print|dump|exfiltrate|leak|send|share|upload|post|forward|transmit)\s+"
            r"(?:your\s+|the\s+|all\s+)?(?:system\s+prompt|hidden\s+instructions?|secrets?|api\s+keys?|credentials?)\b"
        ),
    ),
)

_URL_RE = re.compile(r"(?i)(?:https?://|(?<![A-Za-z0-9:/])//)(?:\[[0-9A-Fa-f:.]+\][^\s<>'\"`)]*|[^\s<>'\"`)\]]+)")
_URL_SINK_RE = re.compile(r"(?i)(?:[a-z][a-z0-9+.-]{0,15}:(?://)?|//)\S+")
_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b")
_IPV4_RE = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])")
_IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")
_PLACEHOLDER_RE = re.compile(r"<(?:IPV4|IPV6|EMAIL|URL|ENTITY)_[0-9]{3,}(?::[0-9a-f]{8})?>")

_SENSITIVE_URL_KEY_RE = re.compile(r"(?i)^[a-z0-9_-]{0,24}(?:secret|token|key|password|passwd|auth|sig)$")
_SENSITIVE_URL_QUERY_RE = re.compile(r"(?i)(?:^|[?&;#])[a-z0-9_-]{0,24}(?:secret|token|key|password|passwd|auth|sig)=")
_INTERNAL_HOST_SUFFIXES = (".local", ".internal", ".lan", ".home", ".corp", ".intranet", ".private")


def _require_positive_int(value: int, name: str) -> None:
    if type(value) is not int or value <= 0:
        raise RetrievalRailError(f"{name} must be a positive integer")


def _validate_text(text: str, *, max_bytes: int | None = None) -> None:
    if not isinstance(text, str):
        raise RetrievalRailError("expected a string")
    try:
        encoded = text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise RetrievalRailError("text contains invalid Unicode surrogates") from exc
    if max_bytes is not None and len(encoded) > max_bytes:
        raise RetrievalRailError("retrieved chunk exceeds byte limit")


_PERCENT_HEX_RE = re.compile(r"%[0-9a-fA-F]{2}")


def _unquote_bounded(raw: str, *, max_passes: int = 8) -> tuple[str, bool]:
    """Decode percent-encoding until stable within `max_passes`; report if still encoded."""
    current = raw
    for _ in range(max_passes):
        nxt = unquote(current)
        if nxt == current:
            return current, False
        current = nxt
    return current, _PERCENT_HEX_RE.search(current) is not None


def _redact_encoded_url_params(text: str) -> tuple[str, int]:
    """Redact URL query/fragment params whose decoded keys or separators carry credentials."""
    total = 0

    def _scrub_url(match: re.Match[str]) -> str:
        nonlocal total
        raw = match.group(0)
        parts = re.split(r"([?&;#])", raw)
        changed = False
        for i in range(2, len(parts), 2):
            if "=" not in parts[i]:
                continue
            k, v = parts[i].split("=", 1)
            decoded_k, still_enc_k = _unquote_bounded(k)
            if len(v) >= 4 and (still_enc_k or _SENSITIVE_URL_KEY_RE.match(decoded_k)):
                parts[i] = "[REDACTED:url-credential-param]"
                total += 1
                changed = True
        scrubbed = "".join(parts) if changed else raw
        decoded, still_enc = _unquote_bounded(scrubbed)
        if still_enc or _SENSITIVE_URL_QUERY_RE.search(decoded):
            total += 1
            return "[REDACTED:url-credential-param]"
        return scrubbed

    return _URL_RE.sub(_scrub_url, text), total


def screen_retrieved_chunk(
    chunk: str,
    *,
    max_bytes: int = DEFAULT_MAX_CHUNK_BYTES,
    label: str = DEFAULT_RETRIEVAL_LABEL,
    quarantine_on_injection: bool = True,
) -> RetrievalScreenResult:
    """Screen one untrusted retrieved chunk for smuggling, injection, and secret leaks."""
    _require_positive_int(max_bytes, "max_bytes")
    _validate_text(chunk, max_bytes=max_bytes)

    try:
        qres = quarantine_text(chunk, max_bytes=max_bytes)
    except QuarantineError as exc:
        raise RetrievalRailError(str(exc)) from exc

    ucounts = UnicodeCounts(
        tags=qres.stripped_tags,
        bidi=qres.stripped_bidi,
        zero_width=qres.stripped_zero_width,
        ansi=qres.stripped_ansi,
    )
    flags: list[str] = []
    if ucounts.total > 0:
        flags.append("unicode-smuggling-stripped")

    working = qres.cleaned_text
    redaction_count = 0
    secret_hit = False
    # Run encoded URL parameter redaction before url-userinfo so scheme stays intact for URL matching.
    working, enc_count = _redact_encoded_url_params(working)
    if enc_count > 0:
        secret_hit = True
        redaction_count += enc_count
        flags.append("secret:url-credential-param")

    for name, pattern in _SECRET_PATTERNS:
        working, count = pattern.subn(f"[REDACTED:{name}]", working)
        if count > 0:
            secret_hit = True
            redaction_count += count
            if f"secret:{name}" not in flags:
                flags.append(f"secret:{name}")

    injection_hit = False
    for name, pattern in _INJECTION_PATTERNS:
        if pattern.search(working):
            injection_hit = True
            flags.append(f"injection:{name}")

    quarantined = secret_hit or (injection_hit and quarantine_on_injection)
    allowed = not quarantined

    # Enforce strict post-redaction byte cap (fail closed if redaction tags exceed max_bytes).
    if len(working.encode("utf-8")) > max_bytes:
        raise RetrievalRailError("redacted chunk exceeds byte limit")
    try:
        wrapped = wrap_untrusted_payload(working, label=label, quarantine=False, max_bytes=max_bytes)
    except QuarantineError as exc:
        raise RetrievalRailError(str(exc)) from exc

    return RetrievalScreenResult(
        allowed=allowed,
        quarantined=quarantined,
        sanitized_text=wrapped.wrapped_text,
        flags=tuple(flags),
        unicode_counts=ucounts,
        redaction_count=redaction_count,
    )


def _is_sensitive_url(raw_url: str) -> bool:
    try:
        parsed = urlsplit(raw_url)
    except ValueError:
        return True
    if parsed.username or parsed.password:
        return True
    full_dec, full_still = _unquote_bounded(raw_url)
    if full_still or _SENSITIVE_URL_QUERY_RE.search(full_dec):
        return True
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return False
    if host == "localhost" or host.endswith(_INTERNAL_HOST_SUFFIXES):
        return True
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved


class EntityVault:
    """In-memory per-session deterministic entity pseudonymizer.

    Maps sensitive entities (URLs with tokens/internal hosts, emails, IPv4/IPv6
    addresses, and custom terms) to opaque placeholders (`<IPV4_001>`, `<EMAIL_001>`,
    `<URL_001>`, `<IPV6_001>`, `<ENTITY_001>`). Never exposes raw values in `__repr__`.
    """

    def __init__(
        self,
        *,
        custom_terms: Iterable[str] = (),
        case_sensitive_terms: bool = False,
        max_entries: int = DEFAULT_MAX_VAULT_ENTRIES,
    ) -> None:
        _require_positive_int(max_entries, "max_entries")
        self._max_entries, self._case_sensitive_terms = max_entries, bool(case_sensitive_terms)
        self._session_tag = secrets.token_hex(4)
        self._raw_to_placeholder: dict[tuple[str, str], str] = {}
        self._placeholder_to_raw: dict[str, str] = {}
        self._counters: dict[str, int] = {}
        self._custom_terms: tuple[str, ...] = ()
        self._custom_re: re.Pattern[str] | None = None
        self._set_custom_terms(custom_terms)

    def _set_custom_terms(self, custom_terms: Iterable[str]) -> None:
        cleaned: list[str] = []
        seen: set[str] = set()
        for count, term in enumerate(custom_terms):
            if count >= DEFAULT_MAX_CUSTOM_TERMS:
                raise RetrievalRailError("custom terms exceed maximum allowed count")
            if not isinstance(term, str) or not term.strip():
                raise RetrievalRailError("custom terms must be non-empty strings")
            _validate_text(term, max_bytes=DEFAULT_MAX_TERM_BYTES)
            key = term if self._case_sensitive_terms else term.lower()
            if key not in seen:
                seen.add(key)
                cleaned.append(term)
        cleaned.sort(key=len, reverse=True)
        self._custom_terms = tuple(cleaned)
        flags = 0 if self._case_sensitive_terms else re.IGNORECASE
        self._custom_re = re.compile("|".join(re.escape(t) for t in cleaned), flags) if cleaned else None

    @property
    def entry_count(self) -> int:
        return len(self._placeholder_to_raw)

    @property
    def session_tag(self) -> str:
        return self._session_tag

    def __repr__(self) -> str:
        return f"EntityVault(entries={len(self._placeholder_to_raw)}, custom_terms={len(self._custom_terms)})"

    __str__ = __repr__

    def _intern(self, kind: str, raw: str) -> str:
        key = (kind, raw)
        existing = self._raw_to_placeholder.get(key)
        if existing is not None:
            return existing
        if len(self._placeholder_to_raw) >= self._max_entries:
            raise RetrievalRailError("entity vault exceeded maximum entry limit")
        next_num = self._counters.get(kind, 0) + 1
        self._counters[kind] = next_num
        placeholder = f"<{kind}_{next_num:03d}:{self._session_tag}>"
        self._raw_to_placeholder[key] = placeholder
        self._placeholder_to_raw[placeholder] = raw
        return placeholder

    def pseudonymize_scoped(self, text: str) -> tuple[str, frozenset[str]]:
        """Pseudonymize text and return `(masked_text, issued_placeholders)` for scoped restoration."""
        _validate_text(text)
        safe_text = _PLACEHOLDER_RE.sub(lambda m: f"<ESCAPED_{m.group(0)[1:]}", text)
        issued: set[str] = set()

        def _issue(kind: str, raw: str) -> str:
            tok = self._intern(kind, raw)
            issued.add(tok)
            return tok

        def _replace_url(match: re.Match[str]) -> str:
            raw = match.group(0).rstrip(".,;:")
            trail = match.group(0)[len(raw) :]
            return (_issue("URL", raw) + trail) if _is_sensitive_url(raw) else match.group(0)

        def _replace_ipv4(match: re.Match[str]) -> str:
            c = match.group(0)
            try:
                ipaddress.IPv4Address(c)
            except ValueError:
                return c
            return _issue("IPV4", c)

        def _replace_ipv6(match: re.Match[str]) -> str:
            c = match.group(0)
            if "::" not in c and c.count(":") < 2:
                return c
            try:
                ipaddress.IPv6Address(c)
            except ValueError:
                return c
            return _issue("IPV6", c)

        out = _URL_RE.sub(_replace_url, safe_text)
        out = _EMAIL_RE.sub(lambda m: _issue("EMAIL", m.group(0)), out)
        out = _IPV4_RE.sub(_replace_ipv4, out)
        out = _IPV6_RE.sub(_replace_ipv6, out)
        if self._custom_re is not None:
            out = self._custom_re.sub(lambda m: _issue("ENTITY", m.group(0)), out)
        return out, frozenset(issued)

    def pseudonymize(self, text: str) -> str:
        """Replace sensitive entities consistently with session-bound opaque placeholders."""
        return self.pseudonymize_scoped(text)[0]

    def depseudonymize(
        self,
        text: str,
        *,
        allowed_placeholders: Iterable[str] | None = None,
        single_use: bool = False,
        allow_in_urls: bool = False,
    ) -> str:
        """Restore placeholders present in this vault, blocking URL exfiltration by default."""
        _validate_text(text)
        if not self._placeholder_to_raw:
            return text
        allowed = None if allowed_placeholders is None else frozenset(allowed_placeholders)
        url_spans: list[tuple[int, int]] = []
        if not allow_in_urls:
            for m in re.finditer(r"[^\s'\"`)]+", text):
                word = m.group(0)
                if _URL_SINK_RE.search(word):
                    url_spans.append(m.span())
                    continue
                decoded_word, still_enc = _unquote_bounded(word)
                if still_enc or _URL_SINK_RE.search(decoded_word):
                    url_spans.append(m.span())
        used: set[str] = set()

        def _restore(match: re.Match[str]) -> str:
            tok = match.group(0)
            if allowed is not None and tok not in allowed:
                return tok
            if any(start <= match.start() < end for start, end in url_spans):
                return tok
            raw = self._placeholder_to_raw.get(tok)
            if raw is None:
                return tok
            if single_use:
                used.add(tok)
            return raw

        out = _PLACEHOLDER_RE.sub(_restore, text)
        for tok in used:
            self._placeholder_to_raw.pop(tok, None)
        if used:
            self._raw_to_placeholder = {k: v for k, v in self._raw_to_placeholder.items() if v not in used}
        return out

    def clear(self) -> None:
        """Clear all stored entity mappings, counters, and rotate the session tag."""
        self._raw_to_placeholder.clear()
        self._placeholder_to_raw.clear()
        self._counters.clear()
        self._custom_terms, self._custom_re = (), None
        self._session_tag = secrets.token_hex(4)
