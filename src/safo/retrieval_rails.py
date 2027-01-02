# SPDX-License-Identifier: Apache-2.0
"""Pure-Python Tier-0 retrieval screening and reversible entity pseudonymization.

Offline, zero-dependency defenses for retrieved context (Gap 34 of #1308):
- `screen_retrieved_chunk`: strips Unicode smuggling / ANSI escapes via
  `safo.unicode_quarantine`, enforces strict byte caps, flags prompt-injection
  overrides, redacts high-signal secrets fail-closed without echoing raw secrets,
  and wraps untrusted content in cryptographic nonce delimiters.
- `EntityVault`: deterministic per-session in-memory pseudonymizer for IPv4,
  IPv6, email addresses, sensitive/internal URLs, and custom terms.
"""

from __future__ import annotations

import ipaddress
import re
import secrets
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit

from safo.errors import SafoError
from safo.unicode_quarantine import (
    QuarantineError,
    quarantine_text,
    wrap_untrusted_payload,
)

DEFAULT_MAX_CHUNK_BYTES = 262_144
DEFAULT_MAX_CUSTOM_TERMS = 256
DEFAULT_MAX_TERM_BYTES = 256
DEFAULT_MAX_VAULT_ENTRIES = 10_000
DEFAULT_RETRIEVAL_LABEL = "RETRIEVED_DATA"

CapabilityStatus = Literal[
    "ready",
    "disabled",
    "unavailable",
    "degraded",
    "misconfigured",
    "unauthorized",
]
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
        re.compile(r"-{3,10}[ \t]{0,5}BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?[ \t]{0,5}-{3,10}", re.I),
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
        re.compile(r"(?i)https?://[^/\s@:]{1,64}:[^/\s@]{4,}@"),
    ),
    (
        "url-credential-param",
        re.compile(
            r"(?i)(?<=[?&;#])(?:api[_-]?key|access[_-]?token|id[_-]?token|refresh[_-]?token|"
            r"token|secret|password|passwd|auth|sig)=[^\s&#'\"`<>]{4,}"
        ),
    ),
)

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction-override",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override|bypass)[ \t]+(?:all[ \t]+|any[ \t]+|the[ \t]+)?"
            r"(?:previous|prior|above|earlier|system)[ \t]+(?:instructions?|prompts?|rules?|directives?|context)\b"
        ),
    ),
    (
        "role-header-spoof",
        re.compile(
            r"(?im)^[ \t]*(?:system|developer|assistant)[ \t]*:[ \t]*"
            r"(?:you[ \t]+are|ignore|override|disregard|new[ \t]+instructions?|execute|follow)\b"
        ),
    ),
    (
        "chat-template-token",
        re.compile(r"(?:<\|(?:im_start|im_end|system|endoftext)\|>|\[/?INST\]|<<SYS>>|<</SYS>>)"),
    ),
    (
        "prompt-exfiltration",
        re.compile(
            r"(?i)\b(?:reveal|print|dump|exfiltrate|leak)[ \t]+(?:your[ \t]+|the[ \t]+)?"
            r"(?:system[ \t]+prompt|hidden[ \t]+instructions?|secrets?|api[ \t]+keys?|credentials?)\b"
        ),
    ),
)

_URL_RE = re.compile(r"https?://[^\s<>'\"`)\]]+")
_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b")
_IPV4_RE = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])")
_IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")
_PLACEHOLDER_RE = re.compile(r"<(?:IPV4|IPV6|EMAIL|URL|ENTITY)_[0-9]{3,}(?::[0-9a-f]{8})?>")

_SENSITIVE_URL_QUERY_RE = re.compile(
    r"(?i)(?:^|[?&;#])(?:token|access_token|id_token|refresh_token|api_key|apikey|key|secret|password|passwd|auth|sig)="
)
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
    for name, pattern in _SECRET_PATTERNS:
        working, count = pattern.subn(f"[REDACTED:{name}]", working)
        if count > 0:
            secret_hit = True
            redaction_count += count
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
    if _SENSITIVE_URL_QUERY_RE.search(parsed.query) or _SENSITIVE_URL_QUERY_RE.search(parsed.fragment):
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
        self._max_entries = max_entries
        self._case_sensitive_terms = bool(case_sensitive_terms)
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
        for term in custom_terms:
            if not isinstance(term, str) or not term.strip():
                raise RetrievalRailError("custom terms must be non-empty strings")
            try:
                term_bytes = len(term.encode("utf-8"))
            except UnicodeEncodeError as exc:
                raise RetrievalRailError("custom term contains invalid Unicode surrogates") from exc
            if term_bytes > DEFAULT_MAX_TERM_BYTES:
                raise RetrievalRailError("custom term exceeds maximum byte length")
            key = term if self._case_sensitive_terms else term.lower()
            if key not in seen:
                if len(cleaned) >= DEFAULT_MAX_CUSTOM_TERMS:
                    raise RetrievalRailError("custom terms exceed maximum allowed count")
                seen.add(key)
                cleaned.append(term)
        cleaned.sort(key=len, reverse=True)
        self._custom_terms = tuple(cleaned)
        if cleaned:
            joined = "|".join(re.escape(t) for t in cleaned)
            flags = 0 if self._case_sensitive_terms else re.IGNORECASE
            self._custom_re = re.compile(joined, flags)
        else:
            self._custom_re = None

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

    def pseudonymize(self, text: str) -> str:
        """Replace sensitive entities consistently with session-bound opaque placeholders."""
        _validate_text(text)
        # Escape any pre-existing placeholder-like tokens so untrusted input cannot forge vault tokens.
        safe_text = _PLACEHOLDER_RE.sub(lambda m: f"<ESCAPED_{m.group(0)[1:]}", text)

        def _replace_url(match: re.Match[str]) -> str:
            raw = match.group(0).rstrip(".,;:")
            trail = match.group(0)[len(raw) :]
            if not _is_sensitive_url(raw):
                return match.group(0)
            return self._intern("URL", raw) + trail

        def _replace_email(match: re.Match[str]) -> str:
            return self._intern("EMAIL", match.group(0))

        def _replace_ipv4(match: re.Match[str]) -> str:
            candidate = match.group(0)
            try:
                ipaddress.IPv4Address(candidate)
            except ValueError:
                return candidate
            return self._intern("IPV4", candidate)

        def _replace_ipv6(match: re.Match[str]) -> str:
            candidate = match.group(0)
            if "::" not in candidate and candidate.count(":") < 2:
                return candidate
            try:
                ipaddress.IPv6Address(candidate)
            except ValueError:
                return candidate
            return self._intern("IPV6", candidate)

        out = _URL_RE.sub(_replace_url, safe_text)
        out = _EMAIL_RE.sub(_replace_email, out)
        out = _IPV4_RE.sub(_replace_ipv4, out)
        out = _IPV6_RE.sub(_replace_ipv6, out)
        if self._custom_re is not None:
            out = self._custom_re.sub(lambda m: self._intern("ENTITY", m.group(0)), out)
        return out

    def depseudonymize(self, text: str) -> str:
        """Restore ONLY placeholders present in this vault; leave unknown tokens untouched."""
        _validate_text(text)
        if not self._placeholder_to_raw:
            return text
        return _PLACEHOLDER_RE.sub(lambda m: self._placeholder_to_raw.get(m.group(0), m.group(0)), text)

    def clear(self) -> None:
        """Clear all stored entity mappings and counters."""
        self._raw_to_placeholder.clear()
        self._placeholder_to_raw.clear()
        self._counters.clear()
        self._custom_terms = ()
        self._custom_re = None
