# SPDX-License-Identifier: Apache-2.0
"""Host-side authentication and API-egress Unix-domain socket broker (Tier-2 Podman Stage 2C-1).

Mediates outbound model and tool API requests from network-isolated (`--network=none`) rootless Podman worker
containers over a private per-run `0600` Unix-domain socket inside a `0700` run directory.

Security invariants:
- Per-run private socket directory (`0700`) verified with `O_NOFOLLOW` ancestor traversal; single owner-only `0600`
  socket unlinked deterministically via directory descriptors on shutdown, exception, or signal.
- Kernel peer authentication via `SO_PEERCRED` (`uid == expected_uid`, optional `gid == expected_gid`, `pid > 0`),
  failing closed on mismatch, `OSError`, or unsupported platform.
- Server-bound `run_id` and `worker_class` (never read from wire payloads or headers).
- Strict per-worker-class allowlist (scheme, exact host, port, method, segment-normalized path prefix).
- HTTPS-only by default; explicit `local_profile=True` opt-in required for local-model HTTP/LAN endpoints, with an
  optional `allow_overlay_cgnat=True` opt-in for RFC 6598 (`100.64.0.0/10`) overlay networks (still blocking cloud
  metadata such as `100.100.100.200` and `169.254.169.254`).
- DNS resolution and IP validation once before connect; TCP connects directly to the validated pinned IP (zero DNS
  rebinding / TOCTOU). External HTTPS profiles enforce public-only global unicast IPs (blocking cloud metadata,
  link-local, loopback, RFC1918, ULA, CGNAT, multicast, unspecified, reserved, and IPv4-mapped/NAT64/6to4/Teredo/
  deprecated-compatible IPv6 embeddings).
- HTTP 3xx redirects are NEVER followed; credentials can never carry across hosts.
- Strict header validation and scrubbing: rejects CRLF/control injection and HTTP/1.1 request smuggling; strips all
  hop-by-hop and caller-supplied authentication headers; injects host-side credentials strictly at the outbound
  dispatch boundary right before send; never logs or formats secrets into broker-generated output, strips raw upstream
  error bodies (3xx/4xx/5xx), rejects compressed 2xx responses on credentialed endpoints, and applies defense-in-depth
  scrubbing against verbatim and standard encoded (base64, URL-safe base64, hex, percent-encoded, JSON `\\uXXXX`
  escaped, and raw gzip) secret reflections in 2xx responses. Note: an authorized allowlisted upstream receives the
  credential over TLS and acts as an open semantic channel; arbitrary custom encodings by a compromised upstream remain
  an accepted architectural residual (see docs/podman-threat-model.md P13).
- TLS verification for external HTTPS profiles constructs an explicit TLS 1.2+ client context from a verified
  root-owned system CA bundle using `O_NOFOLLOW` descriptor checks, ignoring ambient `SSL_CERT_FILE` / `SSL_CERT_DIR`
  and proxy environment variables.
- Two-phase write-ahead audit logging via `safo.audit_chain` (`egress_attempt`, `egress_result`, `egress_deny`)
  containing metadata only (zero secrets, headers, prompts, or bodies), failing closed if pre-dispatch logging fails.
  If a closing `egress_result` write fails (or the non-blocking deferred-deny queue overflows), the broker latches
  audit halt under a dedicated non-blocking halt lock, synchronously shuts down (`SHUT_RDWR`) all registered active
  upstream sockets, and refuses all subsequent requests and any pre-send requests checked at the `send()` boundary; a
  request that had already entered kernel socket write concurrently with the closing audit failure is aborted
  best-effort via `SHUT_RDWR` so slow upstream I/O never holds `_audit_lock` or stalls peer workers.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import http.client
import ipaddress
import json
import math
import os
import re
import secrets
import selectors
import signal
import socket
import ssl
import stat
import struct
import threading
import time
import urllib.parse
import zlib
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import FrameType, MappingProxyType
from typing import Any, Literal, TextIO, cast

from safo import audit_chain, bounded, netguard, output, system_policy, trust
from safo.errors import ConfigError

# -- Constants & bounds ---------------------------------------------------------------------------------------

ACTOR_NAME = "safo-egress-broker"
SOCKET_FILENAME = "broker-ipc"
POLICY_FILENAME = "egress-policy.json"
MAX_UNIX_PATH_BYTES = 104  # Portable sun_path safety margin (Linux is 108 incl. NUL).

ALLOWED_METHODS = frozenset({"GET", "POST"})
ALLOWED_INBOUND_HEADERS = frozenset({"content-type", "accept"})
ALLOWED_RESPONSE_HEADERS = frozenset({"content-type", "retry-after"})

MAX_JSON_DEPTH = 32
MAX_HEADER_COUNT = 32
MAX_HEADER_NAME_BYTES = 128
MAX_HEADER_VALUE_BYTES = 4096
MAX_HEADER_BLOCK_BYTES = 16 * 1024
MAX_REQUEST_LINE_BYTES = 8192
MAX_PATH_BYTES = 4096
MAX_SECRET_FILE_BYTES = 4096

DEFAULT_CONNECT_TIMEOUT_S = 10.0
MIN_CONNECT_TIMEOUT_S = 1.0
MAX_CONNECT_TIMEOUT_S = 30.0

DEFAULT_READ_TIMEOUT_S = 120.0
MIN_READ_TIMEOUT_S = 5.0
MAX_READ_TIMEOUT_S = 600.0

DEFAULT_UDS_TIMEOUT_S = 5.0
DEFAULT_SHUTDOWN_GRACE_S = 5.0
SELECT_INTERVAL_S = 0.1
STREAM_CHUNK_BYTES = 65_536
_MAX_REJECT_DRAIN_BYTES = 64 * 1024
_REJECT_DRAIN_CHUNK_BYTES = 8192
_REJECT_DRAIN_TIMEOUT_S = 0.2
_MAX_GZIP_SCAN_BYTES = 4 << 20
_MAX_GZIP_MEMBERS = 8
_MAX_DEFERRED_DENIES = 256

MAX_CONFIG_REQUEST_BYTES = 16 << 20
MAX_CONFIG_RESPONSE_BYTES = 32 << 20
MAX_CONFIG_REQUESTS_PER_RUN = 10_000
MAX_CONFIG_IN_FLIGHT = 32

ERROR_CODES = frozenset(
    {
        "allowlist_denied",
        "bad_request",
        "size_limit_exceeded",
        "rate_limited",
        "upstream_redirect_refused",
        "upstream_timeout",
        "upstream_http_error",
        "broker_audit_failed",
        "broker_internal_error",
    }
)

ProtocolMode = Literal["json", "http"]
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
ResolverFn = Callable[..., list[Any]]
DialFn = Callable[[str, int, float], socket.socket]
PeerCredFn = Callable[[socket.socket], tuple[int, int, int]]

# -- Regexes & IP networks ------------------------------------------------------------------------------------

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_WORKER_CLASS_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_HEADER_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_SECRET_KEY_RE = re.compile(
    r"token|secret|password|passwd|privatekey|apikey|authorization|cookie|credential|session|signature"
)
_AUTH_QUERY_KEY_RE = re.compile(
    r"^(?:key|apikey|token|accesstoken|auth|authorization|secret|password|passwd|"
    r"credential|credentials|cookie|session|sig|signature|xgoogapikey|xapikey)$"
)
_PCT_SEQ_RE = re.compile(r"%([0-9A-Fa-f]{2})")
_PEM_BASE64_LINE_RE = re.compile(r"^[A-Za-z0-9+/=]+$")
_JSON_ESCAPE_RE = re.compile(
    rb'\\(?:u[Dd][89AaBb][0-9A-Fa-f]{2}\\u[Dd][CcDdEeFf][0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|["\\/bfnrt])'
)
_JSON_SIMPLE_ESCAPES: Mapping[int, bytes] = MappingProxyType(
    {
        ord('"'): b'"',
        ord("\\"): b"\\",
        ord("/"): b"/",
        ord("b"): b"\b",
        ord("f"): b"\f",
        ord("n"): b"\n",
        ord("r"): b"\r",
        ord("t"): b"\t",
    }
)

_EXTRA_METADATA: frozenset[IPAddress] = frozenset(
    ipaddress.ip_address(addr)
    for addr in (
        "169.254.169.254",
        "169.254.170.2",
        "169.254.169.253",
        "169.254.169.123",
        "100.100.100.200",
        "fd00:ec2::254",
    )
)
_THIS_NETWORK = ipaddress.ip_network("0.0.0.0/8")
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_BENCHMARK = ipaddress.ip_network("198.18.0.0/15")
_BROADCAST = ipaddress.IPv4Address("255.255.255.255")
_NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.ip_network("64:ff9b:1::/48")
_IPV4_TRANSLATED = ipaddress.ip_network("::ffff:0:0:0/96")
_ULA = ipaddress.ip_network("fc00::/7")
_DOC_V6 = ipaddress.ip_network("2001:db8::/32")

_UMASK_LOCK = threading.Lock()


# -- Exceptions -----------------------------------------------------------------------------------------------


class EgressBrokerError(ValueError):
    """Sanitized public broker refusal that never leaks secrets or raw untrusted payloads."""

    def __init__(self, reason: str, *, code: str = "broker_internal_error") -> None:
        self.reason = output.line(reason).strip()[:256] or "egress broker error"
        self.code = code if code in ERROR_CODES else "broker_internal_error"
        super().__init__(self.reason)


class _RequestRefusal(Exception):
    """Internal refusal carrying a closed wire error code and audit reason."""

    def __init__(self, code: str, audit_reason: str, *, http_status: int = 0) -> None:
        self.code = code if code in ERROR_CODES else "broker_internal_error"
        self.audit_reason = audit_reason
        self.http_status = http_status
        super().__init__(self.code)


# -- Secret providers -----------------------------------------------------------------------------------------


def _validate_secret_value(raw: str) -> str:
    if not isinstance(raw, str) or not raw:
        raise EgressBrokerError("auth credential is empty", code="broker_internal_error")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise EgressBrokerError("auth credential contains control characters", code="broker_internal_error")
    return raw


def env_secret_provider(var_name: str) -> Callable[[], str]:
    """Return a lazy secret provider reading a validated host environment variable."""
    if not isinstance(var_name, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", var_name):
        raise EgressBrokerError("invalid environment variable name for auth profile")

    def _read() -> str:
        val = os.environ.get(var_name, "")
        return _validate_secret_value(val)

    return _read


def file_secret_provider(path: Path) -> Callable[[], str]:
    """Return a lazy secret provider reading a trusted 0600 regular file via O_NOFOLLOW."""
    if not isinstance(path, Path) or not path.is_absolute() or ".." in path.parts:
        raise EgressBrokerError("invalid secret file path")

    def _read() -> str:
        try:
            raw = trust.read_trusted_regular_file(path, MAX_SECRET_FILE_BYTES)
        except ConfigError as exc:
            raise EgressBrokerError(f"cannot read trusted secret file: {exc}") from None
        try:
            text = raw.decode("utf-8").strip("\r\n")
        except UnicodeDecodeError:
            raise EgressBrokerError("secret file is not valid UTF-8") from None
        return _validate_secret_value(text)

    return _read


@dataclass(frozen=True)
class AuthProfile:
    """Host-side credential injection binding (secret provider never serialized or echoed)."""

    name: str
    header_name: str
    secret_provider: Callable[[], str] = field(repr=False)
    prefix: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not _PROFILE_NAME_RE.fullmatch(self.name):
            raise EgressBrokerError("invalid auth profile name")
        if (
            not isinstance(self.header_name, str)
            or not 1 <= len(self.header_name) <= MAX_HEADER_NAME_BYTES
            or not _HEADER_TOKEN_RE.fullmatch(self.header_name)
        ):
            raise EgressBrokerError("invalid auth header name")
        if not isinstance(self.prefix, str) or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in self.prefix):
            raise EgressBrokerError("invalid auth header prefix")
        if not callable(self.secret_provider):
            raise EgressBrokerError("auth profile requires a callable secret provider")


# -- IP validation & DNS pinning ------------------------------------------------------------------------------


def _unwrap_embedded_ips(ip: IPAddress) -> tuple[IPAddress, ...]:
    """Return `ip` along with every embedded IPv4 address encoded inside IPv6 transition schemes."""
    found: list[IPAddress] = [ip]
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            found.append(ip.ipv4_mapped)
        if ip.sixtofour is not None:
            found.append(ip.sixtofour)
        if ip.teredo is not None:
            found.extend(ip.teredo)
        if (
            ip in _NAT64_WELL_KNOWN
            or ip in _NAT64_LOCAL
            or ip in _IPV4_TRANSLATED
            or (int(ip) < (1 << 32) and ip not in (ipaddress.IPv6Address("::"), ipaddress.IPv6Address("::1")))
        ):
            found.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    return tuple(found)


_LOCAL_PROFILE_NETS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
)


def is_ip_allowed(ip: IPAddress, *, local_profile: bool, allow_overlay_cgnat: bool = False) -> bool:
    """Return True only if `ip` and all embedded IPv4 views satisfy the profile's destination rules."""
    for addr in _unwrap_embedded_ips(ip):
        if (
            netguard.blocked(addr)
            or addr in _EXTRA_METADATA
            or addr.is_link_local
            or addr.is_unspecified
            or addr.is_multicast
        ):
            return False
        if isinstance(addr, ipaddress.IPv4Address) and addr in _THIS_NETWORK:
            return False
        if local_profile:
            # Plain-HTTP local profile: loopback and private LAN only by default; RFC 6598 CGNAT (100.64.0.0/10,
            # e.g. Twingate/Tailscale) requires explicit allow_overlay_cgnat=True and still blocks metadata
            # (100.100.100.200, 169.254.169.254), link-local, and public global unicast ranges.
            in_local = any(addr in net for net in _LOCAL_PROFILE_NETS if net.version == addr.version)
            in_overlay = allow_overlay_cgnat and isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT
            if not (in_local or in_overlay):
                return False
        else:
            if not addr.is_global or addr.is_private or addr.is_loopback or addr.is_reserved:
                return False
            if isinstance(addr, ipaddress.IPv4Address) and (addr in _CGNAT or addr in _BENCHMARK or addr == _BROADCAST):
                return False
            if isinstance(addr, ipaddress.IPv6Address) and (
                addr in _ULA
                or addr in _NAT64_WELL_KNOWN
                or addr in _NAT64_LOCAL
                or addr in _IPV4_TRANSLATED
                or addr in _DOC_V6
            ):
                return False
    return True


def _parse_ip_strict(text: str) -> IPAddress | None:
    """Parse an IP literal (including octal/hex/decimal IPv4 via netguard) while refusing zone IDs."""
    if "%" in text:
        return None
    return netguard.literal(text)


def _validate_host_string(host: str, *, local_profile: bool, allow_overlay_cgnat: bool = False) -> str:
    """Validate an exact lowercase ASCII hostname or (if permitted) IP literal."""
    if not isinstance(host, str) or not host or len(host) > 253:
        raise EgressBrokerError("invalid endpoint host")
    if host != host.lower() or any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in host):
        raise EgressBrokerError("endpoint host must be lowercase printable ASCII without whitespace")
    if any(ch in host for ch in ("*", "/", "\\", "?", "#", "@", "%", "[", "]")):
        raise EgressBrokerError("endpoint host contains forbidden characters")

    ip = _parse_ip_strict(host)
    if ip is not None:
        if not is_ip_allowed(ip, local_profile=local_profile, allow_overlay_cgnat=allow_overlay_cgnat):
            raise EgressBrokerError("endpoint IP literal is blocked by destination policy", code="allowlist_denied")
        return str(ip)

    if ":" in host:
        raise EgressBrokerError("invalid IPv6 literal or unexpected port in host")
    if host.startswith(".") or host.endswith(".") or ".." in host:
        raise EgressBrokerError("endpoint host cannot have leading, trailing, or empty labels")
    labels = host.split(".")
    if any(not _HOSTNAME_LABEL_RE.fullmatch(label) for label in labels):
        raise EgressBrokerError("endpoint host has invalid DNS label")
    if not local_profile and (len(labels) < 2 or labels[-1] in ("localhost", "local", "internal")):
        raise EgressBrokerError("external HTTPS endpoint host must be a non-local FQDN", code="allowlist_denied")
    return host


def resolve_and_validate_ips(
    host: str,
    port: int,
    *,
    local_profile: bool,
    allow_overlay_cgnat: bool = False,
    resolver: ResolverFn | None = None,
) -> tuple[str, ...]:
    """Resolve `host` once, verify every returned IP, and fail closed if any IP is disallowed."""
    if "%" in host:
        raise _RequestRefusal("allowlist_denied", "ip_zone_id_denied")
    ip = _parse_ip_strict(host)
    if ip is not None:
        if not is_ip_allowed(ip, local_profile=local_profile, allow_overlay_cgnat=allow_overlay_cgnat):
            raise _RequestRefusal("allowlist_denied", "ip_blocked")
        return (str(ip),)

    lookup = resolver or netguard.resolver or socket.getaddrinfo
    try:
        infos = lookup(host, port, type=socket.SOCK_STREAM)
    except OSError:
        raise _RequestRefusal("upstream_http_error", "dns_resolution_failed") from None

    validated: list[str] = []
    seen: set[str] = set()
    for entry in infos:
        try:
            sockaddr = entry[4]
            raw_addr = str(sockaddr[0])
            if "%" in raw_addr:
                raise _RequestRefusal("allowlist_denied", "ip_zone_id_denied")
            parsed = ipaddress.ip_address(raw_addr)
        except _RequestRefusal:
            raise
        except (IndexError, TypeError, ValueError):
            raise _RequestRefusal("allowlist_denied", "ip_parse_failed") from None
        if not is_ip_allowed(parsed, local_profile=local_profile, allow_overlay_cgnat=allow_overlay_cgnat):
            raise _RequestRefusal("allowlist_denied", "ip_blocked")
        canonical = str(parsed)
        if canonical not in seen:
            seen.add(canonical)
            validated.append(canonical)
    if not validated:
        raise _RequestRefusal("upstream_http_error", "dns_empty_result")
    return tuple(validated)


# -- Path normalization & traversal defense -------------------------------------------------------------------


def _validate_path_prefix(prefix: str) -> str:
    """Validate a configured allowlist path prefix (never bare '/', no traversal, no percent-encoding)."""
    if (
        not isinstance(prefix, str)
        or not prefix.startswith("/")
        or prefix == "/"
        or len(prefix) > MAX_PATH_BYTES
        or any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in prefix)
        or any(ch in prefix for ch in ("?", "#", "\\", "%"))
        or "//" in prefix
    ):
        raise EgressBrokerError("invalid allowlist path prefix")
    normalized = prefix.rstrip("/")
    segments = normalized.split("/")[1:]
    if not segments or any(seg in ("", ".", "..") for seg in segments):
        raise EgressBrokerError("allowlist path prefix contains invalid segments")
    return normalized


def _check_query_string(query: str) -> None:
    """Reject control characters, malformed percent-encoding, and query-smuggled auth parameters."""
    if any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in query) or "#" in query or "\\" in query:
        raise _RequestRefusal("allowlist_denied", "invalid_query_chars")
    _check_percent_encoding(query, allow_slash_and_dot=True)
    for part in re.split(r"[&;]", query):
        if not part:
            continue
        raw_key = part.split("=", 1)[0]
        decoded_key = _decode_percent_once(raw_key)
        for candidate in (raw_key, decoded_key):
            folded = re.sub(r"[^a-z]", "", candidate.casefold())
            if _AUTH_QUERY_KEY_RE.fullmatch(folded):
                raise _RequestRefusal("allowlist_denied", "query_auth_smuggling")


def _decode_percent_once(text: str) -> str:
    def _sub(match: re.Match[str]) -> str:
        return chr(int(match.group(1), 16))

    return _PCT_SEQ_RE.sub(_sub, text)


def _check_percent_encoding(text: str, *, allow_slash_and_dot: bool) -> None:
    """Reject malformed percent-encoding, double-encoding, and encoded control/traversal bytes."""
    idx = 0
    length = len(text)
    while idx < length:
        if text[idx] == "%":
            if idx + 2 >= length:
                raise _RequestRefusal("allowlist_denied", "malformed_percent_encoding")
            hex_pair = text[idx + 1 : idx + 3]
            if not all(ch in "0123456789abcdefABCDEF" for ch in hex_pair):
                raise _RequestRefusal("allowlist_denied", "malformed_percent_encoding")
            code = int(hex_pair, 16)
            # Reject encoded control chars, NUL, non-ASCII, and double-encoding (%25).
            if code < 0x20 or code >= 0x7F or code == 0x25:
                raise _RequestRefusal("allowlist_denied", "forbidden_percent_encoding")
            # In path components, also reject encoded '/', '\', '.', '?', '#'.
            if not allow_slash_and_dot and code in (0x2E, 0x2F, 0x5C, 0x3F, 0x23):
                raise _RequestRefusal("allowlist_denied", "path_traversal_encoded")
            idx += 3
        else:
            idx += 1


def normalize_and_match_path(path: str, allowed_prefixes: tuple[str, ...]) -> tuple[str, str]:
    """Validate an inbound request path against traversal/smuggling and match a configured prefix.

    Returns `(validated_request_target, matched_prefix)` where `matched_prefix` is safe for audit logging.
    """
    if not isinstance(path, str) or not path or len(path) > MAX_PATH_BYTES or not path.startswith("/"):
        raise _RequestRefusal("allowlist_denied", "invalid_path")
    if any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in path) or "#" in path or "\\" in path:
        raise _RequestRefusal("allowlist_denied", "invalid_path_chars")

    if "?" in path:
        path_only, query = path.split("?", 1)
        _check_query_string(query)
    else:
        path_only, query = path, None

    if "//" in path_only or path_only == "/":
        raise _RequestRefusal("allowlist_denied", "invalid_path_segments")
    _check_percent_encoding(path_only, allow_slash_and_dot=False)

    # Check raw segments and decoded segments (defense-in-depth).
    stripped = path_only.rstrip("/")
    segments = stripped.split("/")[1:]
    if not segments:
        raise _RequestRefusal("allowlist_denied", "empty_path_segments")
    for seg in segments:
        decoded_seg = _decode_percent_once(seg)
        if seg in ("", ".", "..") or decoded_seg in ("", ".", "..") or "/" in decoded_seg or "\\" in decoded_seg:
            raise _RequestRefusal("allowlist_denied", "path_traversal")

    matched: str | None = None
    for prefix in allowed_prefixes:
        prefix_segs = prefix.split("/")[1:]
        if (
            len(segments) >= len(prefix_segs)
            and segments[: len(prefix_segs)] == prefix_segs
            and (matched is None or len(prefix) > len(matched))
        ):
            matched = prefix
    if matched is None:
        raise _RequestRefusal("allowlist_denied", "path_not_allowlisted")

    target = path_only if query is None else f"{path_only}?{query}"
    return target, matched


# -- Policy dataclasses & closed JSON parser ------------------------------------------------------------------


@dataclass(frozen=True)
class EndpointPolicy:
    """Allowlist definition for a single upstream endpoint."""

    endpoint_id: str
    host: str
    methods: tuple[str, ...]
    path_prefixes: tuple[str, ...]
    scheme: Literal["https", "http"] = "https"
    port: int = 443
    auth_profile: str | None = None
    local_profile: bool = False
    allow_overlay_cgnat: bool = False
    connect_timeout_s: float = DEFAULT_CONNECT_TIMEOUT_S
    read_timeout_s: float = DEFAULT_READ_TIMEOUT_S

    def __post_init__(self) -> None:
        if type(self.local_profile) is not bool:
            raise EgressBrokerError("local_profile must be a boolean")
        if type(self.allow_overlay_cgnat) is not bool:
            raise EgressBrokerError("allow_overlay_cgnat must be a boolean")
        if self.allow_overlay_cgnat and not self.local_profile:
            raise EgressBrokerError("allow_overlay_cgnat requires local_profile=True", code="allowlist_denied")
        if not isinstance(self.endpoint_id, str) or not _ID_RE.fullmatch(self.endpoint_id):
            raise EgressBrokerError("invalid endpoint_id")
        if self.scheme not in ("https", "http"):
            raise EgressBrokerError("endpoint scheme must be https or http")
        if self.scheme == "http" and not self.local_profile:
            raise EgressBrokerError("plain HTTP requires explicit local_profile opt-in", code="allowlist_denied")
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise EgressBrokerError("endpoint port must be an integer between 1 and 65535")
        clean_host = _validate_host_string(
            self.host,
            local_profile=self.local_profile,
            allow_overlay_cgnat=self.allow_overlay_cgnat,
        )
        object.__setattr__(self, "host", clean_host)

        if not isinstance(self.methods, tuple) or not self.methods:
            raise EgressBrokerError("endpoint methods must be a non-empty tuple")
        seen_methods: list[str] = []
        for method in self.methods:
            if not isinstance(method, str) or method not in ALLOWED_METHODS:
                raise EgressBrokerError("endpoint method not permitted (only GET and POST allowed)")
            if method not in seen_methods:
                seen_methods.append(method)
        object.__setattr__(self, "methods", tuple(seen_methods))

        if not isinstance(self.path_prefixes, tuple) or not self.path_prefixes:
            raise EgressBrokerError("endpoint path_prefixes must be a non-empty tuple")
        clean_prefixes = tuple(_validate_path_prefix(p) for p in self.path_prefixes)
        object.__setattr__(self, "path_prefixes", clean_prefixes)

        if self.auth_profile is not None and (
            not isinstance(self.auth_profile, str) or not _PROFILE_NAME_RE.fullmatch(self.auth_profile)
        ):
            raise EgressBrokerError("invalid endpoint auth_profile name")

        if (
            type(self.connect_timeout_s) not in (int, float)
            or not math.isfinite(self.connect_timeout_s)
            or not MIN_CONNECT_TIMEOUT_S <= float(self.connect_timeout_s) <= MAX_CONNECT_TIMEOUT_S
        ):
            raise EgressBrokerError("connect_timeout_s must be between 1 and 30 seconds")
        if (
            type(self.read_timeout_s) not in (int, float)
            or not math.isfinite(self.read_timeout_s)
            or not MIN_READ_TIMEOUT_S <= float(self.read_timeout_s) <= MAX_READ_TIMEOUT_S
        ):
            raise EgressBrokerError("read_timeout_s must be between 5 and 600 seconds")
        object.__setattr__(self, "connect_timeout_s", float(self.connect_timeout_s))
        object.__setattr__(self, "read_timeout_s", float(self.read_timeout_s))


@dataclass(frozen=True)
class WorkerClassPolicy:
    """Per-worker-class allowlist and resource bounds."""

    worker_class: str
    allowed_endpoints: tuple[str, ...]
    max_request_bytes: int = 4 << 20
    max_response_bytes: int = 16 << 20
    max_requests_per_run: int = 200
    max_in_flight: int = 2

    def __post_init__(self) -> None:
        if not isinstance(self.worker_class, str) or not _WORKER_CLASS_RE.fullmatch(self.worker_class):
            raise EgressBrokerError("invalid worker_class")
        if not isinstance(self.allowed_endpoints, tuple) or not self.allowed_endpoints:
            raise EgressBrokerError("allowed_endpoints must be a non-empty tuple")
        seen: list[str] = []
        for ep_id in self.allowed_endpoints:
            if not isinstance(ep_id, str) or not _ID_RE.fullmatch(ep_id):
                raise EgressBrokerError("invalid endpoint_id in worker_class allowed_endpoints")
            if ep_id not in seen:
                seen.append(ep_id)
        object.__setattr__(self, "allowed_endpoints", tuple(seen))

        for label, value, low, high in (
            ("max_request_bytes", self.max_request_bytes, 1, MAX_CONFIG_REQUEST_BYTES),
            ("max_response_bytes", self.max_response_bytes, 1, MAX_CONFIG_RESPONSE_BYTES),
            ("max_requests_per_run", self.max_requests_per_run, 1, MAX_CONFIG_REQUESTS_PER_RUN),
            ("max_in_flight", self.max_in_flight, 1, MAX_CONFIG_IN_FLIGHT),
        ):
            if type(value) is not int or not low <= value <= high:
                raise EgressBrokerError(f"invalid {label}")


@dataclass(frozen=True)
class EgressPolicy:
    """Validated closed-schema egress policy for all endpoints and worker classes."""

    endpoints: Mapping[str, EndpointPolicy]
    worker_classes: Mapping[str, WorkerClassPolicy]
    schema: int = 1

    def __post_init__(self) -> None:
        if type(self.schema) is not int or self.schema != 1:
            raise EgressBrokerError("egress policy schema must be 1")
        if not isinstance(self.endpoints, Mapping) or not self.endpoints:
            raise EgressBrokerError("egress policy requires at least one endpoint")
        if not isinstance(self.worker_classes, Mapping) or not self.worker_classes:
            raise EgressBrokerError("egress policy requires at least one worker class")
        ep_map: dict[str, EndpointPolicy] = {}
        for key, ep in self.endpoints.items():
            if not isinstance(ep, EndpointPolicy) or key != ep.endpoint_id:
                raise EgressBrokerError("endpoint mapping key must match endpoint_id")
            ep_map[key] = ep
        wc_map: dict[str, WorkerClassPolicy] = {}
        for key, wc in self.worker_classes.items():
            if not isinstance(wc, WorkerClassPolicy) or key != wc.worker_class:
                raise EgressBrokerError("worker_class mapping key must match worker_class")
            for ep_id in wc.allowed_endpoints:
                if ep_id not in ep_map:
                    raise EgressBrokerError("worker_class references unknown endpoint_id")
            wc_map[key] = wc
        object.__setattr__(self, "endpoints", MappingProxyType(ep_map))
        object.__setattr__(self, "worker_classes", MappingProxyType(wc_map))


def _check_finite_numbers(value: object, depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        raise EgressBrokerError("JSON exceeds nesting depth limit")
    if isinstance(value, dict):
        for child in value.values():
            _check_finite_numbers(child, depth + 1)
    elif isinstance(value, list):
        for child in value:
            _check_finite_numbers(child, depth + 1)
    elif isinstance(value, float) and not math.isfinite(value):
        raise EgressBrokerError("nonfinite number in JSON")


def _reject_secret_keys(value: object, depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        raise EgressBrokerError("policy JSON exceeds nesting depth limit")
    if isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str):
                raise EgressBrokerError("policy JSON keys must be strings")
            folded = re.sub(r"[^a-z]", "", key.casefold())
            if _SECRET_KEY_RE.search(folded):
                raise EgressBrokerError("policy JSON must not contain secret-shaped keys")
            _reject_secret_keys(child, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _reject_secret_keys(item, depth + 1)


def parse_egress_policy(data: Mapping[str, Any]) -> EgressPolicy:
    """Parse and strictly validate a closed-schema egress policy object."""
    if not isinstance(data, Mapping):
        raise EgressBrokerError("egress policy must be a JSON object")
    _check_finite_numbers(data)
    _reject_secret_keys(data)

    allowed_top = {"schema", "endpoints", "worker_classes"}
    if set(data.keys()) != allowed_top:
        raise EgressBrokerError("egress policy has missing or unknown top-level keys")
    schema = data["schema"]
    if type(schema) is not int or schema != 1:
        raise EgressBrokerError("egress policy schema must be 1")

    raw_endpoints = data["endpoints"]
    raw_classes = data["worker_classes"]
    if not isinstance(raw_endpoints, Mapping) or not isinstance(raw_classes, Mapping):
        raise EgressBrokerError("endpoints and worker_classes must be objects")

    ep_allowed_keys = {
        "scheme",
        "host",
        "port",
        "methods",
        "path_prefixes",
        "auth_profile",
        "local_profile",
        "allow_overlay_cgnat",
        "connect_timeout_s",
        "read_timeout_s",
    }
    ep_required_keys = {"scheme", "host", "port", "methods", "path_prefixes"}
    endpoints: dict[str, EndpointPolicy] = {}
    for ep_id, raw_ep in raw_endpoints.items():
        if not isinstance(ep_id, str) or not isinstance(raw_ep, Mapping):
            raise EgressBrokerError("invalid endpoint entry")
        keys = set(raw_ep.keys())
        if not ep_required_keys.issubset(keys) or not keys.issubset(ep_allowed_keys):
            raise EgressBrokerError("endpoint entry has missing or unknown keys")
        raw_methods = raw_ep["methods"]
        raw_prefixes = raw_ep["path_prefixes"]
        if not isinstance(raw_methods, list) or not isinstance(raw_prefixes, list):
            raise EgressBrokerError("endpoint methods and path_prefixes must be lists")
        endpoints[ep_id] = EndpointPolicy(
            endpoint_id=ep_id,
            scheme=cast(Literal["https", "http"], raw_ep["scheme"]),
            host=raw_ep["host"],
            port=raw_ep["port"],
            methods=tuple(raw_methods),
            path_prefixes=tuple(raw_prefixes),
            auth_profile=raw_ep.get("auth_profile"),
            local_profile=raw_ep.get("local_profile", False),
            allow_overlay_cgnat=raw_ep.get("allow_overlay_cgnat", False),
            connect_timeout_s=raw_ep.get("connect_timeout_s", DEFAULT_CONNECT_TIMEOUT_S),
            read_timeout_s=raw_ep.get("read_timeout_s", DEFAULT_READ_TIMEOUT_S),
        )

    wc_allowed_keys = {
        "allowed_endpoints",
        "max_request_bytes",
        "max_response_bytes",
        "max_requests_per_run",
        "max_in_flight",
    }
    wc_required_keys = {"allowed_endpoints"}
    worker_classes: dict[str, WorkerClassPolicy] = {}
    for wc_name, raw_wc in raw_classes.items():
        if not isinstance(wc_name, str) or not isinstance(raw_wc, Mapping):
            raise EgressBrokerError("invalid worker_class entry")
        keys = set(raw_wc.keys())
        if not wc_required_keys.issubset(keys) or not keys.issubset(wc_allowed_keys):
            raise EgressBrokerError("worker_class entry has missing or unknown keys")
        raw_allowed = raw_wc["allowed_endpoints"]
        if not isinstance(raw_allowed, list):
            raise EgressBrokerError("allowed_endpoints must be a list")
        worker_classes[wc_name] = WorkerClassPolicy(
            worker_class=wc_name,
            allowed_endpoints=tuple(raw_allowed),
            max_request_bytes=raw_wc.get("max_request_bytes", 4 << 20),
            max_response_bytes=raw_wc.get("max_response_bytes", 16 << 20),
            max_requests_per_run=raw_wc.get("max_requests_per_run", 200),
            max_in_flight=raw_wc.get("max_in_flight", 2),
        )

    return EgressPolicy(endpoints=endpoints, worker_classes=worker_classes, schema=1)


def load_egress_policy(
    *,
    user_dir: Path | None = None,
    system_dir: Path = system_policy.SYSTEM_DIR,
    filename: str = POLICY_FILENAME,
) -> tuple[system_policy.PolicySource, EgressPolicy]:
    """Load egress-policy.json through system_policy (/etc/safo takes strict precedence)."""
    resolved_user_dir = user_dir if user_dir is not None else Path.home() / ".config" / "safo"
    try:
        source, data = system_policy.read_policy_json(filename, user_dir=resolved_user_dir, system_dir=system_dir)
    except system_policy.SystemPolicyError as exc:
        raise EgressBrokerError(f"policy load refused: {exc.reason}") from None
    return source, parse_egress_policy(data)


# -- Peer credentials & private socket directory --------------------------------------------------------------


def read_peer_credentials(sock: socket.socket) -> tuple[int, int, int]:
    """Read kernel-verified (pid, uid, gid) via SO_PEERCRED, failing closed if unsupported."""
    if sock.family != socket.AF_UNIX:
        raise OSError("peer socket is not AF_UNIX")
    so_peercred = getattr(socket, "SO_PEERCRED", None)
    if not isinstance(so_peercred, int):
        raise OSError("SO_PEERCRED is not supported on this platform")
    raw = sock.getsockopt(socket.SOL_SOCKET, so_peercred, struct.calcsize("3i"))
    if len(raw) != struct.calcsize("3i"):
        raise OSError("unexpected SO_PEERCRED length")
    pid, uid, gid = struct.unpack("3i", raw)
    return int(pid), int(uid), int(gid)


def _open_verified_dir_chain(path: Path) -> int:
    """Walk every path component from '/' with O_NOFOLLOW and verify directory trust on each fd."""
    if not isinstance(path, Path) or not path.is_absolute() or ".." in path.parts or path == Path("/"):
        raise EgressBrokerError("socket base directory must be a non-root absolute path without '..'")
    parts = path.parts
    fd: int | None = None
    try:
        fd = os.open(parts[0], trust._DIR_FLAGS)
        trust._check_directory(fd, allow_private_group=True)
        for part in parts[1:]:
            nxt = os.open(part, trust._DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = nxt
            trust._check_directory(fd, allow_private_group=True)
        info = os.fstat(fd)
        if info.st_uid != trust.effective_uid():
            raise EgressBrokerError("socket base directory must be owned by the effective user")
        if info.st_mode & stat.S_IWOTH:
            raise EgressBrokerError("socket base directory must not be world-writable")
        if info.st_mode & stat.S_IWGRP and not trust._private_group_dir(info, True):
            raise EgressBrokerError("socket base directory must not be group-writable")
        return fd
    except EgressBrokerError:
        if fd is not None:
            os.close(fd)
        raise
    except (ConfigError, OSError):
        if fd is not None:
            os.close(fd)
        raise EgressBrokerError("socket base directory failed symlink or permission verification") from None


def _create_private_run_dir(base_dir: Path, run_id: str) -> tuple[int, int, Path]:
    """Create a fresh 0700 run directory under verified `base_dir`, returning (base_fd, run_dir_fd, run_dir)."""
    if not isinstance(run_id, str) or not _RUN_ID_RE.fullmatch(run_id) or ".." in run_id:
        raise EgressBrokerError("invalid run_id")
    run_dir = base_dir / run_id
    socket_path = run_dir / SOCKET_FILENAME
    if len(str(socket_path).encode("utf-8")) > MAX_UNIX_PATH_BYTES:
        raise EgressBrokerError("Unix socket path exceeds portable sun_path length limit")

    base_fd = _open_verified_dir_chain(base_dir)
    run_fd: int | None = None
    created = False
    try:
        try:
            os.mkdir(run_id, 0o700, dir_fd=base_fd)
            created = True
        except FileExistsError:
            raise EgressBrokerError("per-run socket directory already exists") from None
        except OSError:
            raise EgressBrokerError("could not create per-run socket directory") from None

        run_fd = os.open(run_id, trust._DIR_FLAGS, dir_fd=base_fd)
        # stat.S_IRWXU is exactly 0o700: owner-only, no group or other bits (a directory needs the x bit).
        os.fchmod(run_fd, stat.S_IRWXU)
        info = os.fstat(run_fd)
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != trust.effective_uid()
            or stat.S_IMODE(info.st_mode) != 0o700
        ):
            raise EgressBrokerError("per-run socket directory failed 0700 owner verification")
        return base_fd, run_fd, run_dir
    except BaseException:
        if run_fd is not None:
            os.close(run_fd)
        if created:
            with contextlib.suppress(OSError):
                os.rmdir(run_id, dir_fd=base_fd)
        os.close(base_fd)
        raise


def _bind_private_uds(run_dir: Path, run_fd: int) -> tuple[socket.socket, Path, os.stat_result]:
    """Bind a mode-0600 AF_UNIX SOCK_STREAM listener inside the verified 0700 run directory."""
    socket_path = run_dir / SOCKET_FILENAME
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    bound = False
    try:
        os.set_inheritable(sock.fileno(), False)
        with _UMASK_LOCK:
            old_umask = os.umask(0o177)
            try:
                sock.bind(str(socket_path))
                bound = True
            finally:
                os.umask(old_umask)
        info = os.stat(SOCKET_FILENAME, dir_fd=run_fd, follow_symlinks=False)
        if (
            not stat.S_ISSOCK(info.st_mode)
            or info.st_uid != trust.effective_uid()
            or stat.S_IMODE(info.st_mode) != 0o600
        ):
            raise EgressBrokerError("Unix socket failed 0600 owner verification")
        sock.listen(16)
        sock.setblocking(False)
        return sock, socket_path, info
    except BaseException:
        sock.close()
        if bound:
            with contextlib.suppress(OSError):
                os.unlink(SOCKET_FILENAME, dir_fd=run_fd)
        raise


# -- Header & body parsing / scrubbing ------------------------------------------------------------------------


@dataclass(frozen=True)
class _ParsedRequest:
    endpoint_id: str
    method: str
    path: str
    headers: Mapping[str, str]
    body: bytes


def _validate_and_scrub_inbound_headers(raw_headers: Mapping[str, Any]) -> dict[str, str]:
    """Validate ALL inbound headers against CRLF/control injection, then allowlist safe headers only."""
    if not isinstance(raw_headers, Mapping):
        raise _RequestRefusal("bad_request", "invalid_headers_type")
    if len(raw_headers) > MAX_HEADER_COUNT:
        raise _RequestRefusal("size_limit_exceeded", "too_many_headers")

    total_bytes = 0
    scrubbed: dict[str, str] = {}
    for raw_name, raw_value in raw_headers.items():
        if not isinstance(raw_name, str) or not isinstance(raw_value, str):
            raise _RequestRefusal("bad_request", "non_string_header")
        if (
            not raw_name
            or len(raw_name.encode("utf-8")) > MAX_HEADER_NAME_BYTES
            or not _HEADER_TOKEN_RE.fullmatch(raw_name)
        ):
            raise _RequestRefusal("bad_request", "invalid_header_name")
        value_bytes = raw_value.encode("utf-8", errors="surrogatepass")
        if len(value_bytes) > MAX_HEADER_VALUE_BYTES:
            raise _RequestRefusal("size_limit_exceeded", "header_value_too_large")
        # Reject CR, LF, NUL, and all ASCII control chars (allow SP 0x20 and HTAB 0x09).
        if any((ord(ch) < 0x20 and ch != "\t") or ord(ch) == 0x7F or ord(ch) > 0x7E for ch in raw_value):
            raise _RequestRefusal("bad_request", "header_injection")
        total_bytes += len(raw_name) + len(value_bytes) + 4
        if total_bytes > MAX_HEADER_BLOCK_BYTES:
            raise _RequestRefusal("size_limit_exceeded", "header_block_too_large")

        lower = raw_name.lower()
        if lower in ("transfer-encoding", "upgrade"):
            raise _RequestRefusal("bad_request", "forbidden_smuggling_header")
        if lower in ALLOWED_INBOUND_HEADERS:
            if lower in scrubbed:
                raise _RequestRefusal("bad_request", "duplicate_header")
            scrubbed[lower] = raw_value.strip(" \t")
    return scrubbed


def _check_json_depth_and_finite(value: object, depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        raise _RequestRefusal("bad_request", "json_depth_exceeded")
    if isinstance(value, dict):
        for child in value.values():
            _check_json_depth_and_finite(child, depth + 1)
    elif isinstance(value, list):
        for child in value:
            _check_json_depth_and_finite(child, depth + 1)
    elif isinstance(value, float) and not math.isfinite(value):
        raise _RequestRefusal("bad_request", "nonfinite_json_number")


def _max_json_frame_bytes(max_request_bytes: int) -> int:
    # Base64 expands body by 4/3; add bounded headroom for JSON envelope and headers.
    b64_bytes = ((max_request_bytes + 2) // 3) * 4
    return b64_bytes + MAX_HEADER_BLOCK_BYTES + 8192


def _parse_json_envelope(raw_frame: bytes, max_request_bytes: int) -> _ParsedRequest:
    """Decode and strictly validate a canonical framed JSON request envelope."""
    max_frame = _max_json_frame_bytes(max_request_bytes)
    if len(raw_frame) > max_frame:
        raise _RequestRefusal("size_limit_exceeded", "frame_too_large")
    try:
        payload = bounded.loads(raw_frame, max_frame)
    except (ValueError, UnicodeError):
        raise _RequestRefusal("bad_request", "malformed_json") from None
    if not isinstance(payload, dict):
        raise _RequestRefusal("bad_request", "envelope_not_object")
    _check_json_depth_and_finite(payload)

    allowed_keys = {"schema", "endpoint_id", "method", "path", "headers", "body", "body_b64"}
    required_keys = {"schema", "endpoint_id", "method", "path"}
    keys = set(payload.keys())
    if not required_keys.issubset(keys) or not keys.issubset(allowed_keys):
        raise _RequestRefusal("bad_request", "invalid_envelope_keys")
    if type(payload["schema"]) is not int or payload["schema"] != 1:
        raise _RequestRefusal("bad_request", "unsupported_schema")
    if "body" in payload and "body_b64" in payload:
        raise _RequestRefusal("bad_request", "ambiguous_body_fields")

    endpoint_id = payload["endpoint_id"]
    method = payload["method"]
    path = payload["path"]
    if not isinstance(endpoint_id, str) or not isinstance(method, str) or not isinstance(path, str):
        raise _RequestRefusal("bad_request", "invalid_envelope_field_types")

    raw_headers = payload.get("headers", {})
    headers = _validate_and_scrub_inbound_headers(raw_headers)

    if "body_b64" in payload:
        raw_b64 = payload["body_b64"]
        if not isinstance(raw_b64, str):
            raise _RequestRefusal("bad_request", "invalid_body_b64")
        try:
            body = base64.b64decode(raw_b64.encode("ascii"), validate=True)
        except (UnicodeEncodeError, binascii.Error, ValueError):
            raise _RequestRefusal("bad_request", "invalid_body_b64") from None
    elif "body" in payload:
        raw_body = payload["body"]
        if not isinstance(raw_body, str):
            raise _RequestRefusal("bad_request", "invalid_body_type")
        body = raw_body.encode("utf-8")
    else:
        body = b""

    if len(body) > max_request_bytes:
        raise _RequestRefusal("size_limit_exceeded", "request_body_too_large")
    if method == "GET" and body:
        raise _RequestRefusal("bad_request", "get_with_body_refused")

    return _ParsedRequest(endpoint_id=endpoint_id, method=method, path=path, headers=headers, body=body)


# -- Framed JSON UDS wire I/O ---------------------------------------------------------------------------------


def _recv_exact(sock: socket.socket, size: int, deadline: float, clock: Callable[[], float]) -> bytes:
    parts: list[bytes] = []
    remaining = size
    while remaining > 0:
        left = deadline - clock()
        if left <= 0:
            raise TimeoutError("UDS read deadline exceeded")
        sock.settimeout(left)
        chunk = sock.recv(min(remaining, STREAM_CHUNK_BYTES))
        if not chunk:
            raise EOFError("UDS peer closed connection")
        parts.append(chunk)
        remaining -= len(chunk)
    return b"".join(parts)


def _send_all_bounded(sock: socket.socket, data: bytes, deadline: float, clock: Callable[[], float]) -> None:
    view = memoryview(data)
    while view:
        left = deadline - clock()
        if left <= 0:
            raise TimeoutError("UDS write deadline exceeded")
        sock.settimeout(left)
        sent = sock.send(view)
        if sent <= 0:
            raise OSError("UDS peer closed connection during write")
        view = view[sent:]


def _read_json_frame(
    sock: socket.socket,
    max_frame_bytes: int,
    deadline: float,
    clock: Callable[[], float],
) -> bytes:
    header = _recv_exact(sock, 4, deadline, clock)
    (length,) = struct.unpack(">I", header)
    if length == 0:
        raise _RequestRefusal("bad_request", "empty_frame")
    if length > max_frame_bytes:
        raise _RequestRefusal("size_limit_exceeded", "frame_too_large")
    return _recv_exact(sock, length, deadline, clock)


def _write_json_frame(
    sock: socket.socket,
    reply: Mapping[str, Any],
    deadline: float,
    clock: Callable[[], float],
) -> None:
    _send_all_bounded(sock, _encode_json_frame(reply), deadline, clock)


# -- HTTP/1.1-over-UDS adapter (anti-smuggling) ---------------------------------------------------------------


def _read_http_over_uds(
    sock: socket.socket,
    max_request_bytes: int,
    deadline: float,
    clock: Callable[[], float],
) -> _ParsedRequest:
    """Parse one strict HTTP/1.1 request over UDS; reject smuggling, pipelining, CONNECT, and proxy URIs."""
    buf = bytearray()
    header_limit = MAX_REQUEST_LINE_BYTES + MAX_HEADER_BLOCK_BYTES + 4
    delimiter_idx = -1

    while delimiter_idx < 0:
        left = deadline - clock()
        if left <= 0:
            raise TimeoutError("UDS HTTP read deadline exceeded")
        sock.settimeout(left)
        chunk = sock.recv(min(4096, header_limit + 1 - len(buf)))
        if not chunk:
            raise _RequestRefusal("bad_request", "truncated_http_request")
        buf.extend(chunk)
        delimiter_idx = buf.find(b"\r\n\r\n")
        if delimiter_idx < 0 and len(buf) > header_limit:
            raise _RequestRefusal("size_limit_exceeded", "http_headers_too_large")

    raw_head = bytes(buf[:delimiter_idx])
    rest = bytearray(buf[delimiter_idx + 4 :])

    if b"\x00" in raw_head:
        raise _RequestRefusal("bad_request", "nul_in_http_headers")

    lines = raw_head.split(b"\r\n")
    # Reject bare CR or bare LF inside any header or request line (smuggling / response splitting).
    for raw_line in lines:
        if b"\r" in raw_line or b"\n" in raw_line:
            raise _RequestRefusal("bad_request", "bare_cr_or_lf")

    request_line_bytes = lines[0]
    if len(request_line_bytes) > MAX_REQUEST_LINE_BYTES:
        raise _RequestRefusal("size_limit_exceeded", "request_line_too_large")
    try:
        request_line = request_line_bytes.decode("ascii")
    except UnicodeDecodeError:
        raise _RequestRefusal("bad_request", "non_ascii_request_line") from None

    parts = request_line.split(" ")
    if len(parts) != 3:
        raise _RequestRefusal("bad_request", "malformed_request_line")
    method, target, version = parts
    if version not in ("HTTP/1.1", "HTTP/1.0"):
        raise _RequestRefusal("bad_request", "unsupported_http_version")
    if method == "CONNECT" or not target.startswith("/v1/egress/"):
        raise _RequestRefusal("bad_request", "disallowed_http_target")

    # Parse /v1/egress/<endpoint_id>/<upstream_path>
    suffix = target[len("/v1/egress/") :]
    if "/" not in suffix:
        raise _RequestRefusal("bad_request", "missing_upstream_path")
    endpoint_id, upstream_tail = suffix.split("/", 1)
    upstream_path = "/" + upstream_tail

    header_lines = lines[1:]
    if len(header_lines) > MAX_HEADER_COUNT:
        raise _RequestRefusal("size_limit_exceeded", "too_many_headers")

    parsed_headers: dict[str, str] = {}
    content_length: int | None = None
    has_transfer_encoding = False
    host_count = 0
    total_header_bytes = 0
    for raw_hdr in header_lines:
        if not raw_hdr or raw_hdr[0:1] in (b" ", b"\t"):
            raise _RequestRefusal("bad_request", "obs_fold_or_empty_header")
        colon = raw_hdr.find(b":")
        if colon <= 0:
            raise _RequestRefusal("bad_request", "malformed_header_line")
        raw_name_bytes = raw_hdr[:colon]
        raw_val_bytes = raw_hdr[colon + 1 :]
        try:
            name = raw_name_bytes.decode("ascii")
            value = raw_val_bytes.decode("ascii")
        except UnicodeDecodeError:
            raise _RequestRefusal("bad_request", "non_ascii_header") from None
        # Reject whitespace before colon (e.g. "Transfer-Encoding : chunked") and invalid token chars.
        if not _HEADER_TOKEN_RE.fullmatch(name):
            raise _RequestRefusal("bad_request", "invalid_header_name")
        if len(name) > MAX_HEADER_NAME_BYTES or len(value) > MAX_HEADER_VALUE_BYTES:
            raise _RequestRefusal("size_limit_exceeded", "header_too_large")
        # Validate control chars and total header block budget on EVERY header line before deduplication.
        if any((ord(ch) < 0x20 and ch != "\t") or ord(ch) >= 0x7F for ch in value):
            raise _RequestRefusal("bad_request", "header_injection")
        total_header_bytes += len(name) + len(value) + 4
        if total_header_bytes > MAX_HEADER_BLOCK_BYTES:
            raise _RequestRefusal("size_limit_exceeded", "header_block_too_large")
        lower = name.lower()
        stripped_val = value.strip(" \t")
        if lower == "transfer-encoding":
            has_transfer_encoding = True
        elif lower == "upgrade":
            raise _RequestRefusal("bad_request", "upgrade_forbidden")
        elif lower == "host":
            host_count += 1
            if host_count > 1:
                raise _RequestRefusal("bad_request", "duplicate_host_header")
            parsed_headers[lower] = stripped_val
        elif lower == "content-length":
            if content_length is not None:
                raise _RequestRefusal("bad_request", "duplicate_content_length")
            if not stripped_val.isascii() or not stripped_val.isdigit():
                raise _RequestRefusal("bad_request", "invalid_content_length")
            content_length = int(stripped_val)
            if content_length > max_request_bytes:
                raise _RequestRefusal("size_limit_exceeded", "request_body_too_large")
        elif lower in parsed_headers:
            if lower in ALLOWED_INBOUND_HEADERS:
                raise _RequestRefusal("bad_request", "duplicate_header")
        else:
            parsed_headers[lower] = stripped_val

    if has_transfer_encoding:
        raise _RequestRefusal("bad_request", "transfer_encoding_smuggling_refused")

    expected_body = content_length or 0
    if method == "GET" and expected_body > 0:
        raise _RequestRefusal("bad_request", "get_with_body_refused")
    if len(rest) > expected_body:
        # Extra bytes already queued after Content-Length indicates HTTP pipelining or smuggling.
        raise _RequestRefusal("bad_request", "pipelining_refused")
    if expected_body > len(rest):
        more = _recv_exact(sock, expected_body - len(rest), deadline, clock)
        rest.extend(more)

    # Check if any pipelined trailing bytes arrived immediately without waiting.
    try:
        sock.setblocking(False)
        try:
            trailing = sock.recv(1, socket.MSG_PEEK)
        except BlockingIOError:
            trailing = b""
        finally:
            sock.setblocking(True)
    except OSError:
        trailing = b""
    if trailing:
        raise _RequestRefusal("bad_request", "pipelining_refused")

    scrubbed = _validate_and_scrub_inbound_headers(parsed_headers)
    return _ParsedRequest(
        endpoint_id=endpoint_id,
        method=method,
        path=upstream_path,
        headers=scrubbed,
        body=bytes(rest),
    )


def _http_status_for_reply(reply: Mapping[str, Any]) -> tuple[int, str]:
    if reply.get("ok") is True:
        status = int(reply.get("status", 200))
        return status, http.client.responses.get(status, "OK")
    code = str(reply.get("code", "broker_internal_error"))
    mapping = {
        "allowlist_denied": (403, "Forbidden"),
        "bad_request": (400, "Bad Request"),
        "size_limit_exceeded": (413, "Payload Too Large"),
        "rate_limited": (429, "Too Many Requests"),
        "upstream_timeout": (504, "Gateway Timeout"),
        "upstream_redirect_refused": (502, "Bad Gateway"),
        "upstream_http_error": (502, "Bad Gateway"),
        "broker_audit_failed": (503, "Service Unavailable"),
        "broker_internal_error": (500, "Internal Server Error"),
    }
    return mapping.get(code, (500, "Internal Server Error"))


def _encode_json_frame(reply: Mapping[str, Any]) -> bytes:
    encoded = json.dumps(reply, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode(
        "ascii"
    )
    return struct.pack(">I", len(encoded)) + encoded


def _encode_http_over_uds(reply: Mapping[str, Any]) -> bytes:
    status, reason = _http_status_for_reply(reply)
    headers: list[tuple[str, str]] = [("Connection", "close")]
    if reply.get("ok") is True:
        if "body_b64" in reply:
            body_bytes = base64.b64decode(str(reply["body_b64"]).encode("ascii"))
        else:
            body_bytes = str(reply.get("body", "")).encode("utf-8")
        resp_headers = reply.get("headers")
        if isinstance(resp_headers, Mapping):
            for key, val in resp_headers.items():
                if key in ALLOWED_RESPONSE_HEADERS and isinstance(val, str):
                    headers.append((key, val))
    else:
        body_bytes = json.dumps(
            {"ok": False, "status": int(reply.get("status", 0)), "code": str(reply.get("code", ""))},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("ascii")
        headers.append(("Content-Type", "application/json"))
        resp_headers = reply.get("headers")
        if isinstance(resp_headers, Mapping) and "retry-after" in resp_headers:
            headers.append(("Retry-After", str(resp_headers["retry-after"])))

    headers.append(("Content-Length", str(len(body_bytes))))
    head_lines = [f"HTTP/1.1 {status} {reason}"]
    for name, val in headers:
        head_lines.append(f"{name}: {val}")
    return ("\r\n".join(head_lines) + "\r\n\r\n").encode("ascii") + body_bytes


def _write_http_over_uds(
    sock: socket.socket,
    reply: Mapping[str, Any],
    deadline: float,
    clock: Callable[[], float],
) -> None:
    _send_all_bounded(sock, _encode_http_over_uds(reply), deadline, clock)


# -- Pinned upstream HTTP/HTTPS connection --------------------------------------------------------------------


_SYSTEM_CA_BUNDLES = (
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
)
_TRUSTED_CA_ROOTS = (
    Path("/etc/ssl"),
    Path("/etc/pki"),
    Path("/usr/lib/ssl"),
    Path("/usr/share/ca-certificates"),
)
_MAX_CA_BUNDLE_BYTES = 4 << 20
_SECRET_PROVIDER_MAX_TIMEOUT_S = 5.0


def _default_dial(ip: str, port: int, timeout: float) -> socket.socket:
    return socket.create_connection((ip, port), timeout=timeout)


def _extract_pem_certificates(raw: bytes) -> str | None:
    """Decode a UTF-8 CA bundle (rejecting NULs) and return pure-ASCII PEM certificate blocks only."""
    if b"\x00" in raw:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None

    blocks: list[str] = []
    current: list[str] | None = None
    for raw_line in text.splitlines():
        line = raw_line.rstrip("\r")
        if line == "-----BEGIN CERTIFICATE-----":
            if current is not None:
                return None
            current = [line]
        elif line == "-----END CERTIFICATE-----":
            if current is None or len(current) < 2:
                return None
            current.append(line)
            blocks.append("\n".join(current))
            current = None
        elif current is not None:
            if not _PEM_BASE64_LINE_RE.fullmatch(line):
                return None
            current.append(line)
    if current is not None or not blocks:
        return None
    return "\n".join(blocks) + "\n"


def _read_trusted_root_ca_file(candidate: Path) -> str | None:
    """Resolve a fixed system CA candidate within trusted roots, verify root ownership via O_NOFOLLOW, and read PEM."""
    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    if not any(resolved == root or root in resolved.parents for root in _TRUSTED_CA_ROOTS):
        return None

    parts = resolved.parts
    dir_fd: int | None = None
    file_fd: int | None = None
    try:
        dir_fd = os.open(parts[0], trust._DIR_FLAGS)
        for part in parts[1:-1]:
            info = os.fstat(dir_fd)
            if info.st_uid != 0 or info.st_mode & trust.GROUP_OR_OTHER_WRITE:
                return None
            nxt = os.open(part, trust._DIR_FLAGS, dir_fd=dir_fd)
            os.close(dir_fd)
            dir_fd = nxt
        info = os.fstat(dir_fd)
        if info.st_uid != 0 or info.st_mode & trust.GROUP_OR_OTHER_WRITE:
            return None
        file_fd = os.open(parts[-1], trust._FILE_FLAGS, dir_fd=dir_fd)
        finfo = os.fstat(file_fd)
        if (
            not stat.S_ISREG(finfo.st_mode)
            or finfo.st_uid != 0
            or finfo.st_mode & trust.GROUP_OR_OTHER_WRITE
            or finfo.st_size <= 0
            or finfo.st_size > _MAX_CA_BUNDLE_BYTES
        ):
            return None
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(file_fd, min(STREAM_CHUNK_BYTES, _MAX_CA_BUNDLE_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > _MAX_CA_BUNDLE_BYTES:
                return None
        return _extract_pem_certificates(b"".join(chunks))
    except OSError:
        return None
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if dir_fd is not None:
            os.close(dir_fd)


def _require_secure_ssl_context(ctx: ssl.SSLContext) -> None:
    """Fail closed on a caller-supplied TLS context that weakens verification or the protocol floor."""
    if (
        not isinstance(ctx, ssl.SSLContext)
        or ctx.verify_mode != ssl.CERT_REQUIRED
        or ctx.check_hostname is not True
        or ctx.minimum_version == ssl.TLSVersion.MINIMUM_SUPPORTED
        or ctx.minimum_version < ssl.TLSVersion.TLSv1_2
    ):
        raise EgressBrokerError("ssl_context must verify certificates and hostnames and require TLS 1.2 or newer")


def _default_ssl_context(candidates: tuple[str, ...] | None = None) -> ssl.SSLContext:
    """Create a TLS 1.2+ context using only a verified root-owned system CA bundle (ignoring SSL_CERT_FILE/DIR)."""
    paths: list[Path] = []
    if candidates is not None:
        paths.extend(Path(c) for c in candidates)
    else:
        paths.extend(Path(c) for c in _SYSTEM_CA_BUNDLES)
        openssl_ca = ssl.get_default_verify_paths().openssl_cafile
        if openssl_ca and openssl_ca not in _SYSTEM_CA_BUNDLES:
            paths.append(Path(openssl_ca))

    pem_data: str | None = None
    for candidate in paths:
        pem_data = _read_trusted_root_ca_file(candidate)
        if pem_data is not None:
            break
    if pem_data is None:
        raise EgressBrokerError("no trusted root-owned system CA bundle found")

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    try:
        ctx.load_verify_locations(cadata=pem_data)
    except ssl.SSLError:
        raise EgressBrokerError("trusted system CA bundle could not be loaded") from None
    return ctx


def _secret_encoded_variants(secret: str) -> tuple[bytes, ...]:
    """Return verbatim, base64, URL-safe base64, and hex forms of `secret` for reflection checks."""
    raw = secret.encode("utf-8")
    variants: list[bytes] = [raw]
    if raw:
        b64_std = base64.b64encode(raw)
        b64_url = base64.urlsafe_b64encode(raw)
        hex_lower = raw.hex().encode("ascii")
        hex_upper = hex_lower.upper()
        for candidate in (
            b64_std,
            b64_std.rstrip(b"="),
            b64_url,
            b64_url.rstrip(b"="),
            hex_lower,
            hex_upper,
        ):
            if candidate and candidate not in variants:
                variants.append(candidate)
    return tuple(variants)


def _decode_json_escape_match(match: re.Match[bytes]) -> bytes:
    token = match.group(0)
    if len(token) == 2:
        return _JSON_SIMPLE_ESCAPES.get(token[1], token)
    if len(token) == 12:
        hi = int(token[2:6], 16)
        lo = int(token[8:12], 16)
        codepoint = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
        return chr(codepoint).encode("utf-8")
    codepoint = int(token[2:6], 16)
    if 0xD800 <= codepoint <= 0xDFFF:
        return token
    return chr(codepoint).encode("utf-8")


def _decode_json_escapes(data: bytes) -> bytes:
    """Decode standard JSON escapes (\\uXXXX, surrogate pairs, 2-char escapes) in O(N) with zero expansion."""
    return _JSON_ESCAPE_RE.sub(_decode_json_escape_match, data)


def _contains_secret_in_plain_or_escaped(data: bytes, variants: tuple[bytes, ...]) -> bool:
    if any(variant in data for variant in variants):
        return True
    if b"%" in data:
        unquoted = urllib.parse.unquote_to_bytes(data)
        if any(variant in unquoted for variant in variants):
            return True
        if b"%" in unquoted:
            unquoted_twice = urllib.parse.unquote_to_bytes(unquoted)
            if any(variant in unquoted_twice for variant in variants):
                return True
    if b"\\" in data:
        unescaped = _decode_json_escapes(data)
        if unescaped != data:
            if any(variant in unescaped for variant in variants):
                return True
            if b"%" in unescaped:
                unq = urllib.parse.unquote_to_bytes(unescaped)
                if any(variant in unq for variant in variants):
                    return True
            if b"\\" in unescaped:
                unescaped_twice = _decode_json_escapes(unescaped)
                if unescaped_twice != unescaped:
                    if any(variant in unescaped_twice for variant in variants):
                        return True
                    if b"%" in unescaped_twice:
                        unq2 = urllib.parse.unquote_to_bytes(unescaped_twice)
                        if any(variant in unq2 for variant in variants):
                            return True
    return False


def _inflate_gzip_bounded(data: bytes) -> tuple[bool, bytes]:
    """Bounded multi-member gzip inflation for reflection checks. Returns (hit_cap, inflated_bytes)."""
    remaining = data
    out: list[bytes] = []
    total = 0
    members = 0
    while remaining:
        if not remaining.startswith(b"\x1f\x8b"):
            break
        members += 1
        if members > _MAX_GZIP_MEMBERS:
            return True, b""
        decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
        budget = _MAX_GZIP_SCAN_BYTES - total
        try:
            chunk = decomp.decompress(remaining, budget + 1)
            if len(chunk) > budget or decomp.unconsumed_tail:
                return True, b""
            flushed = decomp.flush()
        except zlib.error:
            return False, b""
        total += len(chunk) + len(flushed)
        if total > _MAX_GZIP_SCAN_BYTES:
            return True, b""
        if chunk:
            out.append(chunk)
        if flushed:
            out.append(flushed)
        if not decomp.eof:
            break
        remaining = decomp.unused_data
    return False, b"".join(out)


def _contains_secret_encoding(data: bytes, secret: str) -> bool:
    """Detect verbatim, base64, hex, percent-encoded, JSON \\uXXXX escaped, or raw gzip reflections of `secret`."""
    variants = _secret_encoded_variants(secret)
    if _contains_secret_in_plain_or_escaped(data, variants):
        return True
    if data.startswith(b"\x1f\x8b"):
        hit_cap, inflated = _inflate_gzip_bounded(data)
        if hit_cap:
            return True
        if inflated and _contains_secret_in_plain_or_escaped(inflated, variants):
            return True
    return False


class _AuditHaltedAbort(Exception):
    """Internal sentinel raised when audit halt aborts a connecting or pre-send upstream request."""


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection bound exclusively to pre-validated resolved IP addresses."""

    auto_open = 0

    def __init__(
        self,
        host: str,
        port: int,
        *,
        pinned_ips: tuple[str, ...],
        connect_timeout: float,
        connect_deadline: float,
        clock: Callable[[], float],
        expired: Callable[[], bool],
        dial: DialFn,
        register_socket: Callable[[socket.socket, socket.socket | None], None] | None = None,
        unregister_socket: Callable[[socket.socket], None] | None = None,
        before_send: Callable[[], None] | None = None,
    ) -> None:
        super().__init__(host, port, timeout=connect_timeout)
        self._pinned_ips = pinned_ips
        self._connect_timeout = connect_timeout
        self._connect_deadline = connect_deadline
        self._clock = clock
        self._expired = expired
        self._dial = dial
        self._register_socket = register_socket
        self._unregister_socket = unregister_socket
        self._before_send = before_send

    def connect(self) -> None:
        last_err: OSError | None = None
        for ip in self._pinned_ips:
            left = self._connect_deadline - self._clock()
            if left <= 0 or self._expired():
                raise TimeoutError("upstream connect deadline exceeded")
            attempt = min(self._connect_timeout, left)
            try:
                sock = self._dial(ip, self.port, attempt)
            except OSError as exc:
                last_err = exc
                continue
            if self._clock() >= self._connect_deadline or self._expired():
                sock.close()
                raise TimeoutError("upstream connect deadline exceeded")
            if self._register_socket is not None:
                try:
                    self._register_socket(sock, None)
                except BaseException:
                    sock.close()
                    raise
            self.sock = sock
            return
        raise last_err or OSError("could not connect to any validated IP")

    def send(self, data: Any) -> None:
        if self.sock is None:
            if self.auto_open:
                self.connect()
            else:
                raise http.client.NotConnected()
        if self._before_send is not None:
            self._before_send()
        super().send(data)

    def close(self) -> None:
        sock = self.sock
        if sock is not None and self._unregister_socket is not None:
            self._unregister_socket(sock)
        super().close()


class _PinnedHTTPSConnection(_PinnedHTTPConnection):
    """HTTPSConnection bound to pre-validated IPs with SNI and certificate verification for `host`."""

    default_port = http.client.HTTPS_PORT

    def __init__(
        self,
        host: str,
        port: int,
        *,
        pinned_ips: tuple[str, ...],
        connect_timeout: float,
        connect_deadline: float,
        clock: Callable[[], float],
        expired: Callable[[], bool],
        dial: DialFn,
        ssl_context: ssl.SSLContext,
        register_socket: Callable[[socket.socket, socket.socket | None], None] | None = None,
        unregister_socket: Callable[[socket.socket], None] | None = None,
        before_send: Callable[[], None] | None = None,
    ) -> None:
        super().__init__(
            host,
            port,
            pinned_ips=pinned_ips,
            connect_timeout=connect_timeout,
            connect_deadline=connect_deadline,
            clock=clock,
            expired=expired,
            dial=dial,
            register_socket=register_socket,
            unregister_socket=unregister_socket,
            before_send=before_send,
        )
        self._ssl_context = ssl_context

    def connect(self) -> None:
        _require_secure_ssl_context(self._ssl_context)
        super().connect()
        left = self._connect_deadline - self._clock()
        if left <= 0 or self._expired():
            self.close()
            raise TimeoutError("upstream TLS deadline exceeded")
        raw_sock = self.sock
        if raw_sock is None:
            raise OSError("missing connected socket before TLS wrap")
        raw_sock.settimeout(min(self._connect_timeout, left))
        try:
            _require_secure_ssl_context(self._ssl_context)
            tls_sock = self._ssl_context.wrap_socket(raw_sock, server_hostname=self.host)
        except BaseException:
            self.close()
            raise
        if self._register_socket is not None:
            try:
                self._register_socket(tls_sock, raw_sock)
            except BaseException:
                self.sock = None
                with contextlib.suppress(OSError):
                    tls_sock.close()
                raise
        self.sock = tls_sock
        if self._clock() >= self._connect_deadline or self._expired():
            self.close()
            raise TimeoutError("upstream TLS deadline exceeded")


def _scrub_response_headers(
    raw_headers: list[tuple[str, str]],
    *,
    active_secret: str | None,
) -> dict[str, str]:
    """Allowlist safe ASCII response headers, strip control characters, and block any echoed secret."""
    clean: dict[str, str] = {}
    for name, value in raw_headers:
        lower = name.lower()
        if lower not in ALLOWED_RESPONSE_HEADERS:
            continue
        if any((ord(ch) < 0x20 and ch != "\t") or ord(ch) >= 0x7F for ch in value):
            continue
        trimmed = value.strip(" \t")[:MAX_HEADER_VALUE_BYTES]
        if active_secret and _contains_secret_encoding(trimmed.encode("utf-8", errors="ignore"), active_secret):
            continue
        if lower == "retry-after" and (not trimmed.isascii() or not trimmed.isdigit() or int(trimmed) > 86_400):
            continue
        clean[lower] = trimmed
    return clean


@dataclass(frozen=True)
class _UpstreamOutcome:
    ok: bool
    http_status: int
    outcome: str
    code: str | None
    headers: Mapping[str, str]
    body: bytes
    resp_bytes: int


# -- Main Host Egress Broker Server ---------------------------------------------------------------------------


def _safe_audit_label(value: str, fallback: str = "unknown") -> str:
    if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9._:/-]{1,64}", value):
        return value
    return fallback


class EgressBroker:
    """Per-run host-side auth and API-egress Unix-domain socket broker."""

    def __init__(
        self,
        *,
        run_id: str,
        worker_class: str,
        policy: EgressPolicy,
        audit_ledger: Path,
        socket_base_dir: Path,
        auth_profiles: Mapping[str, AuthProfile] | None = None,
        protocol: ProtocolMode = "json",
        expected_uid: int | None = None,
        expected_gid: int | None = None,
        uds_timeout_s: float = DEFAULT_UDS_TIMEOUT_S,
        shutdown_grace_s: float = DEFAULT_SHUTDOWN_GRACE_S,
        resolver: ResolverFn | None = None,
        dial: DialFn | None = None,
        ssl_context: ssl.SSLContext | None = None,
        peer_cred_fn: PeerCredFn | None = None,
        clock: Callable[[], float] = time.monotonic,
        log: TextIO | None = None,
    ) -> None:
        if not isinstance(run_id, str) or not _RUN_ID_RE.fullmatch(run_id):
            raise EgressBrokerError("invalid run_id")
        if not isinstance(policy, EgressPolicy):
            raise EgressBrokerError("expected an EgressPolicy instance")
        if worker_class not in policy.worker_classes:
            raise EgressBrokerError("worker_class is not defined in egress policy", code="allowlist_denied")
        if protocol not in ("json", "http"):
            raise EgressBrokerError("protocol must be 'json' or 'http'")
        if not isinstance(audit_ledger, Path) or not audit_ledger.is_absolute() or ".." in audit_ledger.parts:
            raise EgressBrokerError("audit_ledger must be an absolute path without '..'")
        if not isinstance(socket_base_dir, Path) or not socket_base_dir.is_absolute():
            raise EgressBrokerError("socket_base_dir must be an absolute path")
        if (
            type(uds_timeout_s) not in (int, float)
            or not math.isfinite(uds_timeout_s)
            or not 0.05 <= float(uds_timeout_s) <= 60.0
        ):
            raise EgressBrokerError("invalid uds_timeout_s")
        if (
            type(shutdown_grace_s) not in (int, float)
            or not math.isfinite(shutdown_grace_s)
            or not 0.1 <= float(shutdown_grace_s) <= 30.0
        ):
            raise EgressBrokerError("invalid shutdown_grace_s")

        profiles = dict(auth_profiles) if auth_profiles is not None else {}
        for key, profile in profiles.items():
            if not isinstance(profile, AuthProfile) or key != profile.name:
                raise EgressBrokerError("auth_profiles key must match AuthProfile.name")

        self._class_policy = policy.worker_classes[worker_class]
        for ep_id in self._class_policy.allowed_endpoints:
            ep = policy.endpoints[ep_id]
            if ep.auth_profile is not None and ep.auth_profile not in profiles:
                raise EgressBrokerError("endpoint references unconfigured auth_profile")

        self._run_id = run_id
        self._worker_class = worker_class
        self._policy = policy
        self._audit_ledger = audit_ledger
        self._socket_base_dir = socket_base_dir
        self._auth_profiles: Mapping[str, AuthProfile] = MappingProxyType(profiles)
        self._protocol: ProtocolMode = protocol
        effective_uid = trust.effective_uid()
        if expected_uid is not None and (type(expected_uid) is not int or expected_uid != effective_uid):
            raise EgressBrokerError("expected_uid must be None or the broker's effective uid")
        self._expected_uid = effective_uid
        if expected_gid is not None and (type(expected_gid) is not int or not 0 <= expected_gid <= 0xFFFFFFFF):
            raise EgressBrokerError("expected_gid must be None or a non-negative integer")
        self._expected_gid = expected_gid
        self._uds_timeout_s = float(uds_timeout_s)
        self._shutdown_grace_s = float(shutdown_grace_s)
        self._resolver = resolver
        self._dial: DialFn = dial or _default_dial
        needs_https = any(policy.endpoints[ep_id].scheme == "https" for ep_id in self._class_policy.allowed_endpoints)
        if ssl_context is not None:
            _require_secure_ssl_context(ssl_context)
        self._ssl_context: ssl.SSLContext | None = (
            ssl_context if ssl_context is not None else (_default_ssl_context() if needs_https else None)
        )
        self._peer_cred_fn: PeerCredFn = peer_cred_fn or read_peer_credentials
        self._clock = clock
        self._log = log

        self._lock = threading.Lock()
        self._lifecycle_lock = threading.Lock()
        self._audit_lock = threading.Lock()
        self._halt_lock = threading.Lock()
        self._deferred_deny_lock = threading.Lock()
        self._stopping = threading.Event()
        self._audit_halted = threading.Event()
        self._audit_halted_flag = False
        self._active_sockets: set[socket.socket] = set()
        self._deferred_denies: deque[dict[str, Any]] = deque()
        self._deny_flusher_thread: threading.Thread | None = None
        self._started = False
        self._closed = False

        self._in_flight = 0
        self._total_requests = 0
        self._reject_in_flight = 0
        self._max_reject_workers = max(4, min(16, self._class_policy.max_in_flight * 2))
        self._active_helpers = 0
        # Per-purpose pools ("dns", "secret"): one hung dependency cannot starve the other. `_max_active_helpers`
        # is the hard cap per purpose; `_stuck_by_purpose` counts helpers that outlived their deadline.
        self._max_active_helpers = max(4, self._class_policy.max_in_flight * 2)
        self._helpers_by_purpose: dict[str, int] = {}
        self._stuck_by_purpose: dict[str, int] = {}
        self._workers: set[threading.Thread] = set()
        self._cancel_hooks: set[Callable[[], None]] = set()
        self._accept_thread: threading.Thread | None = None

        self._base_fd: int | None = None
        self._run_fd: int | None = None
        self._run_dir: Path | None = None
        self._socket_path: Path | None = None
        self._socket_stat: os.stat_result | None = None
        self._listener: socket.socket | None = None

    @property
    def run_id(self) -> str:
        return self._run_id

    @property
    def worker_class(self) -> str:
        return self._worker_class

    @property
    def run_dir(self) -> Path | None:
        return self._run_dir

    @property
    def socket_path(self) -> Path | None:
        return self._socket_path

    def start(self) -> Path:
        """Create the private 0700 run directory and 0600 UDS listener, and start serving."""
        with self._lifecycle_lock:
            if self._started or self._closed or self._stopping.is_set():
                raise EgressBrokerError("broker cannot be started or restarted after stop/close")

            base_fd, run_fd, run_dir = _create_private_run_dir(self._socket_base_dir, self._run_id)
            try:
                listener, socket_path, sock_stat = _bind_private_uds(run_dir, run_fd)
            except BaseException:
                os.close(run_fd)
                with contextlib.suppress(OSError):
                    os.rmdir(self._run_id, dir_fd=base_fd)
                os.close(base_fd)
                self._closed = True
                raise

            self._base_fd = base_fd
            self._run_fd = run_fd
            self._run_dir = run_dir
            self._socket_path = socket_path
            self._socket_stat = sock_stat
            self._listener = listener
            self._started = True

            self._accept_thread = threading.Thread(
                target=self._accept_loop,
                name=f"safo-egress-{self._run_id}",
                daemon=True,
            )
            self._accept_thread.start()
            return socket_path

    def stop(self) -> None:
        """Signal the accept loop and active upstream calls to stop."""
        self._stopping.set()
        self._cancel_active_calls()

    def _cancel_active_calls(self) -> None:
        with self._lock:
            hooks = list(self._cancel_hooks)
        for hook in hooks:
            with contextlib.suppress(Exception):
                hook()

    def close(self) -> None:
        """Stop serving, cancel active calls, join workers within grace period, and remove UDS + run dir."""
        self.stop()
        with self._lifecycle_lock:
            self._closed = True
            listener = self._listener
            self._listener = None
            accept_thread = self._accept_thread
            self._accept_thread = None

        if listener is not None:
            with contextlib.suppress(OSError):
                listener.close()

        deadline = self._clock() + self._shutdown_grace_s
        if accept_thread is not None and accept_thread is not threading.current_thread():
            accept_thread.join(max(0.0, deadline - self._clock()))

        self._join_workers(deadline)
        with self._lifecycle_lock:
            self._cleanup_filesystem_locked()

    def _join_workers(self, deadline: float) -> None:
        with self._lock:
            workers = list(self._workers)
        for worker in workers:
            if worker is not threading.current_thread():
                worker.join(max(0.0, deadline - self._clock()))

    def _finish_accept_loop(self) -> None:
        """Deterministically close listener, drain workers, and unlink UDS/run_dir when stopping."""
        self._cancel_active_calls()
        with self._lifecycle_lock:
            listener = self._listener
            self._listener = None
            self._closed = True
        if listener is not None:
            with contextlib.suppress(OSError):
                listener.close()
        self._join_workers(self._clock() + self._shutdown_grace_s)
        with self._lifecycle_lock:
            self._cleanup_filesystem_locked()

    def _cleanup_filesystem_locked(self) -> None:
        run_fd = self._run_fd
        base_fd = self._base_fd
        sock_stat = self._socket_stat
        self._run_fd = None
        self._base_fd = None
        self._socket_stat = None

        try:
            if run_fd is not None:
                try:
                    current = os.stat(SOCKET_FILENAME, dir_fd=run_fd, follow_symlinks=False)
                    if sock_stat is None or os.path.samestat(current, sock_stat):
                        os.unlink(SOCKET_FILENAME, dir_fd=run_fd)
                except FileNotFoundError:
                    pass
                except OSError:
                    pass
        finally:
            if run_fd is not None:
                with contextlib.suppress(OSError):
                    os.close(run_fd)
            if base_fd is not None:
                with contextlib.suppress(OSError):
                    os.rmdir(self._run_id, dir_fd=base_fd)
                with contextlib.suppress(OSError):
                    os.close(base_fd)

    def __enter__(self) -> EgressBroker:
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    # -- Audit helpers ----------------------------------------------------------------------------------------

    def _is_audit_halted(self) -> bool:
        return self._audit_halted_flag or self._audit_halted.is_set()

    def _halt_audit_now(self) -> None:
        """Latch audit halt under _halt_lock and synchronously SHUT_RDWR every active upstream socket."""
        with self._halt_lock:
            self._audit_halted_flag = True
            for sock in list(self._active_sockets):
                with contextlib.suppress(OSError):
                    sock.shutdown(socket.SHUT_RDWR)
            self._audit_halted.set()
        self._cancel_active_calls()

    def _flush_deferred_denies_locked(self) -> bool:
        """Flush queued non-blocking egress_deny records while caller holds _audit_lock."""
        while True:
            with self._deferred_deny_lock:
                if not self._deferred_denies:
                    return True
                detail = self._deferred_denies.popleft()
            try:
                audit_chain.append(self._audit_ledger, "egress_deny", ACTOR_NAME, detail)
            except Exception:
                with self._deferred_deny_lock:
                    self._deferred_denies.clear()
                self._halt_audit_now()
                return False

    def _flush_deferred_denies_worker(self) -> None:
        """Single-flight background worker flushing deferred egress_deny records off _accept_loop."""
        me = threading.current_thread()
        try:
            while True:
                with self._audit_lock:
                    ok = self._flush_deferred_denies_locked()
                if not ok:
                    with self._deferred_deny_lock:
                        self._deferred_denies.clear()
                        if self._deny_flusher_thread is me:
                            self._deny_flusher_thread = None
                    return
                with self._deferred_deny_lock:
                    if not self._deferred_denies:
                        if self._deny_flusher_thread is me:
                            self._deny_flusher_thread = None
                        return
        finally:
            with self._deferred_deny_lock:
                if self._deny_flusher_thread is me:
                    self._deny_flusher_thread = None
            with self._lock:
                self._workers.discard(me)

    def _enqueue_deferred_deny(
        self,
        *,
        request_id: str,
        endpoint_id: str,
        host: str,
        method: str,
        reason_code: str,
        req_bytes: int,
    ) -> tuple[bool, threading.Thread | None]:
        """Queue a non-blocking egress_deny record without touching _audit_lock; fail closed on overflow."""
        detail = {
            "run_id": self._run_id,
            "request_id": request_id,
            "worker_class": self._worker_class,
            "endpoint_id": _safe_audit_label(endpoint_id),
            "host": _safe_audit_label(host),
            "method": method if method in ALLOWED_METHODS else "unknown",
            "reason_code": _safe_audit_label(reason_code),
            "req_bytes": max(0, int(req_bytes)),
        }
        overflow = False
        spawn_flusher: threading.Thread | None = None
        with self._deferred_deny_lock:
            if self._is_audit_halted():
                return False, None
            if len(self._deferred_denies) >= _MAX_DEFERRED_DENIES:
                overflow = True
            else:
                self._deferred_denies.append(detail)
                if self._deny_flusher_thread is None:
                    spawn_flusher = threading.Thread(
                        target=self._flush_deferred_denies_worker,
                        name=f"safo-egress-audit-{self._run_id[:12]}",
                        daemon=True,
                    )
                    self._deny_flusher_thread = spawn_flusher
        if overflow:
            self._halt_audit_now()
            return False, None
        return True, spawn_flusher

    def _start_deny_flusher(self, flusher: threading.Thread | None) -> bool:
        """Start the single-flight deferred-deny flusher thread, failing closed if thread creation fails."""
        if flusher is None:
            return True
        try:
            with self._lock:
                self._workers.add(flusher)
            flusher.start()
            return True
        except Exception:
            with self._lock:
                self._workers.discard(flusher)
            with self._deferred_deny_lock:
                self._deferred_denies.clear()
                if self._deny_flusher_thread is flusher:
                    self._deny_flusher_thread = None
            self._halt_audit_now()
            return False

    def _append_audit(self, event: str, detail: dict[str, Any]) -> None:
        """Append a metadata-only record to safo-audit-chain under a process lock."""
        with self._audit_lock:
            if not self._flush_deferred_denies_locked():
                raise EgressBrokerError("deferred audit flush failed", code="broker_audit_failed")
            audit_chain.append(self._audit_ledger, event, ACTOR_NAME, detail)

    def _append_attempt_serialized(self, detail: dict[str, Any]) -> bool:
        """Check audit halt and append egress_attempt atomically under _audit_lock."""
        with self._audit_lock:
            if self._is_audit_halted():
                return False
            if not self._flush_deferred_denies_locked():
                return False
            try:
                audit_chain.append(self._audit_ledger, "egress_attempt", ACTOR_NAME, detail)
                return True
            except Exception:
                return False

    def _append_result_serialized(self, detail: dict[str, Any]) -> bool:
        """Append egress_result under _audit_lock; on failure latch halt and shut down active sockets atomically."""
        with self._audit_lock:
            if self._is_audit_halted():
                return False
            if not self._flush_deferred_denies_locked():
                return False
            try:
                audit_chain.append(self._audit_ledger, "egress_result", ACTOR_NAME, detail)
                return True
            except Exception:
                self._halt_audit_now()
                return False

    def _run_bounded_call(
        self,
        fn: Callable[[], Any],
        timeout_s: float,
        *,
        timeout_code: str,
        timeout_reason: str,
        purpose: str = "generic",
    ) -> Any:
        """Run a blocking host helper (DNS or secret provider) under a deadline and reserved per-purpose slot."""
        with self._lock:
            if self._helpers_by_purpose.get(purpose, 0) >= self._max_active_helpers:
                stuck = self._stuck_by_purpose.get(purpose, 0)
                reason = "helper_stuck_cap" if stuck >= self._max_active_helpers else "helper_saturation"
                raise _RequestRefusal("rate_limited", f"{reason}_{purpose}")
            self._helpers_by_purpose[purpose] = self._helpers_by_purpose.get(purpose, 0) + 1
            self._active_helpers += 1
        done = threading.Event()
        timed_out = False

        def _release() -> None:
            with self._lock:
                self._active_helpers = max(0, self._active_helpers - 1)
                self._helpers_by_purpose[purpose] = max(0, self._helpers_by_purpose.get(purpose, 0) - 1)
                if timed_out:
                    self._stuck_by_purpose[purpose] = max(0, self._stuck_by_purpose.get(purpose, 0) - 1)
                done.set()

        result_box: list[Any] = []
        error_box: list[BaseException] = []

        def _runner() -> None:
            try:
                result_box.append(fn())
            except BaseException as exc:
                error_box.append(exc)
            finally:
                _release()

        thread = threading.Thread(target=_runner, daemon=True)
        try:
            thread.start()
        except BaseException:
            _release()
            raise

        deadline = self._clock() + timeout_s
        while not done.is_set():
            left = deadline - self._clock()
            if self._stopping.is_set() or left <= 0:
                did_timeout = False
                with self._lock:
                    if not done.is_set():
                        timed_out = True
                        self._stuck_by_purpose[purpose] = self._stuck_by_purpose.get(purpose, 0) + 1
                        did_timeout = True
                if did_timeout:
                    raise _RequestRefusal(timeout_code, timeout_reason)
                break
            done.wait(timeout=min(left, 0.05))

        if error_box:
            raise error_box[0]
        return result_box[0]

    def _audit_deny(
        self,
        *,
        request_id: str,
        endpoint_id: str,
        host: str,
        method: str,
        reason_code: str,
        req_bytes: int,
    ) -> bool:
        """Append an egress_deny record; return False if audit append fails."""
        detail = {
            "run_id": self._run_id,
            "request_id": request_id,
            "worker_class": self._worker_class,
            "endpoint_id": _safe_audit_label(endpoint_id),
            "host": _safe_audit_label(host),
            "method": method if method in ALLOWED_METHODS else "unknown",
            "reason_code": _safe_audit_label(reason_code),
            "req_bytes": max(0, int(req_bytes)),
        }
        try:
            self._append_audit("egress_deny", detail)
            return True
        except Exception:
            return False

    # -- Accept loop & admission control ----------------------------------------------------------------------

    def _accept_loop(self) -> None:
        try:
            with self._lifecycle_lock:
                listener = self._listener
            if listener is None:
                return
            with selectors.DefaultSelector() as selector:
                try:
                    selector.register(listener, selectors.EVENT_READ)
                except (OSError, ValueError):
                    return
                while not self._stopping.is_set():
                    try:
                        events = selector.select(SELECT_INTERVAL_S)
                    except (OSError, ValueError):
                        break
                    for _key, _mask in events:
                        if self._stopping.is_set():
                            break
                        try:
                            conn, _ = listener.accept()
                        except (BlockingIOError, InterruptedError):
                            continue
                        except OSError:
                            if self._stopping.is_set():
                                return
                            continue
                        self._admit_connection(conn)
        finally:
            self._finish_accept_loop()

    def _verify_peer(self, conn: socket.socket) -> bool:
        try:
            pid, uid, gid = self._peer_cred_fn(conn)
        except Exception:
            return False
        if pid <= 0 or uid != self._expected_uid:
            return False
        return not (self._expected_gid is not None and gid != self._expected_gid)

    def _admit_connection(self, conn: socket.socket) -> None:
        request_id = secrets.token_hex(12)
        if not self._verify_peer(conn):
            with contextlib.suppress(OSError):
                conn.close()
            _ok, spawn_flusher = self._enqueue_deferred_deny(
                request_id=request_id,
                endpoint_id="unknown",
                host="unknown",
                method="unknown",
                reason_code="peer_cred_denied",
                req_bytes=0,
            )
            self._start_deny_flusher(spawn_flusher)
            return

        admitted = False
        denial_reason = ""
        spawn_reject_worker = False
        with self._lock:
            if self._stopping.is_set():
                denial_reason = "broker_stopping"
            elif self._is_audit_halted():
                denial_reason = "broker_audit_failed"
            elif self._in_flight >= self._class_policy.max_in_flight:
                denial_reason = "concurrency_limit"
            elif self._total_requests >= self._class_policy.max_requests_per_run:
                denial_reason = "request_budget_exceeded"
            else:
                self._in_flight += 1
                self._total_requests += 1
                admitted = True

            if not admitted and not self._stopping.is_set() and self._reject_in_flight < self._max_reject_workers:
                self._reject_in_flight += 1
                spawn_reject_worker = True

        if not admitted:
            if spawn_reject_worker:
                reject_worker: threading.Thread | None = None
                try:
                    reject_worker = threading.Thread(
                        target=self._handle_rejected,
                        args=(conn, request_id, denial_reason),
                        name=f"safo-egress-rej-{request_id[:8]}",
                        daemon=True,
                    )
                    with self._lock:
                        self._workers.add(reject_worker)
                    reject_worker.start()
                    return
                except Exception:
                    with self._lock:
                        if reject_worker is not None:
                            self._workers.discard(reject_worker)
                        self._reject_in_flight = max(0, self._reject_in_flight - 1)
            # Rejection pool saturated, stopping, or thread creation failed: non-blocking reject on accept loop.
            self._fast_reject_nonblocking(conn, request_id, denial_reason)
            return

        worker: threading.Thread | None = None
        try:
            worker = threading.Thread(
                target=self._handle_worker,
                args=(conn, request_id),
                name=f"safo-egress-req-{request_id[:8]}",
                daemon=True,
            )
            with self._lock:
                self._workers.add(worker)
            worker.start()
        except Exception:
            with self._lock:
                if worker is not None:
                    self._workers.discard(worker)
                self._in_flight -= 1
                self._total_requests -= 1
            self._send_reply_nonblocking(
                conn,
                {"ok": False, "status": 0, "code": "rate_limited", "headers": {}, "body": ""},
            )
            with contextlib.suppress(OSError):
                conn.close()

    def _discard_nonblocking(self, conn: socket.socket, max_bytes: int) -> None:
        """Discard up to `max_bytes` already buffered on `conn` without ever blocking or accumulating memory."""
        remaining = max_bytes
        while remaining > 0:
            try:
                chunk = conn.recv(min(remaining, _REJECT_DRAIN_CHUNK_BYTES))
            except (BlockingIOError, InterruptedError, OSError):
                break
            if not chunk:
                break
            remaining -= len(chunk)

    def _send_reply_nonblocking(self, conn: socket.socket, reply: Mapping[str, Any]) -> None:
        """Best-effort single non-blocking reply write; never stalls the accept loop."""
        wire = _encode_http_over_uds(reply) if self._protocol == "http" else _encode_json_frame(reply)
        with contextlib.suppress(OSError):
            conn.setblocking(False)
            conn.send(wire)

    def _fast_reject_nonblocking(self, conn: socket.socket, request_id: str, denial_reason: str) -> None:
        """Constant-time non-blocking rejection path used when rejection workers are saturated or stopping."""
        code = "broker_audit_failed" if denial_reason == "broker_audit_failed" else "rate_limited"
        spawn_flusher: threading.Thread | None = None
        if denial_reason not in ("broker_stopping", "broker_audit_failed"):
            enqueued, spawn_flusher = self._enqueue_deferred_deny(
                request_id=request_id,
                endpoint_id="unknown",
                host="unknown",
                method="unknown",
                reason_code=denial_reason,
                req_bytes=0,
            )
            if not enqueued:
                code = "broker_audit_failed"
        reply = {"ok": False, "status": 0, "code": code, "headers": {}, "body": ""}
        try:
            conn.setblocking(False)
            self._discard_nonblocking(conn, _MAX_REJECT_DRAIN_BYTES)
            self._send_reply_nonblocking(conn, reply)
            with contextlib.suppress(OSError):
                conn.shutdown(socket.SHUT_WR)
            self._discard_nonblocking(conn, _MAX_REJECT_DRAIN_BYTES)
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                conn.close()
        self._start_deny_flusher(spawn_flusher)

    def _handle_rejected(self, conn: socket.socket, request_id: str, denial_reason: str) -> None:
        """Handle one rejected connection off the accept loop with bounded zero-buffering drain."""

        def _cancel() -> None:
            with contextlib.suppress(OSError):
                conn.shutdown(socket.SHUT_RDWR)

        with self._lock:
            self._cancel_hooks.add(_cancel)
        try:
            code = "broker_audit_failed" if denial_reason == "broker_audit_failed" else "rate_limited"
            if denial_reason not in ("broker_stopping", "broker_audit_failed") and not self._audit_deny(
                request_id=request_id,
                endpoint_id="unknown",
                host="unknown",
                method="unknown",
                reason_code=denial_reason,
                req_bytes=0,
            ):
                code = "broker_audit_failed"
            reply = {"ok": False, "status": 0, "code": code, "headers": {}, "body": ""}
            self._drain_request_best_effort(conn)
            self._send_reply_safe(conn, reply)
            with contextlib.suppress(OSError):
                conn.shutdown(socket.SHUT_WR)
            with contextlib.suppress(OSError):
                conn.setblocking(False)
                self._discard_nonblocking(conn, _MAX_REJECT_DRAIN_BYTES)
        finally:
            with self._lock:
                self._cancel_hooks.discard(_cancel)
            with contextlib.suppress(OSError):
                conn.close()
            with self._lock:
                self._reject_in_flight = max(0, self._reject_in_flight - 1)
                self._workers.discard(threading.current_thread())

    def _drain_request_best_effort(self, conn: socket.socket) -> None:
        """Discard at most 64 KiB of one rejected request in O(1) memory, honoring `_stopping` and a short deadline."""
        if self._protocol != "json":
            with contextlib.suppress(OSError):
                conn.setblocking(False)
                self._discard_nonblocking(conn, _MAX_REJECT_DRAIN_BYTES)
                conn.setblocking(True)
            return

        deadline = self._clock() + min(self._uds_timeout_s, _REJECT_DRAIN_TIMEOUT_S)

        def _recv_step(size: int) -> bytes:
            while True:
                if self._stopping.is_set():
                    raise EOFError("broker stopping")
                left = deadline - self._clock()
                if left <= 0:
                    raise TimeoutError("reject drain deadline exceeded")
                conn.settimeout(min(left, 0.05))
                try:
                    chunk = conn.recv(size)
                except TimeoutError:
                    continue
                if not chunk:
                    raise EOFError("peer closed")
                return chunk

        with contextlib.suppress(Exception):
            hdr = bytearray()
            while len(hdr) < 4:
                hdr.extend(_recv_step(4 - len(hdr)))
            (length,) = struct.unpack(">I", bytes(hdr))
            remaining = min(length, _MAX_REJECT_DRAIN_BYTES)
            while remaining > 0:
                chunk = _recv_step(min(remaining, _REJECT_DRAIN_CHUNK_BYTES))
                remaining -= len(chunk)

    def _send_reply_safe(self, conn: socket.socket, reply: Mapping[str, Any]) -> None:
        deadline = self._clock() + min(self._uds_timeout_s, 2.0)
        try:
            if self._protocol == "http":
                _write_http_over_uds(conn, reply, deadline, self._clock)
            else:
                _write_json_frame(conn, reply, deadline, self._clock)
        except (OSError, TimeoutError):
            pass

    def _handle_worker(self, conn: socket.socket, request_id: str) -> None:
        try:
            reply = self._serve_single_connection(conn, request_id)
            self._send_reply_safe(conn, reply)
        except Exception:
            if self._log is not None:
                output.write(self._log, f"egress broker internal error request_id={request_id}")
            self._send_reply_safe(
                conn,
                {"ok": False, "status": 0, "code": "broker_internal_error", "headers": {}, "body": ""},
            )
        finally:
            with contextlib.suppress(OSError):
                conn.close()
            with self._lock:
                self._in_flight -= 1
                self._workers.discard(threading.current_thread())

    # -- Request processing pipeline --------------------------------------------------------------------------

    def _serve_single_connection(self, conn: socket.socket, request_id: str) -> dict[str, Any]:
        uds_deadline = self._clock() + self._uds_timeout_s
        parsed: _ParsedRequest | None = None
        try:
            if self._protocol == "http":
                parsed = _read_http_over_uds(conn, self._class_policy.max_request_bytes, uds_deadline, self._clock)
            else:
                max_frame = _max_json_frame_bytes(self._class_policy.max_request_bytes)
                raw_frame = _read_json_frame(conn, max_frame, uds_deadline, self._clock)
                parsed = _parse_json_envelope(raw_frame, self._class_policy.max_request_bytes)
        except _RequestRefusal as exc:
            audit_ok = self._audit_deny(
                request_id=request_id,
                endpoint_id="unknown",
                host="unknown",
                method="unknown",
                reason_code=exc.audit_reason,
                req_bytes=0,
            )
            code = exc.code if audit_ok else "broker_audit_failed"
            return {"ok": False, "status": 0, "code": code, "headers": {}, "body": ""}
        except (TimeoutError, EOFError, OSError):
            self._audit_deny(
                request_id=request_id,
                endpoint_id="unknown",
                host="unknown",
                method="unknown",
                reason_code="uds_read_error",
                req_bytes=0,
            )
            return {"ok": False, "status": 0, "code": "bad_request", "headers": {}, "body": ""}

        return self._process_parsed_request(parsed, request_id)

    def _process_parsed_request(self, req: _ParsedRequest, request_id: str) -> dict[str, Any]:
        req_bytes = len(req.body)

        # 1. Endpoint allowlist check (server-bound worker_class only).
        endpoint = self._policy.endpoints.get(req.endpoint_id)
        if endpoint is None or req.endpoint_id not in self._class_policy.allowed_endpoints:
            audit_ok = self._audit_deny(
                request_id=request_id,
                endpoint_id=req.endpoint_id,
                host="unknown",
                method=req.method,
                reason_code="endpoint_not_allowlisted",
                req_bytes=req_bytes,
            )
            return {
                "ok": False,
                "status": 0,
                "code": "allowlist_denied" if audit_ok else "broker_audit_failed",
                "headers": {},
                "body": "",
            }

        # 2. Method allowlist check.
        if req.method not in endpoint.methods:
            audit_ok = self._audit_deny(
                request_id=request_id,
                endpoint_id=endpoint.endpoint_id,
                host=endpoint.host,
                method=req.method,
                reason_code="method_not_allowlisted",
                req_bytes=req_bytes,
            )
            return {
                "ok": False,
                "status": 0,
                "code": "allowlist_denied" if audit_ok else "broker_audit_failed",
                "headers": {},
                "body": "",
            }

        # 3. Path normalization & prefix check.
        try:
            validated_target, matched_prefix = normalize_and_match_path(req.path, endpoint.path_prefixes)
        except _RequestRefusal as exc:
            audit_ok = self._audit_deny(
                request_id=request_id,
                endpoint_id=endpoint.endpoint_id,
                host=endpoint.host,
                method=req.method,
                reason_code=exc.audit_reason,
                req_bytes=req_bytes,
            )
            return {
                "ok": False,
                "status": 0,
                "code": exc.code if audit_ok else "broker_audit_failed",
                "headers": {},
                "body": "",
            }

        # 4. Bounded DNS resolution and IP validation BEFORE connecting (eliminates rebinding / TOCTOU).
        try:
            pinned_ips = cast(
                tuple[str, ...],
                self._run_bounded_call(
                    lambda: resolve_and_validate_ips(
                        endpoint.host,
                        endpoint.port,
                        local_profile=endpoint.local_profile,
                        allow_overlay_cgnat=endpoint.allow_overlay_cgnat,
                        resolver=self._resolver,
                    ),
                    endpoint.connect_timeout_s,
                    timeout_code="upstream_timeout",
                    timeout_reason="dns_timeout",
                    purpose="dns",
                ),
            )
        except _RequestRefusal as exc:
            audit_ok = self._audit_deny(
                request_id=request_id,
                endpoint_id=endpoint.endpoint_id,
                host=endpoint.host,
                method=req.method,
                reason_code=exc.audit_reason,
                req_bytes=req_bytes,
            )
            return {
                "ok": False,
                "status": 0,
                "code": exc.code if audit_ok else "broker_audit_failed",
                "headers": {},
                "body": "",
            }

        # 5. Phase-1 write-ahead audit append (FAIL CLOSED: serialized with _audit_halted check).
        attempt_detail = {
            "run_id": self._run_id,
            "request_id": request_id,
            "worker_class": self._worker_class,
            "endpoint_id": endpoint.endpoint_id,
            "host": endpoint.host,
            "method": req.method,
            "path_prefix": matched_prefix,
            "req_bytes": req_bytes,
        }
        if not self._append_attempt_serialized(attempt_detail):
            return {"ok": False, "status": 0, "code": "broker_audit_failed", "headers": {}, "body": ""}

        # Recheck halt immediately before dispatch to block interleaved already-admitted requests.
        if self._is_audit_halted():
            return {"ok": False, "status": 0, "code": "broker_audit_failed", "headers": {}, "body": ""}

        # 6. Dispatch upstream with host-side credential injection at the boundary.
        started = self._clock()
        outcome = self._dispatch_upstream(
            endpoint=endpoint,
            pinned_ips=pinned_ips,
            method=req.method,
            target=validated_target,
            inbound_headers=req.headers,
            body=req.body,
        )
        duration_ms = max(0, int((self._clock() - started) * 1000))

        # 7. Phase-2 closing audit append (if closing append fails, halt subsequent requests atomically).
        result_detail = {
            "run_id": self._run_id,
            "request_id": request_id,
            "worker_class": self._worker_class,
            "endpoint_id": endpoint.endpoint_id,
            "host": endpoint.host,
            "method": req.method,
            "path_prefix": matched_prefix,
            "outcome": outcome.outcome,
            "http_status": outcome.http_status,
            "resp_bytes": outcome.resp_bytes,
            "duration_ms": duration_ms,
        }
        if not self._append_result_serialized(result_detail):
            return {"ok": False, "status": 0, "code": "broker_audit_failed", "headers": {}, "body": ""}

        if not outcome.ok:
            return {
                "ok": False,
                "status": outcome.http_status,
                "code": outcome.code or "upstream_http_error",
                "headers": dict(outcome.headers),
                "body": "",
            }

        try:
            body_text = outcome.body.decode("utf-8")
            return {
                "ok": True,
                "status": outcome.http_status,
                "headers": dict(outcome.headers),
                "body": body_text,
            }
        except UnicodeDecodeError:
            return {
                "ok": True,
                "status": outcome.http_status,
                "headers": dict(outcome.headers),
                "body_b64": base64.b64encode(outcome.body).decode("ascii"),
            }

    def _dispatch_upstream(
        self,
        *,
        endpoint: EndpointPolicy,
        pinned_ips: tuple[str, ...],
        method: str,
        target: str,
        inbound_headers: Mapping[str, str],
        body: bytes,
    ) -> _UpstreamOutcome:
        # Resolve host credential strictly at the outbound boundary right before send.
        active_secret: str | None = None
        outbound_headers: dict[str, str] = {"connection": "close", "accept-encoding": "identity"}
        for key, value in inbound_headers.items():
            if key in ALLOWED_INBOUND_HEADERS:
                outbound_headers[key] = value
        if body:
            outbound_headers["content-length"] = str(len(body))

        if endpoint.auth_profile is not None:
            profile = self._auth_profiles.get(endpoint.auth_profile)
            if profile is None:
                return _UpstreamOutcome(False, 0, "auth_missing", "broker_internal_error", {}, b"", 0)
            try:
                raw_secret = cast(
                    str,
                    self._run_bounded_call(
                        profile.secret_provider,
                        min(endpoint.connect_timeout_s, _SECRET_PROVIDER_MAX_TIMEOUT_S),
                        timeout_code="broker_internal_error",
                        timeout_reason="auth_provider_timeout",
                        purpose="secret",
                    ),
                )
                active_secret = _validate_secret_value(raw_secret)
            except _RequestRefusal as exc:
                return _UpstreamOutcome(False, 0, exc.audit_reason, exc.code, {}, b"", 0)
            except Exception:
                return _UpstreamOutcome(False, 0, "auth_error", "broker_internal_error", {}, b"", 0)
            outbound_headers[profile.header_name] = profile.prefix + active_secret

        if self._is_audit_halted():
            return _UpstreamOutcome(False, 0, "audit_halted", "broker_audit_failed", {}, b"", 0)

        start_time = self._clock()
        connect_deadline = start_time + endpoint.connect_timeout_s
        total_budget = endpoint.connect_timeout_s + endpoint.read_timeout_s
        total_deadline = start_time + total_budget
        read_deadline_box = [total_deadline]
        late = threading.Event()

        def _register_socket(new_sock: socket.socket, old_sock: socket.socket | None) -> None:
            with self._halt_lock:
                if old_sock is not None:
                    self._active_sockets.discard(old_sock)
                if self._is_audit_halted():
                    raise _AuditHaltedAbort()
                if late.is_set() or self._stopping.is_set():
                    raise TimeoutError("upstream connect cancelled")
                self._active_sockets.add(new_sock)

        def _unregister_socket(sock: socket.socket) -> None:
            with self._halt_lock:
                self._active_sockets.discard(sock)

        def _before_send() -> None:
            with self._halt_lock:
                if self._is_audit_halted():
                    raise _AuditHaltedAbort()
                if late.is_set() or self._stopping.is_set() or self._clock() >= read_deadline_box[0]:
                    raise TimeoutError("upstream read deadline exceeded")

        conn: _PinnedHTTPConnection
        if endpoint.scheme == "https":
            if self._ssl_context is None:
                return _UpstreamOutcome(False, 0, "tls_context_missing", "broker_internal_error", {}, b"", 0)
            try:
                _require_secure_ssl_context(self._ssl_context)
            except EgressBrokerError:
                return _UpstreamOutcome(False, 0, "insecure_tls_context", "broker_internal_error", {}, b"", 0)
            conn = _PinnedHTTPSConnection(
                endpoint.host,
                endpoint.port,
                pinned_ips=pinned_ips,
                connect_timeout=endpoint.connect_timeout_s,
                connect_deadline=connect_deadline,
                clock=self._clock,
                expired=lambda: late.is_set() or self._stopping.is_set() or self._is_audit_halted(),
                dial=self._dial,
                ssl_context=self._ssl_context,
                register_socket=_register_socket,
                unregister_socket=_unregister_socket,
                before_send=_before_send,
            )
        else:
            conn = _PinnedHTTPConnection(
                endpoint.host,
                endpoint.port,
                pinned_ips=pinned_ips,
                connect_timeout=endpoint.connect_timeout_s,
                connect_deadline=connect_deadline,
                clock=self._clock,
                expired=lambda: late.is_set() or self._stopping.is_set() or self._is_audit_halted(),
                dial=self._dial,
                register_socket=_register_socket,
                unregister_socket=_unregister_socket,
                before_send=_before_send,
            )

        def _cancel() -> None:
            late.set()
            with contextlib.suppress(Exception):
                if conn.sock is not None:
                    conn.sock.shutdown(socket.SHUT_RDWR)

        watchdog = threading.Timer(total_budget, _cancel)
        watchdog.daemon = True
        with self._lock:
            self._cancel_hooks.add(_cancel)
        watchdog.start()

        try:
            conn.connect()
            read_deadline = min(self._clock() + endpoint.read_timeout_s, total_deadline)
            read_deadline_box[0] = read_deadline
            left = read_deadline - self._clock()
            if left <= 0 or late.is_set() or self._stopping.is_set():
                raise TimeoutError("upstream read deadline exceeded")
            if conn.sock is not None:
                conn.sock.settimeout(left)

            # Verify audit health under _audit_lock, then release _audit_lock BEFORE blocking network I/O so one
            # slow or tarpitted upstream never stalls other workers' audit writes or _accept_loop (SEC-05).
            # conn.sock is already registered in _active_sockets under _halt_lock and conn.send() rechecks
            # _halt_lock right before socket write, while _halt_audit_now() synchronously runs SHUT_RDWR under
            # _halt_lock before exposing _audit_halted.
            with self._audit_lock:
                if self._is_audit_halted():
                    return _UpstreamOutcome(False, 0, "audit_halted", "broker_audit_failed", {}, b"", 0)
                if late.is_set() or self._stopping.is_set() or self._clock() >= read_deadline:
                    raise TimeoutError("upstream read deadline exceeded")
            conn.request(method, target, body=body if body else None, headers=outbound_headers)
            resp = conn.getresponse()
            status = int(resp.status)
            raw_resp_headers = resp.getheaders()
            safe_headers = _scrub_response_headers(raw_resp_headers, active_secret=active_secret)

            # NEVER follow HTTP 3xx redirects (zero credential carry to redirect targets).
            if 300 <= status <= 399:
                return _UpstreamOutcome(False, 0, "redirect_refused", "upstream_redirect_refused", {}, b"", 0)

            # HTTP 429: return immediately with zero retry loops and no raw error body.
            if status == 429:
                retry_hdr = {"retry-after": safe_headers["retry-after"]} if "retry-after" in safe_headers else {}
                return _UpstreamOutcome(False, 429, "rate_limited", "rate_limited", retry_hdr, b"", 0)

            # Upstream 4xx / 5xx: closed coded response without echoing raw upstream error bodies.
            if status >= 400:
                return _UpstreamOutcome(False, status, "http_error", "upstream_http_error", {}, b"", 0)

            # Non-2xx (e.g. 1xx unexpected) fails closed.
            if not 200 <= status <= 299:
                return _UpstreamOutcome(False, status, "http_error", "upstream_http_error", {}, b"", 0)

            # Reject compressed 2xx responses on credentialed endpoints so upstream cannot bypass reflection checks.
            if active_secret is not None:
                for hdr_name, hdr_val in raw_resp_headers:
                    if hdr_name.lower() == "content-encoding":
                        encodings = [tok.strip().lower() for tok in hdr_val.split(",") if tok.strip()]
                        if any(enc != "identity" for enc in encodings):
                            return _UpstreamOutcome(
                                False,
                                0,
                                "compressed_response_refused",
                                "broker_internal_error",
                                {},
                                b"",
                                0,
                            )

            # Stream response body with strict byte cap and single end-to-end deadline.
            max_resp = self._class_policy.max_response_bytes
            chunks: list[bytes] = []
            total_read = 0
            while True:
                left = read_deadline - self._clock()
                if left <= 0 or late.is_set() or self._stopping.is_set():
                    raise TimeoutError("upstream read deadline exceeded")
                if conn.sock is not None:
                    conn.sock.settimeout(left)
                to_read = min(STREAM_CHUNK_BYTES, max_resp - total_read + 1)
                chunk = resp.read(to_read)
                if not chunk:
                    break
                total_read += len(chunk)
                if total_read > max_resp:
                    return _UpstreamOutcome(False, 0, "response_too_large", "size_limit_exceeded", {}, b"", total_read)
                chunks.append(chunk)

            if late.is_set():
                raise TimeoutError("upstream read deadline exceeded")

            resp_body = b"".join(chunks)
            # Defense-in-depth: block verbatim or standard encoded reflection of the active host credential.
            if active_secret is not None and _contains_secret_encoding(resp_body, active_secret):
                return _UpstreamOutcome(False, 0, "secret_redacted", "broker_internal_error", {}, b"", len(resp_body))

            return _UpstreamOutcome(True, status, "ok", None, safe_headers, resp_body, len(resp_body))
        except _AuditHaltedAbort:
            return _UpstreamOutcome(False, 0, "audit_halted", "broker_audit_failed", {}, b"", 0)
        except EgressBrokerError:
            return _UpstreamOutcome(False, 0, "insecure_tls_context", "broker_internal_error", {}, b"", 0)
        except TimeoutError:
            if self._is_audit_halted():
                return _UpstreamOutcome(False, 0, "audit_halted", "broker_audit_failed", {}, b"", 0)
            return _UpstreamOutcome(False, 0, "timeout", "upstream_timeout", {}, b"", 0)
        except Exception:
            if self._is_audit_halted():
                return _UpstreamOutcome(False, 0, "audit_halted", "broker_audit_failed", {}, b"", 0)
            if late.is_set():
                return _UpstreamOutcome(False, 0, "timeout", "upstream_timeout", {}, b"", 0)
            return _UpstreamOutcome(False, 0, "transport_error", "upstream_http_error", {}, b"", 0)
        finally:
            watchdog.cancel()
            with self._lock:
                self._cancel_hooks.discard(_cancel)
            with contextlib.suppress(Exception):
                conn.close()


# -- Client helper & signal handling --------------------------------------------------------------------------


def uds_json_request(
    socket_path: Path,
    request: Mapping[str, Any],
    *,
    timeout_s: float = 30.0,
    max_response_bytes: int = MAX_CONFIG_RESPONSE_BYTES,
    clock: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Send one canonical framed JSON request over a broker UDS and return the parsed response dict."""
    encoded = json.dumps(request, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode(
        "ascii"
    )
    frame = struct.pack(">I", len(encoded)) + encoded
    deadline = clock() + timeout_s
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        left = deadline - clock()
        if left <= 0:
            raise TimeoutError("UDS connect deadline exceeded")
        sock.settimeout(left)
        sock.connect(str(socket_path))
        send_error: OSError | None = None
        try:
            _send_all_bounded(sock, frame, deadline, clock)
        except (BrokenPipeError, ConnectionResetError) as exc:
            # The broker may have refused early (e.g. audit halted) and closed; its structured reply may still
            # be readable. Try to read it before surfacing the write failure.
            send_error = exc
        max_reply = _max_json_frame_bytes(max_response_bytes)
        try:
            raw_reply = _read_json_frame(sock, max_reply, deadline, clock)
        except (OSError, EOFError):
            if send_error is not None:
                raise send_error from None
            raise
    parsed = bounded.loads(raw_reply, max_reply)
    if not isinstance(parsed, dict):
        raise EgressBrokerError("broker returned malformed JSON reply")
    return parsed


def install_signal_handlers(broker: EgressBroker) -> dict[int, Any]:
    """Install async-signal-safe SIGTERM/SIGINT handlers that trigger deterministic stop and UDS teardown."""
    previous: dict[int, Any] = {}

    def _on_signal(_signum: int, _frame: FrameType | None) -> None:
        # Only set the stop event inside the signal handler; the accept thread performs listener close and UDS unlink.
        broker._stopping.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        previous[int(sig)] = signal.getsignal(sig)
        signal.signal(sig, _on_signal)
    return previous


def restore_signal_handlers(previous: Mapping[int, Any]) -> None:
    """Restore signal handlers previously returned by `install_signal_handlers`."""
    for sig_num, handler in previous.items():
        signal.signal(sig_num, handler)
