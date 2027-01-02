# SPDX-License-Identifier: Apache-2.0
"""Vendor-neutral read-only SIEM adapter interface and hardened bounded HTTPS transport."""

from __future__ import annotations

import contextlib
import http.client
import inspect
import json
import math
import re
import socket
import ssl
import time
import urllib.parse
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from threading import Event, Lock, Thread, Timer
from types import MappingProxyType
from typing import Any, Protocol

from safo import bounded, egress_broker, netguard
from safo.hunt_siem_sanitize import Completeness as Completeness
from safo.hunt_siem_sanitize import SiemError as SiemError
from safo.hunt_siem_sanitize import (
    _BudgetStop,
    _req,
    is_selective_predicate,
    read_and_parse_response,
    sanitize_value,
    token_variants,
)

MAX_WINDOW_SECONDS, MAX_QUERY_HITS, MAX_QUERY_COST_UNITS = 900, 500, 1000
MAX_QUERY_TIME_SECONDS, MAX_QUERY_BYTES, MAX_ALLOWED_PAGES = 30.0, 2 * 1024 * 1024, 100
APPROVED_ADAPTER_VERSIONS: Mapping[str, frozenset[str]] = MappingProxyType({"http-json-search": frozenset({"1.0.0"})})
ALLOWED_AUTH_HEADERS = frozenset({"authorization", "x-api-key", "x-auth-token", "apikey"})
READONLY_SEARCH_PATH_RE = re.compile(r"^(?:/[A-Za-z0-9._-]+){0,4}/(?:_search|_msearch|search|query)$")

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_VER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?$")
_FIELD_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$")
_BAD_PATH_RE = re.compile(r"(?:%2e|%2f|%5c|%00|\\)", re.IGNORECASE)
_FORBIDDEN_SEGS = frozenset(
    {"_doc", "_update", "_delete", "_delete_by_query", "_update_by_query", "_bulk", "admin", "rules", "indices", "exec"}
)
_REDIRECTS = frozenset({301, 302, 303, 307, 308})


def _flt_ok(val: object, low: float, high: float, strict_low: bool = False) -> bool:
    if isinstance(val, bool) or not isinstance(val, int | float):
        return False
    n = float(val)
    return math.isfinite(n) and (n > low if strict_low else n >= low) and n <= high


@dataclass(frozen=True)
class AdapterCapabilities:
    adapter_id: str
    adapter_version: str
    supports_time_limit: bool | None
    supports_hit_limit: bool | None
    supports_cost_limit: bool | None

    def __post_init__(self) -> None:
        _req(isinstance(self.adapter_id, str) and bool(_ID_RE.fullmatch(self.adapter_id)), "invalid adapter_id")
        _req(isinstance(self.adapter_version, str) and bool(_VER_RE.fullmatch(self.adapter_version)), "bad version")


def verify_adapter_version(caps: AdapterCapabilities, approved: Mapping[str, frozenset[str]] | None = None) -> None:
    """Fail closed before loading if an adapter ID or version is not in the reviewed allowlist."""
    _req(isinstance(caps, AdapterCapabilities), "invalid capabilities")
    reg = APPROVED_ADAPTER_VERSIONS if approved is None else approved
    allowed = reg.get(caps.adapter_id) if isinstance(reg, Mapping) else None
    _req(isinstance(allowed, frozenset | set) and caps.adapter_version in allowed, "unapproved adapter version")


def require_full_limit_capabilities(caps: AdapterCapabilities) -> None:
    """Refuse any adapter lacking explicit boolean True support for time, hit, and cost limits."""
    _req(isinstance(caps, AdapterCapabilities), "invalid capabilities")
    for cap in ("supports_time_limit", "supports_hit_limit", "supports_cost_limit"):
        _req(getattr(caps, cap) is True, f"adapter capability {cap} is disabled or unknown")


@dataclass(frozen=True)
class SiemQuery:
    scope: str
    template_id: str
    start_utc: datetime
    end_utc: datetime
    predicate: str
    fields: tuple[str, ...]
    max_hits: int = MAX_QUERY_HITS
    max_cost_units: int = 100
    max_time_seconds: float = MAX_QUERY_TIME_SECONDS
    max_bytes: int = MAX_QUERY_BYTES
    max_window_seconds: int = MAX_WINDOW_SECONDS

    def __post_init__(self) -> None:
        validate_query(self)


def validate_query(req: SiemQuery, allowed_scopes: tuple[str, ...] | None = None) -> None:
    """Validate all query bounds and selectivity before any credential lookup or I/O."""
    _req(isinstance(req, SiemQuery), "invalid query")
    _req(isinstance(req.scope, str) and bool(_ID_RE.fullmatch(req.scope)), "invalid query scope")
    if allowed_scopes is not None:
        _req(bool(allowed_scopes) and req.scope in allowed_scopes, "query scope is not allowlisted")
    _req(isinstance(req.template_id, str) and bool(_ID_RE.fullmatch(req.template_id)), "invalid template_id")
    s_u, e_u = req.start_utc, req.end_utc
    _req(isinstance(s_u, datetime) and isinstance(e_u, datetime), "query time window requires UTC datetimes")
    _req(s_u.utcoffset() is not None and e_u.utcoffset() is not None, "query time window requires tz-aware UTC")
    _req(type(req.max_window_seconds) is int and 1 <= req.max_window_seconds <= MAX_WINDOW_SECONDS, "bad window")
    win = (e_u.astimezone(UTC) - s_u.astimezone(UTC)).total_seconds()
    _req(math.isfinite(win) and 0 < win <= req.max_window_seconds, "query time window invalid or exceeds limit")
    pred = req.predicate.strip() if isinstance(req.predicate, str) else ""
    bad_ch = any(ord(c) < 0x20 or ord(c) == 0x7F or c in "|;`" for c in pred)
    _req(
        bool(pred) and len(pred) <= 2048 and not bad_ch and is_selective_predicate(pred), "unselective query predicate"
    )
    _req(isinstance(req.fields, tuple) and 1 <= len(req.fields) <= 64, "query fields must be non-empty")
    _req(all(isinstance(f, str) and bool(_FIELD_RE.fullmatch(f)) for f in req.fields), "invalid or wildcard field")
    _req(type(req.max_hits) is int and 1 <= req.max_hits <= MAX_QUERY_HITS, "invalid max_hits")
    _req(type(req.max_cost_units) is int and 1 <= req.max_cost_units <= MAX_QUERY_COST_UNITS, "invalid max_cost_units")
    _req(type(req.max_bytes) is int and 1 <= req.max_bytes <= MAX_QUERY_BYTES, "invalid max_bytes")
    _req(_flt_ok(req.max_time_seconds, 0.0, MAX_QUERY_TIME_SECONDS, strict_low=True), "invalid max_time_seconds")


@dataclass(frozen=True)
class UntrustedSiemRecord:
    untrusted_data: bool
    fields: Mapping[str, Any]


@dataclass(frozen=True)
class SiemPage:
    records: tuple[UntrustedSiemRecord, ...]
    completeness: Completeness
    total_hits: int | None
    next_cursor: str | None
    pages_fetched: int
    bytes_received: int
    reason: str = ""
    cost_used: int = 0

    @property
    def can_claim_scoped_zero(self) -> bool:
        return self.completeness is Completeness.COMPLETE and self.total_hits == 0 and len(self.records) == 0


@dataclass(frozen=True)
class SiemConfig:
    endpoint_url: str
    capabilities: AdapterCapabilities
    credential_provider_name: str
    secret_name: str
    allowed_scopes: tuple[str, ...]
    auth_header: str = "Authorization"
    auth_prefix: str = "Bearer "
    max_pages: int = 20
    connect_timeout_s: float = 5.0
    approved_versions: Mapping[str, frozenset[str]] | None = None

    def __post_init__(self) -> None:
        url = self.endpoint_url
        _req(isinstance(url, str) and bool(url) and all(0x20 < ord(c) < 0x7F for c in url), "invalid endpoint_url")
        p = urllib.parse.urlsplit(url)
        host = p.hostname
        if not host or p.username is not None or p.password is not None or p.query or p.fragment:
            raise SiemError("endpoint_url contains forbidden components or missing host")
        _req(p.scheme == "https", "endpoint_url requires https")
        _req(not netguard.literal_blocked(host), "endpoint host IP is blocked")
        unq = urllib.parse.unquote(p.path)
        segs = unq.split("/")
        bad_seg = any(
            seg in (".", "..") or "\\" in seg or "\x00" in seg or seg.lower() in _FORBIDDEN_SEGS for seg in segs
        )
        path_ok = (
            bool(p.path)
            and "//" not in p.path
            and not _BAD_PATH_RE.search(p.path)
            and bool(READONLY_SEARCH_PATH_RE.fullmatch(unq))
        )
        _req(path_ok and not bad_seg, "endpoint_url path is not an allowlisted read-only search route")
        try:
            port = p.port
        except ValueError:
            raise SiemError("endpoint_url has invalid port") from None
        _req(port is None or 1 <= port <= 65535, "endpoint_url has invalid port")
        cp, sn = self.credential_provider_name, self.secret_name
        _req(isinstance(cp, str) and bool(_ID_RE.fullmatch(cp)), "bad credential_provider_name")
        _req(isinstance(sn, str) and bool(_ID_RE.fullmatch(sn)), "bad secret_name")
        _req(isinstance(self.auth_header, str) and self.auth_header.lower() in ALLOWED_AUTH_HEADERS, "bad auth_header")
        _req(isinstance(self.auth_prefix, str) and all(0x20 <= ord(c) < 0x7F for c in self.auth_prefix), "bad prefix")
        sc = self.allowed_scopes
        _req(
            isinstance(sc, tuple) and bool(sc) and all(isinstance(s, str) and bool(_ID_RE.fullmatch(s)) for s in sc),
            "allowed_scopes must be non-empty",
        )
        _req(type(self.max_pages) is int and 1 <= self.max_pages <= MAX_ALLOWED_PAGES, "invalid max_pages")
        _req(_flt_ok(self.connect_timeout_s, 0.1, 30.0), "invalid connect_timeout_s")
        verify_adapter_version(self.capabilities, self.approved_versions)


class SiemAdapter(Protocol):
    @property
    def capabilities(self) -> AdapterCapabilities: ...
    def query(self, request: SiemQuery, *, deadline: float | None = None) -> SiemPage: ...


def _build_page_payload(req: SiemQuery, rem_t: float, rem_h: int, rem_c: int, cursor: str | None) -> bytes:
    _req(rem_t > 0 and rem_h > 0 and rem_c > 0, "query budget exhausted before wire serialization")
    body: dict[str, Any] = {
        "scope": req.scope,
        "template_id": req.template_id,
        "start_utc": req.start_utc.astimezone(UTC).isoformat(),
        "end_utc": req.end_utc.astimezone(UTC).isoformat(),
        "predicate": req.predicate,
        "fields": list(req.fields),
        "limits": {"time_limit_seconds": round(rem_t, 3), "hit_limit": rem_h, "cost_limit": rem_c},
    }
    if cursor is not None:
        body["cursor"] = cursor
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    lim = bounded.loads(raw, limit=MAX_QUERY_BYTES).get("limits")
    if not isinstance(lim, dict):
        raise SiemError("serialized payload missing required backend limits")
    _req(_flt_ok(lim.get("time_limit_seconds"), 0.0, MAX_QUERY_TIME_SECONDS, strict_low=True), "missing time limit")
    _req(type(lim.get("hit_limit")) is int and lim["hit_limit"] > 0, "missing hit limit")
    _req(type(lim.get("cost_limit")) is int and lim["cost_limit"] > 0, "missing cost limit")
    return raw


def _accepts_cancel_kwarg(fn: Callable[..., str]) -> bool:
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    return "cancel_event" in params or any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())


def _fetch_cred(cred_fn: Callable[..., str], provider_name: str, secret_name: str, timeout_s: float, slot: Lock) -> str:
    if timeout_s <= 0:
        raise _BudgetStop(Completeness.INCOMPLETE, "deadline_exceeded", 0)
    if not slot.acquire(blocking=False):
        raise SiemError("credential provider busy")
    done, cancel, box = Event(), Event(), list[tuple[bool, Any]]()
    pass_cancel = _accepts_cancel_kwarg(cred_fn)

    def _run() -> None:
        try:
            res = (
                cred_fn(provider_name, secret_name, cancel_event=cancel)
                if pass_cancel
                else cred_fn(provider_name, secret_name)
            )
            box.append((True, res))
        except Exception as exc:
            box.append((False, exc))
        finally:
            done.set()
            slot.release()

    worker = Thread(target=_run, daemon=True)
    try:
        worker.start()
    except Exception:
        slot.release()
        raise
    if not done.wait(timeout=timeout_s):
        cancel.set()
        raise _BudgetStop(Completeness.INCOMPLETE, "deadline_exceeded", 0)
    ok, val = box[0]
    if not ok:
        raise SiemError("credential provider failed") from None
    if not isinstance(val, str) or not val or not all(0x20 <= ord(c) < 0x7F for c in val):
        raise SiemError("invalid token")
    return val


class _PinnedIPHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection dialing pre-validated IPs directly while preserving TLS SNI and Host."""

    def __init__(
        self,
        host: str,
        port: int,
        pinned_ips: tuple[str, ...],
        *,
        timeout: float,
        context: ssl.SSLContext,
        deadline: float,
        clock: Callable[[], float],
    ) -> None:
        super().__init__(host, port, timeout=timeout, context=context)
        self._pinned_ips, self._tls_ctx, self._deadline, self._clock = pinned_ips, context, deadline, clock

    def connect(self) -> None:
        last: OSError | None = None
        for ip in self._pinned_ips:
            left = self._deadline - self._clock()
            if left <= 0:
                raise TimeoutError("connect deadline passed")
            t_out = left if self.timeout is None else min(float(self.timeout), left)
            try:
                raw = socket.create_connection((ip, self.port), t_out)
                rem_tls = self._deadline - self._clock()
                if rem_tls <= 0:
                    raw.close()
                    raise TimeoutError("deadline_exceeded")
                raw.settimeout(rem_tls)
                try:
                    self.sock = self._tls_ctx.wrap_socket(raw, server_hostname=self.host)
                except OSError:
                    raw.close()
                    raise
                return
            except OSError as err:
                last = err
        raise last or OSError("pinned connect failed")


class HttpJsonSearchAdapter:
    """Hardened, vendor-neutral, read-only HTTPS JSON SIEM search adapter."""

    def __init__(
        self,
        config: SiemConfig,
        credential_provider: Callable[..., str],
        *,
        ssl_context: ssl.SSLContext | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        _req(isinstance(config, SiemConfig), "config must be a SiemConfig instance")
        verify_adapter_version(config.capabilities, config.approved_versions)
        _req(callable(credential_provider), "credential_provider must be callable")
        if ssl_context is not None:
            try:
                egress_broker._require_secure_ssl_context(ssl_context)
            except egress_broker.EgressBrokerError:
                raise SiemError("insecure SSL context refused") from None
        self._config, self._cred_fn, self._ssl_ctx, self._clock = config, credential_provider, ssl_context, clock
        self._cred_slot = Lock()
        p = urllib.parse.urlsplit(config.endpoint_url)
        self._host, self._path, self._port = p.hostname or "", p.path, p.port or 443

    def __repr__(self) -> str:
        return f"HttpJsonSearchAdapter(adapter_id={self._config.capabilities.adapter_id!r})"

    @property
    def capabilities(self) -> AdapterCapabilities:
        return self._config.capabilities

    def _send(
        self, payload: bytes, tok: str, pinned_ips: tuple[str, ...], dl: float, max_w: int, max_d: int
    ) -> tuple[dict[str, Any], int, int]:
        rem = dl - self._clock()
        if rem <= 0:
            raise _BudgetStop(Completeness.INCOMPLETE, "deadline_exceeded", 0)
        try:
            ctx = self._ssl_ctx or egress_broker._default_ssl_context()
        except egress_broker.EgressBrokerError:
            raise SiemError("trusted system CA bundle unavailable") from None
        t_out = min(float(self._config.connect_timeout_s), rem)
        conn = _PinnedIPHTTPSConnection(
            self._host, self._port, pinned_ips, timeout=t_out, context=ctx, deadline=dl, clock=self._clock
        )
        hdrs = {"Content-Type": "application/json", "Accept": "application/json", "Accept-Encoding": "identity"}
        hdrs[self._config.auth_header] = f"{self._config.auth_prefix}{tok}"
        timer: Timer | None = None
        try:
            with contextlib.closing(conn):
                conn.connect()
                sock = conn.sock
                _req(sock is not None, "upstream connection failed")
                left = dl - self._clock()
                if left <= 0:
                    raise _BudgetStop(Completeness.INCOMPLETE, "deadline_exceeded", 0)
                timer = Timer(left, _abort_sock, args=(sock,))
                timer.start()
                conn.request("POST", self._path, body=payload, headers=hdrs)
                with conn.getresponse() as resp:
                    _req(resp.status not in _REDIRECTS, "upstream redirect refused")
                    _req(resp.status == 200, f"upstream search failed with status {resp.status}")
                    return read_and_parse_response(resp, max_w, max_d, dl, self._clock)
        except (SiemError, _BudgetStop):
            raise
        except ssl.SSLError:
            if dl - self._clock() <= 0:
                raise _BudgetStop(Completeness.INCOMPLETE, "deadline_exceeded", 0) from None
            raise SiemError("upstream TLS verification failed") from None
        except (TimeoutError, OSError, http.client.HTTPException) as exc:
            if isinstance(exc, TimeoutError) or dl - self._clock() <= 0:
                raise _BudgetStop(Completeness.INCOMPLETE, "deadline_exceeded", 0) from None
            raise SiemError("upstream transport error") from None
        finally:
            if timer is not None:
                timer.cancel()

    def query(self, request: SiemQuery, *, deadline: float | None = None) -> SiemPage:
        verify_adapter_version(self._config.capabilities, self._config.approved_versions)
        require_full_limit_capabilities(self._config.capabilities)
        validate_query(request, allowed_scopes=self._config.allowed_scopes)
        now = self._clock()
        eff_dl = now + float(request.max_time_seconds)
        if deadline is not None:
            _req(math.isfinite(deadline) and deadline > now, "query deadline already expired")
            eff_dl = min(eff_dl, deadline)
        try:
            pinned_ips = tuple(netguard.validated_addresses(self._host, self._port, deadline=eff_dl, clock=self._clock))
        except netguard.BlockedDestinationError:
            raise SiemError("endpoint destination IP is blocked") from None
        except TimeoutError:
            return SiemPage((), Completeness.INCOMPLETE, None, None, 0, 0, "deadline_exceeded")
        except OSError:
            raise SiemError("endpoint DNS resolution failed") from None
        try:
            tok = _fetch_cred(
                self._cred_fn,
                self._config.credential_provider_name,
                self._config.secret_name,
                eff_dl - self._clock(),
                self._cred_slot,
            )
        except _BudgetStop as stop:
            return SiemPage((), stop.completeness, None, None, 0, 0, stop.reason)
        variants, allowed = token_variants(tok), frozenset(request.fields)
        records, cursor, seen = list[UntrustedSiemRecord](), None, set[str]()
        pages = wire_b = dec_b = cost = 0
        total_hits, exp_pages, partial, gap, trunc, ok_complete, reason = None, None, False, False, False, True, ""

        def _mk(st: Completeness, rsn: str, cur: str | None = None, th: int | None = None) -> SiemPage:
            return SiemPage(tuple(records), st, th, cur, pages, wire_b, rsn, cost)

        while True:
            rem_t, rem_h, rem_c = eff_dl - self._clock(), request.max_hits - len(records), request.max_cost_units - cost
            if rem_t <= 0:
                return _mk(Completeness.INCOMPLETE, "deadline_exceeded", cursor)
            cap_st = Completeness.PARTIAL if partial else Completeness.TRUNCATED
            if wire_b >= request.max_bytes or dec_b >= request.max_bytes:
                return _mk(cap_st, "byte_limit_exceeded", cursor, total_hits)
            if rem_h <= 0 or rem_c <= 0 or pages >= self._config.max_pages:
                rsn = "hit_limit_reached" if rem_h <= 0 else ("cost_limit_reached" if rem_c <= 0 else "page_limit")
                return _mk(cap_st, rsn, cursor, total_hits)
            payload = _build_page_payload(request, rem_t, rem_h, rem_c, cursor)
            try:
                body, wlen, dlen = self._send(
                    payload, tok, pinned_ips, eff_dl, request.max_bytes - wire_b, request.max_bytes - dec_b
                )
            except _BudgetStop as stop:
                wire_b = min(request.max_bytes, wire_b + stop.wire_bytes)
                st = cap_st if stop.completeness is Completeness.TRUNCATED else stop.completeness
                return _mk(st, stop.reason, cursor)
            wire_b, dec_b, pages = wire_b + wlen, dec_b + dlen, pages + 1
            recs: list[dict[str, Any]] = body["records"]
            for r in recs[:rem_h]:
                san = {k: sanitize_value(r[k], variants) for k in r if k in allowed}
                records.append(UntrustedSiemRecord(True, MappingProxyType(san)))
            if len(recs) > rem_h:
                trunc, reason = True, "hit_limit_reached"
            total_hits = body["total_hits"] if body.get("total_hits") is not None else total_hits
            c_used = body.get("cost_used", 1)
            cost += c_used if type(c_used) is int and c_used >= 1 else 1
            pf = body.get("partial_failures")
            if not (pf is None or pf is False or (type(pf) is int and pf == 0) or (isinstance(pf, list) and not pf)):
                partial, reason = True, reason or "partial_source_failure"
            if body.get("truncated") is True:
                trunc, reason = True, reason or "backend_truncated"
            ok_complete = ok_complete and body.get("complete") is True
            ep, pi = body.get("expected_pages"), body.get("page_index")
            exp_pages = ep if type(ep) is int and ep >= 1 else exp_pages
            if type(pi) is int and pi != pages:
                gap, reason = True, reason or "missing_page"
            nxt: str | None = body.get("next_cursor")
            if nxt is None:
                break
            if nxt in seen:
                return _mk(Completeness.INCOMPLETE, "repeated_cursor", nxt)
            seen.add(nxt)
            cursor = nxt
            if trunc:
                return _mk(Completeness.PARTIAL if partial else Completeness.TRUNCATED, reason, cursor, total_hits)

        if (exp_pages and pages < exp_pages) or (total_hits is not None and not trunc and len(records) != total_hits):
            gap, reason = True, reason or "missing_page"
        st = Completeness.PARTIAL if partial else (Completeness.TRUNCATED if trunc else Completeness.COMPLETE)
        if st is Completeness.COMPLETE and (gap or not ok_complete):
            st, reason = Completeness.INCOMPLETE, reason or "incomplete_response"
        return _mk(st, reason, None, total_hits)


def _abort_sock(sock: socket.socket) -> None:
    with contextlib.suppress(OSError):
        sock.shutdown(socket.SHUT_RDWR)
