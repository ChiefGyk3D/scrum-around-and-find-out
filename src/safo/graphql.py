# SPDX-License-Identifier: Apache-2.0
"""GraphQL over urllib: retries, backoff, pagination through `$endCursor`.

The token stays inside this object. It is never put in a message, a log line or
an exception, and a dry run sends no mutation at all.
"""

from __future__ import annotations

import collections
import contextlib
import http.client
import json
import math
import re
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import weakref
from collections.abc import Callable, Iterator, Mapping, Sequence
from typing import Any, TextIO

from safo import __version__, output
from safo.errors import (
    ApiError,
    AuthError,
    ConfigError,
    MalformedDataError,
    NotFoundError,
    RateLimitedError,
    SafoError,
    UnknownOutcomeError,
)

JSON = dict[str, Any]
GRAPHQL_URL = "https://api.github.com/graphql"
LOOPBACK = {"127.0.0.1", "localhost", "::1"}
_OPERATION = re.compile(r"^\s*(query|mutation)\s+(\w+)")
MAX_PAGES = 1000
MAX_BODY = 32 * 1024 * 1024  # an answer bigger than this is refused unread: json.loads on it could exhaust memory
MAX_POOL_CONNS = 8
POOL_IDLE_TTL = 30.0
_CTRL = re.compile(r"[\x00-\x1f\x7f]")


def operation_name(document: str) -> str:
    """The one named operation a document defines. Every document must have a name."""
    match = _OPERATION.match(document)
    if not match:
        raise SafoError("a GraphQL document must start with `query Name` or `mutation Name`")
    return match.group(2)


def is_mutation(document: str) -> bool:
    match = _OPERATION.match(document)
    return bool(match and match.group(1) == "mutation")


def _is_mutation_robust(document: str) -> bool:
    """Detect mutation robustly by stripping comments and leading whitespace."""
    # Remove GraphQL comments (# to end of line)
    cleaned = re.sub(r"#[^\n]*", "", document)
    # Match the first operation keyword (query or mutation) ignoring whitespace
    match = re.search(r"\b(query|mutation)\b", cleaned)
    return match is not None and match.group(1) == "mutation"


def _check_url(url: str) -> urllib.parse.SplitResult:
    if _CTRL.search(url):
        raise ConfigError(f"GraphQL URL {url!r} contains control characters")
    parts = urllib.parse.urlsplit(url)
    try:
        _ = parts.port
    except ValueError:
        raise ConfigError(f"GraphQL URL {url!r} has an invalid port") from None
    if parts.username is not None or parts.password is not None or not parts.hostname:
        raise ConfigError(f"GraphQL URL {url!r} must name a host with no userinfo")
    if parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in LOOPBACK):
        return parts
    raise ConfigError(f"GraphQL URL {url!r} must be https (plain http is accepted for loopback only)")


def _close_pool(pool: collections.deque[tuple[http.client.HTTPConnection, float]], lock: threading.Lock) -> None:
    with lock:
        conns = [conn for conn, _ in pool]
        pool.clear()
    for conn in conns:
        with contextlib.suppress(OSError, http.client.HTTPException):
            conn.close()


class _Transport(Exception):
    """The request did not complete. `before_send` is true when no byte of it left this machine."""

    def __init__(self, error: Exception, *, before_send: bool) -> None:
        super().__init__(error.__class__.__name__)
        self.error = error
        self.before_send = before_send


class _Connected:
    """Set once the TCP (and TLS) connection is up; before that nothing has been sent."""

    done = False


def _tracking(base: type[http.client.HTTPConnection], state: _Connected) -> type[http.client.HTTPConnection]:
    class Tracking(base):  # type: ignore[valid-type, misc]
        def connect(self) -> None:
            super().connect()
            state.done = True

    return Tracking


def _http_handler(state: _Connected) -> urllib.request.HTTPHandler:
    class Handler(urllib.request.HTTPHandler):
        def http_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
            return self.do_open(_tracking(http.client.HTTPConnection, state), req)

    return Handler()


def _https_handler(state: _Connected) -> urllib.request.HTTPSHandler:
    class Handler(urllib.request.HTTPSHandler):
        def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
            return self.do_open(
                _tracking(http.client.HTTPSConnection, state), req, context=getattr(self, "_context", None)
            )

    return Handler()


_CONTENT_LENGTH = re.compile(r"[0-9]{1,15}")


def _content_length(response: Any) -> int | None:
    """The announced body length, None when the response announces none, ApiError when the framing is malformed.

    A response is framed by exactly one of two things: a single Content-Length of ASCII digits, or a single
    `Transfer-Encoding: chunked` (exactly that value) and no Content-Length. Both together, any other transfer coding
    (gzip, deflate, compress, identity, a list, another spelling) and a repeated header are refused: http.client
    decodes chunks and ignores Content-Length, reads Content-Length with int() (which accepts a sign, spaces,
    underscores and non-ASCII digits) and ignores a value it cannot parse, so each of those would let an ambiguously
    framed body pass for a complete one. A response with neither framing header (a body delimited by the connection
    closing) is refused for the same reason, except a 204 or 304, which carries no body.
    """
    lengths = response.headers.get_all("Content-Length") or []
    codings = response.headers.get_all("Transfer-Encoding") or []
    if codings:
        if lengths or codings != ["chunked"]:
            raise ApiError("GitHub's response framing was malformed (Transfer-Encoding)")
        return None
    if not lengths:
        if getattr(response, "status", 200) in (204, 304):  # these carry no body, so nothing is left to frame
            return None
        # A close-delimited body cannot tell a clean end from a cut right after a valid JSON prefix.
        raise ApiError("GitHub's response framing was missing (no Content-Length or Transfer-Encoding)")
    if len(lengths) != 1 or not _CONTENT_LENGTH.fullmatch(lengths[0]):
        raise ApiError("GitHub's response framing was malformed (Content-Length)")
    return int(lengths[0])


def _read(response: Any) -> bytes:
    """The whole body, or ApiError when it is larger than MAX_BODY or its framing is malformed. The one place a
    response body is read, so no caller (a query, a mutation, an error body) can forget a check.

    At most MAX_BODY + 1 bytes are taken, so an oversized answer is seen without being held in memory. `read(n)`
    returns a short body quietly where `read()` raises; a body shorter than its Content-Length is still an
    IncompleteRead.
    """
    declared = _content_length(response)
    encodings = response.headers.get_all("Content-Encoding") or []
    if any(value.strip().lower() not in ("", "identity") for value in encodings):
        # Nothing here decodes a body, so a declared encoding means the bytes are not what they claim to be.
        raise ApiError("GitHub's response declared a Content-Encoding and was not decoded")
    data: bytes = response.read(MAX_BODY + 1)
    if len(data) > MAX_BODY:
        raise ApiError(f"GitHub's response was too large (more than {MAX_BODY} bytes)")
    bodiless = getattr(response, "status", 200) in (204, 304)  # these carry no body whatever Content-Length says
    if not bodiless and declared is not None and len(data) < declared:
        raise http.client.IncompleteRead(data, declared - len(data))
    return data


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse all redirects: any 3xx becomes an error, so the token never follows one."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, hdrs: Any, newurl: str) -> Any:
        return None


class Client:
    """`execute(document, variables)`: one named operation, retried on transient failures."""

    def __init__(
        self,
        token: str,
        url: str = GRAPHQL_URL,
        *,
        dry_run: bool = False,
        sleep: Callable[[float], None] = time.sleep,
        max_attempts: int = 5,
        max_wait: float = 120.0,
        timeout: float = 60.0,
        out: TextIO | None = None,
    ) -> None:
        parts = _check_url(url)
        self._token = token
        self._url = url
        self._scheme = parts.scheme
        self._host = parts.hostname or ""
        self._port = parts.port
        self._netloc = parts.netloc
        self._target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        self.dry_run = dry_run
        self._sleep = sleep
        self._max_attempts = max_attempts
        self._max_wait = max_wait
        self._timeout = timeout
        self._out = out or sys.stdout
        self.skipped = 0
        self.requests = 0
        self._lock = threading.Lock()
        self._throttle_until = 0.0
        self._pool_lock = threading.Lock()
        self._pool: collections.deque[tuple[http.client.HTTPConnection, float]] = collections.deque()
        self._ssl_context: ssl.SSLContext | None = None
        if self._scheme == "https":
            ctx = ssl.create_default_context()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            self._ssl_context = ctx
        self._finalizer = weakref.finalize(self, _close_pool, self._pool, self._pool_lock)

    def __repr__(self) -> str:
        return f"Client(url={self._url!r}, dry_run={self.dry_run})"

    def close(self) -> None:
        """Close all idle keep-alive connections held in the pool."""
        _close_pool(self._pool, self._pool_lock)

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    # -- one request ---------------------------------------------------------

    def execute(
        self, document: str, variables: Mapping[str, Any] | None = None, *, dry_result: JSON | None = None
    ) -> JSON:
        op = operation_name(document)
        if "updateProjectV2Field" in document:
            # It regenerates every option id and wipes every item's value for the field.
            raise SafoError(f"{op}: updateProjectV2Field is never sent; see docs/lessons.md")
        variables = dict(variables or {})
        if _is_mutation_robust(document):
            if self.dry_run:
                with self._lock:
                    self.skipped += 1
                    shown = json.dumps(variables, sort_keys=True, default=str)
                    output.write(self._out, f"dry run: would {op} {shown}")
                return dry_result or {}
            return self._mutate(op, self._payload(document, variables, op))
        return self._query(op, self._payload(document, variables, op))

    @staticmethod
    def _payload(document: str, variables: Mapping[str, Any], op: str) -> bytes:
        return json.dumps({"query": document, "variables": variables, "operationName": op}).encode()

    # -- mutations: one rule ---------------------------------------------------
    #
    # A mutation is never replayed unless the server provably refused it before running it. The
    # refusals that prove it are a connection that failed before any byte was sent, HTTP 401, and an
    # HTTP-level 403/429 that carries a rate-limit signal. Once the request has gone out, the only
    # success is HTTP 200 with a JSON object holding `data` as an object and no errors. Anything
    # else (a timeout, a 5xx, a dropped connection, a body that is not what it should be, any
    # error entry at all, even next to data) says nothing about whether it was applied.

    def _mutate(self, op: str, payload: bytes) -> JSON:
        for attempt in range(1, self._max_attempts + 1):
            try:
                status, headers, raw = self._post(payload, reuse_connection=False)
            except _Transport as err:
                if err.before_send:
                    raise ApiError(f"could not reach GitHub for {op}: {err.error.__class__.__name__}") from None
                raise self._unknown(op, "the connection failed after the request was sent", cause=err.error) from None
            except ApiError as err:  # refused unread (too large, malformed framing): the request had gone out
                raise self._unknown(op, str(err), cause=err) from None
            with self._lock:
                self.requests += 1
            if status == 401:
                raise AuthError(f"GitHub refused the token (401) on {op}")
            if status in (403, 429):
                wait = self._rate_limit_wait(headers, raw, attempt)
                if wait is not None:
                    if attempt == self._max_attempts or wait > self._max_wait:
                        raise RateLimitedError(f"{op}: still rate limited after {attempt} attempts")
                    self._sleep(wait)
                    continue
            return self._mutation_data(op, status, raw)
        raise ApiError(f"GitHub kept failing {op}")  # pragma: no cover - the loop always returns or raises

    def _mutation_data(self, op: str, status: int, raw: bytes) -> JSON:
        """The data of a clean success, or UnknownOutcomeError carrying everything the server said."""
        try:
            body: Any = json.loads(raw)
        except (ValueError, RecursionError):
            body = None
            parsed = False
        else:
            parsed = True
        data: JSON | None = None
        errors: list[dict[str, Any]] | None = None
        if isinstance(body, dict):
            if isinstance(body.get("data"), dict):
                data = body["data"]
            if isinstance(body.get("errors"), list):
                errors = body["errors"]

        def unknown(reason: str) -> UnknownOutcomeError:
            return self._unknown(op, reason, data=data, errors=errors, status=status)

        if status != 200:
            raise unknown(f"GitHub answered {status}")
        if not parsed:
            raise unknown("the response was not valid JSON")
        if not isinstance(body, dict):
            raise unknown(f"the response was {type(body).__name__}, not an object")
        if "errors" in body and body["errors"] != []:
            raise unknown("the response carried errors: " + _describe(body["errors"]))
        if data is None:
            raise unknown("the response had no data object")
        if any(payload is None for payload in data.values()):
            # `{"data": {"createX": null}}` with no errors is not a success: nothing says the write landed.
            raise unknown("the mutation's payload was null")
        return data

    def _scrub(self, text: str) -> str:
        return text.replace(self._token, "[REDACTED]") if self._token else text

    def _scrub_value(self, value: Any) -> Any:
        if not self._token:
            return value
        if isinstance(value, str):
            return value.replace(self._token, "[REDACTED]")
        if not isinstance(value, (list, dict)):
            return value
        root: Any = [] if isinstance(value, list) else {}
        stack: list[tuple[Any, Any]] = [(value, root)]
        while stack:
            src, dst = stack.pop()
            if isinstance(src, list):
                for item in src:
                    if isinstance(item, str):
                        dst.append(item.replace(self._token, "[REDACTED]"))
                    elif isinstance(item, list):
                        child_list: list[Any] = []
                        dst.append(child_list)
                        stack.append((item, child_list))
                    elif isinstance(item, dict):
                        child_dict: dict[Any, Any] = {}
                        dst.append(child_dict)
                        stack.append((item, child_dict))
                    else:
                        dst.append(item)
            else:
                for k, v in src.items():
                    key = k.replace(self._token, "[REDACTED]") if isinstance(k, str) else k
                    if isinstance(v, str):
                        dst[key] = v.replace(self._token, "[REDACTED]")
                    elif isinstance(v, list):
                        child_list = []
                        dst[key] = child_list
                        stack.append((v, child_list))
                    elif isinstance(v, dict):
                        child_dict = {}
                        dst[key] = child_dict
                        stack.append((v, child_dict))
                    else:
                        dst[key] = v
        return root

    def _unknown(
        self,
        op: str,
        reason: str,
        *,
        cause: Exception | None = None,
        data: JSON | None = None,
        errors: list[dict[str, Any]] | None = None,
        status: int | None = None,
    ) -> UnknownOutcomeError:
        message = (
            f"{op}: the mutation may or may not have been applied ({reason}); "
            "re-read state before retrying, do not simply resend it"
        )
        return UnknownOutcomeError(
            self._scrub(message),
            cause,
            data=self._scrub_value(data),
            errors=self._scrub_value(errors),
            status=status,
        )

    # -- queries: read-only, so safe to retry -----------------------------------

    def _pause_for_shared_throttle(self) -> None:
        if self._sleep is not time.sleep:
            return
        with self._lock:
            remaining = self._throttle_until - time.monotonic()
        if remaining > 0:
            self._sleep(min(remaining, self._max_wait))

    def _record_throttle(self, wait: float) -> None:
        if self._sleep is not time.sleep or wait <= 0:
            return
        until = time.monotonic() + min(wait, self._max_wait)
        with self._lock:
            if until > self._throttle_until:
                self._throttle_until = until

    def _query(self, op: str, payload: bytes) -> JSON:
        for attempt in range(1, self._max_attempts + 1):
            last = attempt == self._max_attempts
            self._pause_for_shared_throttle()
            try:
                status, headers, raw = self._post(payload, reuse_connection=True)
            except _Transport as err:
                if last:
                    raise ApiError(f"could not reach GitHub for {op}: {err.error.__class__.__name__}") from None
                self._sleep(min(self._max_wait, 2.0**attempt))
                continue
            with self._lock:
                self.requests += 1
            if status == 401:
                raise AuthError(f"GitHub refused the token (401) on {op}")
            if status in (403, 429):
                wait = self._rate_limit_wait(headers, raw, attempt)
                if wait is None:
                    raise AuthError(
                        f"GitHub refused the token ({status}) on {op}; it needs Projects read/write and "
                        "Issues and Pull requests read on the installation that owns the repositories"
                    )
                if last or wait > self._max_wait:
                    raise RateLimitedError(f"{op}: still rate limited after {attempt} attempts")
                self._record_throttle(wait)
                self._sleep(wait)
                continue
            if status in (500, 502, 503, 504):
                if last:
                    raise ApiError(f"GitHub answered {status} to {op} {attempt} times")
                self._sleep(min(self._max_wait, 2.0**attempt))
                continue
            if status != 200:
                raise ApiError(f"GitHub answered {status} to {op}")
            try:
                body: JSON = json.loads(raw)
            except json.JSONDecodeError as err:
                raise ApiError(f"GitHub answered {op} with invalid JSON: {err}") from None
            except RecursionError:
                raise ApiError(f"GitHub answered {op} with JSON nested too deeply") from None
            except ValueError:  # not UTF-8 (an encoded body that was not decoded, say)
                raise ApiError(f"GitHub answered {op} with a body that is not text") from None
            if not isinstance(body, dict):
                raise ApiError(f"GitHub answered {op} with non-object JSON: {type(body).__name__}")
            raw_errors = body.get("errors")
            if raw_errors is None:
                errors: list[dict[str, Any]] = []
            elif not isinstance(raw_errors, list) or not all(isinstance(e, dict) for e in raw_errors):
                raise MalformedDataError(f"GitHub answered {op} with errors that are not a list of objects")
            else:
                errors = raw_errors
            if not errors:
                if "data" not in body:
                    raise ApiError(f"GitHub answered {op} with neither errors nor data")
                data: JSON = body["data"]
                if data is None:
                    raise ApiError(f"GitHub answered {op} with null data and no errors")
                if not isinstance(data, dict):
                    raise ApiError(f"GitHub answered {op} with data that is not an object: {type(data).__name__}")
                return data
            types = {str(e.get("type", "")) for e in errors}
            message = self._scrub("; ".join(str(e.get("message", e)) for e in errors))
            scrubbed_errors = self._scrub_value(errors)
            scrubbed_data = self._scrub_value(body.get("data"))
            if "INSUFFICIENT_SCOPES" in types:
                raise AuthError(
                    f"{op}: the token lacks a scope the query needs ({message}); for `gh` run "
                    "`gh auth refresh -s project`, for an App grant the Projects permission"
                )
            if "RATE_LIMITED" in types and not last:
                wait = min(self._max_wait, 30.0 * attempt)
                self._record_throttle(wait)
                self._sleep(wait)
                continue
            if types == {"NOT_FOUND"}:
                raise NotFoundError(f"{op}: {message}", scrubbed_errors, scrubbed_data)
            raise ApiError(f"GitHub rejected {op}: {message}", scrubbed_errors, scrubbed_data)
        raise ApiError(f"GitHub kept failing {op}")  # pragma: no cover - the loop always returns or raises

    def _proxy_url(self) -> str | None:
        """Resolved proxy URL for this client's scheme (honoring ALL_PROXY), or None when direct/bypassed."""
        proxies = {k.lower(): v for k, v in urllib.request.getproxies().items()}
        proxy_url = proxies.get(self._scheme) or proxies.get("all")
        if not proxy_url or urllib.request.proxy_bypass(self._netloc):
            return None
        if _CTRL.search(proxy_url):
            raise ConfigError("configured proxy URL contains control characters")
        if "://" in proxy_url:
            parts = urllib.parse.urlsplit(proxy_url)
            scheme = parts.scheme.lower()
            if scheme != "http":
                raise ConfigError(
                    f"configured proxy scheme {scheme!r} is not supported; only http proxies are supported"
                )
        else:
            proxy_url = f"http://{proxy_url}"
            parts = urllib.parse.urlsplit(proxy_url)
        try:
            _ = parts.port
        except ValueError:
            raise ConfigError("configured proxy URL has an invalid port") from None
        if not parts.hostname:
            raise ConfigError("configured proxy URL must name a host")
        return proxy_url

    def _uses_proxy(self) -> bool:
        return self._proxy_url() is not None

    def _new_conn(self, state: _Connected) -> http.client.HTTPConnection:
        if self._scheme == "https":

            class TrackingHTTPS(http.client.HTTPSConnection):
                def connect(self) -> None:
                    super().connect()
                    state.done = True

            return TrackingHTTPS(self._host, self._port, timeout=self._timeout, context=self._ssl_context)

        class TrackingHTTP(http.client.HTTPConnection):
            def connect(self) -> None:
                super().connect()
                state.done = True

        return TrackingHTTP(self._host, self._port, timeout=self._timeout)

    def _pop_conn(self) -> http.client.HTTPConnection | None:
        now = time.monotonic()
        expired: list[http.client.HTTPConnection] = []
        chosen: http.client.HTTPConnection | None = None
        with self._pool_lock:
            while self._pool:
                conn, ts = self._pool.pop()
                if now - ts <= POOL_IDLE_TTL and conn.sock is not None:
                    chosen = conn
                    break
                expired.append(conn)
        for conn in expired:
            with contextlib.suppress(OSError, http.client.HTTPException):
                conn.close()
        return chosen

    def _push_conn(self, conn: http.client.HTTPConnection) -> None:
        if conn.sock is None:
            with contextlib.suppress(OSError, http.client.HTTPException):
                conn.close()
            return
        with self._pool_lock:
            if len(self._pool) < MAX_POOL_CONNS:
                self._pool.append((conn, time.monotonic()))
                return
        with contextlib.suppress(OSError, http.client.HTTPException):
            conn.close()

    def _post_pooled(self, payload: bytes) -> tuple[int, Mapping[str, str], bytes]:
        """One read-only POST with bounded HTTP/1.1 keep-alive connection reuse (never follows redirects)."""
        headers_out = {
            "Authorization": f"Bearer {self._token}",
            "Content-Type": "application/json",
            "Accept-Encoding": "identity",
            "User-Agent": f"safo/{__version__}",
            "Connection": "keep-alive",
        }
        for _ in range(2):
            conn = self._pop_conn()
            reused = conn is not None
            connected = _Connected()
            if conn is None:
                conn = self._new_conn(connected)
            else:
                connected.done = True
            reusable = False
            try:
                conn.request("POST", self._target, body=payload, headers=headers_out)
                resp = conn.getresponse()
                headers = _lower(resp.headers.items())
                raw = _read(resp)
                status = resp.status
                conn_tokens = {tok.strip().lower() for tok in headers.get("connection", "").split(",")}
                reusable = not resp.will_close and resp.version == 11 and "close" not in conn_tokens and resp.isclosed()
                return status, headers, raw
            except (OSError, http.client.HTTPException) as err:
                reusable = False
                if reused:
                    continue  # idle keep-alive socket closed by server: retry once on a fresh connection
                raise _Transport(err, before_send=not connected.done) from None
            finally:
                if reusable:
                    self._push_conn(conn)
                else:
                    with contextlib.suppress(OSError, http.client.HTTPException):
                        conn.close()
        raise _Transport(http.client.RemoteDisconnected("connection closed"), before_send=False)  # pragma: no cover

    def _post(self, payload: bytes, *, reuse_connection: bool = False) -> tuple[int, Mapping[str, str], bytes]:
        """One POST. A transport failure is raised as _Transport, saying whether any byte was sent."""
        proxy_url = self._proxy_url()
        if reuse_connection and proxy_url is None:
            return self._post_pooled(payload)
        request = urllib.request.Request(  # noqa: S310 - _check_url allows https or loopback only
            self._url,
            data=payload,
            method="POST",
            headers={
                "Authorization": f"Bearer {self._token}",
                "Content-Type": "application/json",
                "User-Agent": f"safo/{__version__}",
            },
        )
        connected = _Connected()
        proxy_handler = urllib.request.ProxyHandler({self._scheme: proxy_url} if proxy_url is not None else {})
        opener = urllib.request.build_opener(
            proxy_handler, _NoRedirect, _http_handler(connected), _https_handler(connected)
        )
        try:
            try:
                response = opener.open(request, timeout=self._timeout)
                with response as resp:
                    return resp.status, _lower(resp.headers.items()), _read(resp)
            except urllib.error.HTTPError as err:
                return err.code, _lower(err.headers.items()), _read(err)
        except (OSError, http.client.HTTPException) as err:
            raise _Transport(err, before_send=not connected.done) from None

    def _rate_limit_wait(self, headers: Mapping[str, str], raw: bytes, attempt: int) -> float | None:
        """Seconds to wait, or None when a 403 is a refusal rather than a rate limit."""
        if "retry-after" in headers:
            try:
                wait = float(headers["retry-after"])
                if math.isfinite(wait) and wait >= 0:
                    return wait
            except ValueError:
                pass
            return 60.0
        text = raw.decode("utf-8", "replace").lower()
        if "secondary rate limit" in text or "abuse detection" in text:
            return min(self._max_wait, 60.0 * attempt)
        if headers.get("x-ratelimit-remaining") == "0" and "x-ratelimit-reset" in headers:
            try:
                reset = float(headers["x-ratelimit-reset"])
                if math.isfinite(reset) and reset >= 0:
                    return max(0.0, reset - time.time())
            except ValueError:
                # Invalid reset header: fall back to computed backoff
                return min(self._max_wait, 60.0 * attempt)
        return None

    # -- pagination ------------------------------------------------------------

    def pages(
        self, document: str, variables: Mapping[str, Any], path: Sequence[str], require: Sequence[str] = ()
    ) -> Iterator[JSON]:
        """Yield each page's connection object. The document declares `$endCursor: String`.

        Every node must be an object holding each key in `require` (non-null); anything else is
        MalformedDataError, because a node that is skipped or half-read makes a partial read look complete.
        """
        cursor: str | None = None
        seen: set[str] = set()
        page_count = 0
        while True:
            data = self.execute(document, {**variables, "endCursor": cursor})
            node: Any = data
            for key in path:
                node = node.get(key) if isinstance(node, dict) else None
                if node is None:
                    raise NotFoundError(f"{operation_name(document)}: nothing at {'.'.join(path)}")
            connection = _connection(operation_name(document), node, require)
            yield connection
            info = connection["pageInfo"]
            if not info["hasNextPage"]:
                return
            page_count += 1
            if page_count >= MAX_PAGES:
                raise ApiError(f"{operation_name(document)}: exceeded {MAX_PAGES} pages")
            next_cursor = info.get("endCursor")
            if next_cursor is None or next_cursor == "":
                raise ApiError(f"{operation_name(document)}: hasNextPage is true but endCursor is null or empty")
            cursor = str(next_cursor)
            if cursor in seen:
                raise ApiError(f"{operation_name(document)}: GitHub repeated the cursor {cursor}")
            seen.add(cursor)

    def nodes(
        self, document: str, variables: Mapping[str, Any], path: Sequence[str], require: Sequence[str] = ()
    ) -> Iterator[JSON]:
        for page in self.pages(document, variables, path, require):
            for node in page["nodes"]:
                if node is not None:
                    yield node


def _connection(op: str, node: Any, require: Sequence[str] = ()) -> JSON:
    """A connection with a boolean hasNextPage and a list of non-null nodes, or MalformedDataError.

    A page that cannot be read in full must never look like the last page, and a null node must never
    be skipped: either would make a partial read look complete.
    """
    if not isinstance(node, dict):
        raise MalformedDataError(f"{op}: the connection is {type(node).__name__}, not an object")
    info = node.get("pageInfo")
    if not isinstance(info, dict) or not isinstance(info.get("hasNextPage"), bool):
        raise MalformedDataError(f"{op}: pageInfo.hasNextPage is missing or not a boolean")
    rows = node.get("nodes")
    if not isinstance(rows, list):
        raise MalformedDataError(f"{op}: the connection has no list of nodes")
    for row in rows:
        if row is None:
            raise MalformedDataError(f"{op}: the connection contains a null node")
        if not isinstance(row, dict):
            raise MalformedDataError(
                f"{op}: the connection contains a node that is {type(row).__name__}, not an object"
            )
        missing = [key for key in require if row.get(key) is None]
        if missing:
            raise MalformedDataError(f"{op}: a node lacks {', '.join(missing)}")
    return node


def check_connection(op: str, node: Any, require: Sequence[str] = ()) -> JSON:
    """`_connection` for a caller that fetched a connection by hand (a batch of ids) rather than through `pages`."""
    return _connection(op, node, require)


def _describe(errors: Any) -> str:
    """The error messages in a response, short enough for one line."""
    entries = errors if isinstance(errors, list) else [errors]
    text = "; ".join(str(e.get("message", e)) if isinstance(e, dict) else str(e) for e in entries)
    return text if len(text) <= 300 else text[:300] + "..."


def _lower(items: Any) -> dict[str, str]:
    return {str(k).lower(): str(v) for k, v in items}
