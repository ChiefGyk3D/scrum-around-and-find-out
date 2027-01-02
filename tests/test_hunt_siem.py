# SPDX-License-Identifier: Apache-2.0
"""Revert-proof R3, R5, R6, and R8 tests for vendor-neutral read-only SIEM adapter."""

from __future__ import annotations

import base64
import contextlib
import gzip
import http.server
import json
import shutil
import socket
import ssl
import subprocess
import threading
import time
import urllib.parse
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta, tzinfo
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest

from safo import bounded, netguard
from safo.hunt_siem import (
    AdapterCapabilities,
    Completeness,
    HttpJsonSearchAdapter,
    SiemConfig,
    SiemError,
    SiemQuery,
    UntrustedSiemRecord,
    verify_adapter_version,
)

_CANARY_TOKEN = "SYNTH/SIEM:TOKEN-99887766"
_DEFAULT_PROVIDER = "vault-readonly"
_DEFAULT_SECRET = "siem-hunt-ro-token"


class _BrokenTz(tzinfo):
    def utcoffset(self, dt: datetime | None) -> timedelta | None:
        return None

    def dst(self, dt: datetime | None) -> timedelta | None:
        return None

    def tzname(self, dt: datetime | None) -> str | None:
        return "BROKEN"


def _caps(**overrides: Any) -> AdapterCapabilities:
    base: dict[str, Any] = {
        "adapter_id": "http-json-search",
        "adapter_version": "1.0.0",
        "supports_time_limit": True,
        "supports_hit_limit": True,
        "supports_cost_limit": True,
    }
    base.update(overrides)
    return AdapterCapabilities(**base)


def _cfg(url: str, **overrides: Any) -> SiemConfig:
    base: dict[str, Any] = {
        "endpoint_url": url,
        "capabilities": _caps(),
        "credential_provider_name": _DEFAULT_PROVIDER,
        "secret_name": _DEFAULT_SECRET,
        "allowed_scopes": ("auth-logs",),
    }
    base.update(overrides)
    return SiemConfig(**base)


def _query(**overrides: Any) -> SiemQuery:
    end = datetime(2026, 12, 1, 12, 10, 0, tzinfo=UTC)
    start = end - timedelta(minutes=10)
    base: dict[str, Any] = {
        "scope": "auth-logs",
        "template_id": "failed-login-v1",
        "start_utc": start,
        "end_utc": end,
        "predicate": "event.action:login AND event.outcome:failure",
        "fields": ("timestamp", "user.alias", "event.outcome", "msg"),
        "max_hits": 10,
        "max_cost_units": 20,
        "max_time_seconds": 10.0,
        "max_bytes": 65_536,
    }
    base.update(overrides)
    return SiemQuery(**base)


def _cred_ok(_provider: str, _secret: str) -> str:
    return _CANARY_TOKEN


@pytest.fixture(scope="module")
def tls_bundle(tmp_path_factory: pytest.TempPathFactory) -> tuple[ssl.SSLContext, ssl.SSLContext, Path]:
    openssl = shutil.which("openssl")
    assert openssl is not None
    cert_dir = tmp_path_factory.mktemp("siem-tls")
    cert_path = cert_dir / "cert.pem"
    key_path = cert_dir / "key.pem"
    subprocess.run(  # noqa: S603 - ephemeral loopback test cert via resolved system openssl
        [
            openssl,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
        ],
        check=True,
        timeout=15,
        capture_output=True,
    )
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    client_ctx.check_hostname = True
    client_ctx.verify_mode = ssl.CERT_REQUIRED
    client_ctx.load_verify_locations(cafile=str(cert_path))
    return server_ctx, client_ctx, cert_path


@contextlib.contextmanager
def _fake_https_server(
    handler_fn: Callable[[bytes, dict[str, str]], tuple[int, dict[str, str], bytes]],
    server_ctx: ssl.SSLContext,
) -> Iterator[tuple[str, list[dict[str, Any]]]]:
    captured: list[dict[str, Any]] = []

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b""
            hdrs = {k.lower(): v for k, v in self.headers.items()}
            captured.append({"path": self.path, "headers": hdrs, "raw": raw})
            status, resp_headers, body = handler_fn(raw, hdrs)
            self.send_response(status)
            for k, v in resp_headers.items():
                self.send_header(k, v)
            self.end_headers()
            if body:
                with contextlib.suppress(BrokenPipeError, ConnectionResetError, OSError):
                    self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.socket = server_ctx.wrap_socket(server.socket, server_side=True)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"https://127.0.0.1:{port}/api/search", captured
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def _json_resp(obj: dict[str, Any], status: int = 200) -> tuple[int, dict[str, str], bytes]:
    raw = json.dumps(obj).encode("utf-8")
    return status, {"Content-Type": "application/json", "Content-Length": str(len(raw))}, raw


# -- SIEM-01 & Thread 5120519703: Immutable allowlisted records, ANSI strip, case-insensitive %XX redaction ---


def test_siem01_records_are_immutable_allowlisted_and_sanitized_including_lower_pct(
    tls_bundle: tuple[ssl.SSLContext, ssl.SSLContext, Path],
) -> None:
    server_ctx, client_ctx, _ = tls_bundle
    b64_tok = base64.b64encode(_CANARY_TOKEN.encode("utf-8")).decode("ascii")
    url_tok_upper = urllib.parse.quote(_CANARY_TOKEN, safe="")
    url_tok_lower = url_tok_upper.replace("%2F", "%2f").replace("%3A", "%3a")
    assert url_tok_lower != url_tok_upper
    raw_row = {
        "timestamp": "2026-12-01T12:05:00Z",
        "user.alias": "\x1b[31muser-a\x1b[0m\r\ninjected",
        "msg": (
            f"v={_CANARY_TOKEN} u={url_tok_upper} lo={url_tok_lower} b={b64_tok} "
            "Bearer abcdef123456 sk-secretkey123456 ghp_token12345678 "
            "AKIAIOSFODNN7EXAMPLE password=topsecret api_key=mykey123"
        ),
        "secret_extra": "must-not-appear",
        "event.outcome": {"nested": [f"leak {_CANARY_TOKEN}\x00"]},
    }

    with _fake_https_server(
        lambda _r, _h: _json_resp({"records": [raw_row], "total_hits": 1, "complete": True}), server_ctx
    ) as (url, _):
        adapter = HttpJsonSearchAdapter(_cfg(url), _cred_ok, ssl_context=client_ctx)
        res = adapter.query(_query())

    assert res.completeness is Completeness.COMPLETE
    assert len(res.records) == 1
    rec = res.records[0]
    assert isinstance(rec, UntrustedSiemRecord)
    assert rec.untrusted_data is True
    assert isinstance(rec.fields, MappingProxyType)
    assert "secret_extra" not in rec.fields
    assert rec.fields["user.alias"] == "user-a  injected"
    assert "\x1b" not in rec.fields["user.alias"]
    assert "\r" not in rec.fields["user.alias"]
    msg = rec.fields["msg"]
    for forbidden in (
        _CANARY_TOKEN,
        b64_tok,
        url_tok_upper,
        url_tok_lower,
        "abcdef123456",
        "sk-secretkey",
        "ghp_token",
        "AKIAIOSF",
        "topsecret",
        "mykey123",
    ):
        assert forbidden not in msg
    nested = rec.fields["event.outcome"]
    assert isinstance(nested, MappingProxyType)
    assert isinstance(nested["nested"], tuple)
    assert _CANARY_TOKEN not in nested["nested"][0]
    assert "\x00" not in nested["nested"][0]
    with pytest.raises(TypeError):
        rec.fields["timestamp"] = "mutated"  # type: ignore[index]  # intentional immutability test


# -- R3, SIEM-02, Thread 5120519692, Thread 5120519726 --------------------------------------------------------


def test_r3_initial_and_next_page_carry_remaining_wire_limits_and_bind_provider_and_secret(
    tls_bundle: tuple[ssl.SSLContext, ssl.SSLContext, Path],
) -> None:
    server_ctx, client_ctx, _ = tls_bundle
    pages = [
        {
            "records": [{"timestamp": "t1"}, {"timestamp": "t2"}],
            "total_hits": 3,
            "complete": True,
            "cost_used": 4,
            "next_cursor": "cur-2",
            "expected_pages": 2,
            "page_index": 1,
        },
        {
            "records": [{"timestamp": "t3"}],
            "total_hits": 3,
            "complete": True,
            "cost_used": 2,
            "next_cursor": None,
            "expected_pages": 2,
            "page_index": 2,
        },
    ]
    idx = {"n": 0}
    seen_creds: list[tuple[str, str]] = []

    def _cred(provider_name: str, secret_name: str) -> str:
        seen_creds.append((provider_name, secret_name))
        if provider_name != _DEFAULT_PROVIDER or secret_name != _DEFAULT_SECRET:
            raise PermissionError("unexpected provider or secret")
        return _CANARY_TOKEN

    def _handler(_raw: bytes, _hdrs: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
        body = pages[idx["n"]]
        idx["n"] += 1
        return _json_resp(body)

    with _fake_https_server(_handler, server_ctx) as (url, captured):
        adapter = HttpJsonSearchAdapter(_cfg(url), _cred, ssl_context=client_ctx)
        result = adapter.query(
            _query(
                predicate='(host:"web-01" OR host:"web-02") AND user:alice',
                max_hits=10,
                max_cost_units=20,
                max_time_seconds=10.0,
            )
        )

    assert seen_creds == [(_DEFAULT_PROVIDER, _DEFAULT_SECRET)]
    assert result.completeness is Completeness.COMPLETE
    assert result.pages_fetched == 2
    assert len(result.records) == 3
    assert result.total_hits == 3
    assert len(captured) == 2

    p1 = bounded.loads(captured[0]["raw"])
    p2 = bounded.loads(captured[1]["raw"])
    assert "cursor" not in p1
    assert p2["cursor"] == "cur-2"
    assert p1["limits"]["hit_limit"] == 10
    assert p1["limits"]["cost_limit"] == 20
    assert 0 < p1["limits"]["time_limit_seconds"] <= 10.0
    assert p2["limits"]["hit_limit"] == 8
    assert p2["limits"]["cost_limit"] == 16
    assert 0 < p2["limits"]["time_limit_seconds"] <= p1["limits"]["time_limit_seconds"]


@pytest.mark.parametrize(
    "override",
    [
        {"supports_time_limit": False},
        {"supports_hit_limit": False},
        {"supports_cost_limit": False},
        {"supports_time_limit": None},
        {"supports_hit_limit": None},
        {"supports_cost_limit": None},
    ],
)
def test_r3_disabled_or_unknown_capability_refuses_before_creds_and_io(
    override: dict[str, Any],
    tls_bundle: tuple[ssl.SSLContext, ssl.SSLContext, Path],
) -> None:
    server_ctx, client_ctx, _ = tls_bundle
    cred_calls = 0

    def _cred_spy(_p: str, _s: str) -> str:
        nonlocal cred_calls
        cred_calls += 1
        return _CANARY_TOKEN

    with _fake_https_server(lambda _r, _h: _json_resp({"records": [], "complete": True}), server_ctx) as (
        url,
        captured,
    ):
        adapter = HttpJsonSearchAdapter(_cfg(url, capabilities=_caps(**override)), _cred_spy, ssl_context=client_ctx)
        with pytest.raises(SiemError, match="capability"):
            adapter.query(_query())

    assert cred_calls == 0
    assert captured == []


@pytest.mark.parametrize(
    "bad_kwargs",
    [
        {"start_utc": datetime(2026, 12, 1, 12, 0, 0)},
        {"start_utc": datetime(2026, 12, 1, 12, 0, 0, tzinfo=_BrokenTz())},
        {"end_utc": datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)},
        {
            "start_utc": datetime(2026, 12, 1, 11, 0, 0, tzinfo=UTC),
            "end_utc": datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC),
        },
        {"predicate": "*"},
        {"predicate": "*:*"},
        {"predicate": "   "},
        {"predicate": "true"},
        {"predicate": "1=1"},
        {"predicate": "host:*"},
        {"predicate": "host:all"},
        {"predicate": 'host:"*"'},
        {"predicate": "host:* OR user:%"},
        {"predicate": "* OR user:alice"},
        {"predicate": "host:web-01 OR *"},
        {"predicate": "host:web-01 OR 1=1"},
        {"predicate": "host:web-01 OR " + "ev" + "al(foo)"},
        {"predicate": "host:web-01 AND stats count"},
        {"predicate": "host:web-01 | head"},
        {"predicate": "(*)"},
        {"predicate": "(host:*)"},
        {"predicate": "(1=1)"},
        {"predicate": "(host:web-01 OR *)"},
        {"predicate": "host:web-01 | stats count"},
        {"predicate": "host:web-01; drop"},
        {"predicate": "((host:web-01)"},
        {"fields": ()},
        {"fields": ("*",)},
        {"max_hits": 0},
        {"max_hits": 501},
        {"max_cost_units": 0},
        {"max_time_seconds": 0.0},
        {"max_time_seconds": 31.0},
        {"max_bytes": 0},
    ],
)
def test_r3_siem02_closed_predicate_grammar_and_bounds_refused(bad_kwargs: dict[str, Any]) -> None:
    with pytest.raises(SiemError):
        _query(**bad_kwargs)


def test_r3_unallowlisted_scope_refused_before_creds_and_io(
    tls_bundle: tuple[ssl.SSLContext, ssl.SSLContext, Path],
) -> None:
    server_ctx, client_ctx, _ = tls_bundle
    cred_calls = 0

    def _cred_spy(_p: str, _s: str) -> str:
        nonlocal cred_calls
        cred_calls += 1
        return _CANARY_TOKEN

    with _fake_https_server(lambda _r, _h: _json_resp({"records": [], "complete": True}), server_ctx) as (
        url,
        captured,
    ):
        adapter = HttpJsonSearchAdapter(
            _cfg(url, allowed_scopes=("approved-scope",)), _cred_spy, ssl_context=client_ctx
        )
        with pytest.raises(SiemError, match="allowlisted"):
            adapter.query(_query(scope="other-scope"))

    assert cred_calls == 0
    assert captured == []


def test_r3_oversized_raw_gzip_bomb_short_content_length_and_multipage_byte_cap(
    tls_bundle: tuple[ssl.SSLContext, ssl.SSLContext, Path],
) -> None:
    server_ctx, client_ctx, _ = tls_bundle
    # 1. Oversized raw response without Content-Length
    big_raw = json.dumps({"records": [{"msg": "A" * 4096}], "complete": True}).encode("utf-8")
    with _fake_https_server(lambda _r, _h: (200, {"Content-Type": "application/json"}, big_raw), server_ctx) as (
        url,
        _,
    ):
        res = HttpJsonSearchAdapter(_cfg(url), _cred_ok, ssl_context=client_ctx).query(_query(max_bytes=1024))
    assert res.completeness is Completeness.TRUNCATED
    assert res.reason == "byte_limit_exceeded"
    assert res.bytes_received <= 1024

    # 2. Gzip decompression bomb: small compressed payload (< 1 KiB) expanding to 256 KiB
    bomb_plain = b'{"records":[{"msg":"' + (b"Z" * 262_144) + b'"}],"complete":true}'
    bomb_gz = gzip.compress(bomb_plain, compresslevel=9)
    assert len(bomb_gz) < 1024

    def _gz_handler(_r: bytes, _h: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
        return (
            200,
            {"Content-Type": "application/json", "Content-Encoding": "gzip", "Content-Length": str(len(bomb_gz))},
            bomb_gz,
        )

    with _fake_https_server(_gz_handler, server_ctx) as (url, _):
        res_gz = HttpJsonSearchAdapter(_cfg(url), _cred_ok, ssl_context=client_ctx).query(_query(max_bytes=2048))
    assert res_gz.completeness is Completeness.TRUNCATED
    assert res_gz.reason == "byte_limit_exceeded"
    assert res_gz.bytes_received <= 2048

    # 3. Short body vs declared Content-Length (Thread 5120519661): NEVER accepted as COMPLETE!
    short_json = b'{"records":[],"total_hits":0,"complete":true}'
    with _fake_https_server(
        lambda _r, _h: (200, {"Content-Type": "application/json", "Content-Length": "200"}, short_json), server_ctx
    ) as (url, _):
        res_short = HttpJsonSearchAdapter(_cfg(url), _cred_ok, ssl_context=client_ctx).query(_query())
    assert res_short.completeness is Completeness.INCOMPLETE
    assert res_short.reason == "truncated_body"
    assert res_short.can_claim_scoped_zero is False

    # 4. Multi-page byte cap stops BEFORE requesting page 2 when page 1 exhausts max_bytes
    p1_raw = json.dumps({"records": [{"timestamp": "t1"}], "complete": True, "next_cursor": "c2"}).encode("utf-8")
    with _fake_https_server(
        lambda _r, _h: (200, {"Content-Type": "application/json", "Content-Length": str(len(p1_raw))}, p1_raw),
        server_ctx,
    ) as (url, captured):
        res_mp = HttpJsonSearchAdapter(_cfg(url), _cred_ok, ssl_context=client_ctx).query(_query(max_bytes=len(p1_raw)))
    assert res_mp.completeness is Completeness.TRUNCATED
    assert res_mp.reason == "byte_limit_exceeded"
    assert len(captured) == 1

    # 5. Truncated gzip and trailing multi-member gzip both fail closed
    trunc_gz = gzip.compress(b'{"records":[],"complete":true}')[:-4]
    with (
        _fake_https_server(
            lambda _r, _h: (200, {"Content-Type": "application/json", "Content-Encoding": "gzip"}, trunc_gz), server_ctx
        ) as (url, _),
        pytest.raises(SiemError, match="compressed payload"),
    ):
        HttpJsonSearchAdapter(_cfg(url), _cred_ok, ssl_context=client_ctx).query(_query())

    multi_gz = gzip.compress(b'{"records":[],"complete":true}') + gzip.compress(b"trailing")
    with (
        _fake_https_server(
            lambda _r, _h: (200, {"Content-Type": "application/json", "Content-Encoding": "gzip"}, multi_gz), server_ctx
        ) as (url, _),
        pytest.raises(SiemError, match="truncated or trailing compressed"),
    ):
        HttpJsonSearchAdapter(_cfg(url), _cred_ok, ssl_context=client_ctx).query(_query())


def test_r3_deadline_stall_and_cancellable_bounded_credential_provider(
    tls_bundle: tuple[ssl.SSLContext, ssl.SSLContext, Path],
) -> None:
    server_ctx, client_ctx, _ = tls_bundle
    release = threading.Event()

    def _stalling_handler(_r: bytes, _h: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
        release.wait(timeout=5.0)
        return _json_resp({"records": [], "complete": True})

    with _fake_https_server(_stalling_handler, server_ctx) as (url, _):
        t0 = time.monotonic()
        res = HttpJsonSearchAdapter(_cfg(url, connect_timeout_s=1.0), _cred_ok, ssl_context=client_ctx).query(
            _query(max_time_seconds=0.35)
        )
        elapsed = time.monotonic() - t0
        release.set()

    assert res.completeness is Completeness.INCOMPLETE
    assert res.reason == "deadline_exceeded"
    assert elapsed < 2.0

    # Thread 5120519716 + SIEM-R2-01: daemon thread, cancel_event signaled on timeout, busy gate prevents accumulation
    cred_release = threading.Event()
    cred_daemon: list[bool] = []
    cancel_seen: list[threading.Event] = []
    invocations = 0

    def _slow_cred(_p: str, _s: str, *, cancel_event: threading.Event) -> str:
        nonlocal invocations
        invocations += 1
        cred_daemon.append(threading.current_thread().daemon)
        cancel_seen.append(cancel_event)
        cred_release.wait(timeout=5.0)
        return _CANARY_TOKEN

    with _fake_https_server(lambda _r, _h: _json_resp({"records": [], "complete": True}), server_ctx) as (
        url,
        captured,
    ):
        adapter = HttpJsonSearchAdapter(_cfg(url), _slow_cred, ssl_context=client_ctx)
        t0 = time.monotonic()
        res_cred = adapter.query(_query(max_time_seconds=0.2))
        cred_elapsed = time.monotonic() - t0
        assert res_cred.completeness is Completeness.INCOMPLETE
        assert res_cred.reason == "deadline_exceeded"
        assert cancel_seen and cancel_seen[0].is_set()
        # Second call while wedged thread is still alive MUST fail closed without spawning another thread
        with pytest.raises(SiemError, match="credential provider busy"):
            adapter.query(_query(max_time_seconds=0.2))
        cred_release.set()

    assert cred_daemon == [True]
    assert invocations == 1
    assert cred_elapsed < 1.5
    assert captured == []


def test_r3_repeated_cursor_stops_pagination_as_incomplete(
    tls_bundle: tuple[ssl.SSLContext, ssl.SSLContext, Path],
) -> None:
    server_ctx, client_ctx, _ = tls_bundle

    def _loop_handler(_r: bytes, _h: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
        return _json_resp({"records": [{"timestamp": "t1"}], "complete": True, "next_cursor": "same-cursor"})

    with _fake_https_server(_loop_handler, server_ctx) as (url, captured):
        res = HttpJsonSearchAdapter(_cfg(url), _cred_ok, ssl_context=client_ctx).query(_query())

    assert res.completeness is Completeness.INCOMPLETE
    assert res.reason == "repeated_cursor"
    assert len(captured) == 2


# -- R5, R6, Threads 5120519637, 5120519673, 5120519680 -------------------------------------------------------


@pytest.mark.parametrize("status_code", [301, 302, 303, 307, 308])
def test_r6_redirects_refused_with_zero_second_peer_requests(
    status_code: int,
    tls_bundle: tuple[ssl.SSLContext, ssl.SSLContext, Path],
) -> None:
    server_ctx, client_ctx, _ = tls_bundle
    with (
        _fake_https_server(lambda _r, _h: _json_resp({"records": [], "complete": True}), server_ctx) as (
            peer_b_url,
            peer_b_hits,
        ),
        _fake_https_server(
            lambda _r, _h: (
                status_code,
                {"Location": f"{peer_b_url}?leak={_CANARY_TOKEN}", "Content-Length": "0"},
                b"",
            ),
            server_ctx,
        ) as (peer_a_url, peer_a_hits),
    ):
        adapter = HttpJsonSearchAdapter(_cfg(peer_a_url), _cred_ok, ssl_context=client_ctx)
        with pytest.raises(SiemError, match="redirect refused") as exc_info:
            adapter.query(_query())

    assert len(peer_a_hits) == 1
    assert peer_b_hits == []
    assert _CANARY_TOKEN not in str(exc_info.value)


def test_r5_r6_secret_never_leaks_in_repr_errors_or_provider_exception(
    tls_bundle: tuple[ssl.SSLContext, ssl.SSLContext, Path],
) -> None:
    server_ctx, client_ctx, _ = tls_bundle

    def _echo_error(_r: bytes, _h: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
        body = f"upstream failure echoing {_CANARY_TOKEN}".encode()
        return 500, {"Content-Type": "text/plain", "Content-Length": str(len(body))}, body

    with _fake_https_server(_echo_error, server_ctx) as (url, _):
        cfg = _cfg(url)
        adapter = HttpJsonSearchAdapter(cfg, _cred_ok, ssl_context=client_ctx)
        assert _CANARY_TOKEN not in repr(cfg)
        assert _CANARY_TOKEN not in repr(adapter)
        with pytest.raises(SiemError) as exc_info:
            adapter.query(_query())
    assert _CANARY_TOKEN not in str(exc_info.value)
    assert exc_info.value.__cause__ is None

    def _failing_cred(_p: str, _s: str) -> str:
        raise RuntimeError(f"vault error with secret {_CANARY_TOKEN}")

    adapter_fail = HttpJsonSearchAdapter(
        _cfg("https://127.0.0.1:443/api/search"), _failing_cred, ssl_context=client_ctx
    )
    with pytest.raises(SiemError, match="credential provider failed") as exc_info2:
        adapter_fail.query(_query())
    assert _CANARY_TOKEN not in str(exc_info2.value)
    assert exc_info2.value.__cause__ is None


def test_thread_5120519680_hostname_resolving_to_metadata_ip_refused_before_cred_lookup(
    monkeypatch: pytest.MonkeyPatch,
    tls_bundle: tuple[ssl.SSLContext, ssl.SSLContext, Path],
) -> None:
    _server_ctx, client_ctx, _ = tls_bundle
    cred_calls = 0

    def _cred_spy(_p: str, _s: str) -> str:
        nonlocal cred_calls
        cred_calls += 1
        return _CANARY_TOKEN

    def _fake_resolve(host: str, port: int, **_kw: Any) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))]

    monkeypatch.setattr(netguard, "resolver", _fake_resolve)
    adapter = HttpJsonSearchAdapter(
        _cfg("https://siem-rebind.example.test/api/search"), _cred_spy, ssl_context=client_ctx
    )
    with pytest.raises(SiemError, match="destination IP is blocked"):
        adapter.query(_query())
    assert cred_calls == 0


def test_siem03_siem07_threads_rejects_bad_urls_routes_scopes_headers_ips_and_proxies(
    monkeypatch: pytest.MonkeyPatch,
    tls_bundle: tuple[ssl.SSLContext, ssl.SSLContext, Path],
) -> None:
    server_ctx, client_ctx, _ = tls_bundle
    for bad_url in (
        "http://siem.example.test/api/search",
        "http://127.0.0.1:8443/api/search",
        "https://user:pass@siem.example.test/api/search",
        "https://siem.example.test/",
        "https://siem.example.test/api/../admin",
        "https://siem.example.test/api/%2e%2e/search",
        "https://siem.example.test/api/%2fsearch",
        "https://siem.example.test/api/%5csearch",
        "https://siem.example.test/api/search%00",
        "https://siem.example.test/api//search",
        "https://siem.example.test/api/search?token=abc",
        "https://169.254.169.254/api/search",
        "https://100.100.100.200/api/search",
        # Thread 5120519673: non-search / mutation routes refused
        "https://siem.example.test/api/v1/rules",
        "https://siem.example.test/_delete_by_query",
        "https://siem.example.test/_doc/1",
        "https://siem.example.test/admin/exec",
        "https://siem.example.test/admin/search",
    ):
        with pytest.raises(SiemError):
            _cfg(bad_url)

    # Thread 5120519637: empty allowed_scopes refused fail-closed
    with pytest.raises(SiemError, match="allowed_scopes"):
        _cfg("https://127.0.0.1:443/api/search", allowed_scopes=())

    for bad_hdr in (
        "Host",
        "Content-Length",
        "Transfer-Encoding",
        "Connection",
        "Upgrade",
        "Proxy-Authorization",
        "X-Bad\r\nHeader",
    ):
        with pytest.raises(SiemError, match="auth_header"):
            _cfg("https://127.0.0.1:443/api/search", auth_header=bad_hdr)

    with pytest.raises(SiemError, match="credential_provider_name"):
        _cfg("https://127.0.0.1:443/api/search", credential_provider_name="")
    with pytest.raises(SiemError, match="secret_name"):
        _cfg("https://127.0.0.1:443/api/search", secret_name="")

    with (
        _fake_https_server(
            lambda _r, _h: _json_resp({"records": [], "total_hits": 0, "complete": True}), server_ctx
        ) as (
            proxy_url,
            proxy_hits,
        ),
        _fake_https_server(
            lambda _r, _h: _json_resp({"records": [], "total_hits": 0, "complete": True}), server_ctx
        ) as (
            target_url,
            target_hits,
        ),
    ):
        for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy"):
            monkeypatch.setenv(var, proxy_url)
        res = HttpJsonSearchAdapter(_cfg(target_url), _cred_ok, ssl_context=client_ctx).query(_query())

    assert res.completeness is Completeness.COMPLETE
    assert proxy_hits == []
    assert len(target_hits) == 1


def test_r6_untrusted_tls_cert_rejected_even_with_ssl_cert_file_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    tls_bundle: tuple[ssl.SSLContext, ssl.SSLContext, Path],
) -> None:
    server_ctx, _client_ctx, cert_path = tls_bundle
    openssl = shutil.which("openssl")
    assert openssl is not None
    other_cert = tmp_path / "other_cert.pem"
    other_key = tmp_path / "other_key.pem"
    subprocess.run(  # noqa: S603 - second ephemeral self-signed test cert via resolved system openssl
        [
            openssl,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(other_key),
            "-out",
            str(other_cert),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=other.invalid",
        ],
        check=True,
        timeout=15,
        capture_output=True,
    )

    monkeypatch.setenv("SSL_CERT_FILE", str(cert_path))
    with _fake_https_server(lambda _r, _h: _json_resp({"records": [], "complete": True}), server_ctx) as (url, _):
        cfg = _cfg(url)
        with pytest.raises(
            SiemError, match=r"TLS verification failed|trusted system CA bundle unavailable"
        ) as exc_info:
            HttpJsonSearchAdapter(cfg, _cred_ok).query(_query())
        assert _CANARY_TOKEN not in str(exc_info.value)

        pinned_other = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        pinned_other.minimum_version = ssl.TLSVersion.TLSv1_2
        pinned_other.check_hostname = True
        pinned_other.verify_mode = ssl.CERT_REQUIRED
        pinned_other.load_verify_locations(cafile=str(other_cert))
        with pytest.raises(SiemError, match="TLS verification failed") as exc_info2:
            HttpJsonSearchAdapter(cfg, _cred_ok, ssl_context=pinned_other).query(_query())
        assert _CANARY_TOKEN not in str(exc_info2.value)

    weak_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    weak_ctx.check_hostname = False
    weak_ctx.verify_mode = ssl.CERT_NONE
    with pytest.raises(SiemError, match="insecure SSL context"):
        HttpJsonSearchAdapter(_cfg("https://127.0.0.1:443/api/search"), _cred_ok, ssl_context=weak_ctx)


# -- R8 & SIEM-04: Version allowlist, malformed JSON, completeness & partial precedence -----------------------


def test_r8_unapproved_adapter_version_rejected_before_loading() -> None:
    bad_caps = _caps(adapter_version="9.9.9")
    with pytest.raises(SiemError, match="unapproved adapter version"):
        verify_adapter_version(bad_caps)
    with pytest.raises(SiemError, match="unapproved adapter version"):
        _cfg("https://127.0.0.1:443/api/search", capabilities=bad_caps)

    unknown_caps = _caps(adapter_id="unreviewed-vendor-adapter", adapter_version="1.0.0")
    with pytest.raises(SiemError, match="unapproved adapter version"):
        verify_adapter_version(unknown_caps)


def test_r8_siem04_completeness_malformed_partial_failures_and_partial_precedence(
    tls_bundle: tuple[ssl.SSLContext, ssl.SSLContext, Path],
) -> None:
    server_ctx, client_ctx, _ = tls_bundle
    scenarios: list[tuple[dict[str, Any], Completeness, bool]] = [
        ({"records": [], "total_hits": 0, "complete": True, "partial_failures": []}, Completeness.COMPLETE, True),
        ({"records": [], "total_hits": 0, "complete": True, "expected_pages": 2}, Completeness.INCOMPLETE, False),
        ({"records": [], "total_hits": 5, "complete": True}, Completeness.INCOMPLETE, False),
        ({"records": [{"timestamp": "t1"}], "total_hits": 0, "complete": True}, Completeness.INCOMPLETE, False),
        (
            {"records": [], "total_hits": 0, "complete": True, "partial_failures": ["shard-02"]},
            Completeness.PARTIAL,
            False,
        ),
        ({"records": [], "total_hits": 0, "complete": True, "partial_failures": True}, Completeness.PARTIAL, False),
        (
            {"records": [], "total_hits": 0, "complete": True, "partial_failures": "shard-1"},
            Completeness.PARTIAL,
            False,
        ),
        (
            {"records": [], "total_hits": 0, "complete": True, "partial_failures": {"s": "err"}},
            Completeness.PARTIAL,
            False,
        ),
        ({"records": [], "total_hits": 0}, Completeness.INCOMPLETE, False),
    ]

    for body, expected_status, expected_scoped_zero in scenarios:

        def _sc_handler(_r: bytes, _h: dict[str, str], b: dict[str, Any] = body) -> tuple[int, dict[str, str], bytes]:
            return _json_resp(b)

        with _fake_https_server(_sc_handler, server_ctx) as (url, _):
            res = HttpJsonSearchAdapter(_cfg(url), _cred_ok, ssl_context=client_ctx).query(_query())
        assert res.completeness is expected_status
        assert res.can_claim_scoped_zero is expected_scoped_zero

    mp = [
        {"records": [{"timestamp": "t1"}], "complete": True, "partial_failures": ["s1"], "next_cursor": "c2"},
        {"records": [{"timestamp": "t2"}, {"timestamp": "t3"}], "complete": True, "truncated": True},
    ]
    idx = {"n": 0}

    def _mp_handler(_r: bytes, _h: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
        b = mp[idx["n"]]
        idx["n"] += 1
        return _json_resp(b)

    with _fake_https_server(_mp_handler, server_ctx) as (url, _):
        res_mp = HttpJsonSearchAdapter(_cfg(url), _cred_ok, ssl_context=client_ctx).query(_query(max_hits=2))
    assert res_mp.completeness is Completeness.PARTIAL
    assert res_mp.can_claim_scoped_zero is False


@pytest.mark.parametrize(
    "bad_raw",
    [
        b'{"records":[],"records":[],"complete":true}',
        b'{"records":[],"total_hits":NaN,"complete":true}',
        b'{"records":[' + (b"[" * 70) + (b"]" * 70) + b'],"complete":true}',
    ],
)
def test_r8_malformed_duplicate_key_nan_and_deep_json_rejected(
    bad_raw: bytes,
    tls_bundle: tuple[ssl.SSLContext, ssl.SSLContext, Path],
) -> None:
    server_ctx, client_ctx, _ = tls_bundle
    with (
        _fake_https_server(
            lambda _r, _h: (200, {"Content-Type": "application/json", "Content-Length": str(len(bad_raw))}, bad_raw),
            server_ctx,
        ) as (url, _),
        pytest.raises(SiemError, match="malformed JSON"),
    ):
        HttpJsonSearchAdapter(_cfg(url), _cred_ok, ssl_context=client_ctx).query(_query())


def test_daybreak_r2_tls_handshake_deadline_and_thread_start_slot_release(
    monkeypatch: pytest.MonkeyPatch,
    tls_bundle: tuple[ssl.SSLContext, ssl.SSLContext, Path],
) -> None:
    server_ctx, client_ctx, _ = tls_bundle

    # 1. Thread.start() raising RuntimeError must release _cred_slot so the next query succeeds
    with _fake_https_server(
        lambda _r, _h: _json_resp({"records": [], "total_hits": 0, "complete": True}), server_ctx
    ) as (url, _):
        adapter = HttpJsonSearchAdapter(_cfg(url), _cred_ok, ssl_context=client_ctx)
        orig_start = threading.Thread.start
        failed_once = {"done": False}

        def _flaky_start(self_t: threading.Thread) -> None:
            if not failed_once["done"]:
                failed_once["done"] = True
                raise RuntimeError("simulated thread start failure")
            orig_start(self_t)

        monkeypatch.setattr(threading.Thread, "start", _flaky_start)
        with pytest.raises(RuntimeError, match="simulated thread start failure"):
            adapter.query(_query())
        res_ok = adapter.query(_query())
    assert res_ok.completeness is Completeness.COMPLETE

    # 2. Deadline expiring right after TCP connect fails closed before TLS wrap_socket
    ticks = iter([100.0, 100.0, 100.0, 100.0, 100.0, 200.0, 200.0, 200.0])

    def _clock() -> float:
        return next(ticks, 200.0)

    with _fake_https_server(
        lambda _r, _h: _json_resp({"records": [], "total_hits": 0, "complete": True}), server_ctx
    ) as (url, _):
        adapter_dl = HttpJsonSearchAdapter(_cfg(url), _cred_ok, ssl_context=client_ctx, clock=_clock)
        res_dl = adapter_dl.query(_query(max_time_seconds=5.0))
    assert res_dl.completeness is Completeness.INCOMPLETE
    assert res_dl.reason == "deadline_exceeded"
