# SPDX-License-Identifier: Apache-2.0
"""Revert-proof R3, R5, R6, and R8 tests for vendor-neutral read-only SIEM adapter."""

from __future__ import annotations

import contextlib
import gzip
import http.server
import json
import shutil
import ssl
import subprocess
import threading
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from safo.hunt_siem import (
    AdapterCapabilities,
    Completeness,
    HttpJsonSearchAdapter,
    SiemConfig,
    SiemError,
    SiemQuery,
    verify_adapter_version,
)

_CANARY_TOKEN = "SYNTH-SIEM-READ-TOKEN-99887766"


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


def _query(**overrides: Any) -> SiemQuery:
    end = datetime(2026, 12, 1, 12, 10, 0, tzinfo=UTC)
    start = end - timedelta(minutes=10)
    base: dict[str, Any] = {
        "scope": "auth-logs",
        "template_id": "failed-login-v1",
        "start_utc": start,
        "end_utc": end,
        "predicate": "event.action:login AND event.outcome:failure",
        "fields": ("timestamp", "user.alias", "event.outcome"),
        "max_hits": 10,
        "max_cost_units": 20,
        "max_time_seconds": 10.0,
        "max_bytes": 65_536,
    }
    base.update(overrides)
    return SiemQuery(**base)


@contextlib.contextmanager
def _fake_server(
    handler_fn: Callable[[bytes, dict[str, str]], tuple[int, dict[str, str], bytes]],
    *,
    ssl_ctx: ssl.SSLContext | None = None,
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
    if ssl_ctx is not None:
        server.socket = ssl_ctx.wrap_socket(server.socket, server_side=True)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    scheme = "https" if ssl_ctx is not None else "http"
    try:
        yield f"{scheme}://127.0.0.1:{port}/api/search", captured
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def _json_resp(obj: dict[str, Any], status: int = 200) -> tuple[int, dict[str, str], bytes]:
    raw = json.dumps(obj).encode("utf-8")
    return status, {"Content-Type": "application/json", "Content-Length": str(len(raw))}, raw


# -- R3: Wire limits, capability refusal, query bounds, byte/gzip/deadline caps -------------------------------


def test_r3_initial_and_next_page_carry_remaining_wire_limits() -> None:
    pages = [
        {
            "records": [{"id": "e1"}, {"id": "e2"}],
            "total_hits": 3,
            "complete": True,
            "cost_used": 4,
            "next_cursor": "cur-2",
            "expected_pages": 2,
            "page_index": 1,
        },
        {
            "records": [{"id": "e3"}],
            "total_hits": 3,
            "complete": True,
            "cost_used": 2,
            "next_cursor": None,
            "expected_pages": 2,
            "page_index": 2,
        },
    ]
    idx = {"n": 0}

    def _handler(_raw: bytes, _hdrs: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
        body = pages[idx["n"]]
        idx["n"] += 1
        return _json_resp(body)

    with _fake_server(_handler) as (url, captured):
        cfg = SiemConfig(endpoint_url=url, capabilities=_caps(), allow_insecure_loopback_test=True)
        adapter = HttpJsonSearchAdapter(cfg, lambda: _CANARY_TOKEN)
        result = adapter.query(_query(max_hits=10, max_cost_units=20, max_time_seconds=10.0))

    assert result.completeness is Completeness.COMPLETE
    assert result.pages_fetched == 2
    assert len(result.records) == 3
    assert result.total_hits == 3
    assert len(captured) == 2

    p1 = json.loads(captured[0]["raw"].decode("utf-8"))
    p2 = json.loads(captured[1]["raw"].decode("utf-8"))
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
def test_r3_disabled_or_unknown_capability_refuses_before_creds_and_io(override: dict[str, Any]) -> None:
    cred_calls = 0

    def _cred_spy() -> str:
        nonlocal cred_calls
        cred_calls += 1
        return _CANARY_TOKEN

    with _fake_server(lambda _r, _h: _json_resp({"records": [], "complete": True})) as (url, captured):
        cfg = SiemConfig(endpoint_url=url, capabilities=_caps(**override), allow_insecure_loopback_test=True)
        adapter = HttpJsonSearchAdapter(cfg, _cred_spy)
        with pytest.raises(SiemError, match="capability"):
            adapter.query(_query())

    assert cred_calls == 0
    assert captured == []


@pytest.mark.parametrize(
    "bad_kwargs",
    [
        {"start_utc": datetime(2026, 12, 1, 12, 0, 0)},  # naive datetime
        {"end_utc": datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)},  # empty/inverted window
        {
            "start_utc": datetime(2026, 12, 1, 11, 0, 0, tzinfo=UTC),
            "end_utc": datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC),
        },  # > 15 min
        {"predicate": "*"},
        {"predicate": "*:*"},
        {"predicate": "   "},
        {"predicate": "true"},
        {"predicate": "1=1"},
        {"predicate": "host:*"},
        {"predicate": "host:* OR user:%"},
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
def test_r3_invalid_bounds_and_wildcard_queries_refused(bad_kwargs: dict[str, Any]) -> None:
    with pytest.raises(SiemError):
        _query(**bad_kwargs)


def test_r3_unallowlisted_scope_refused_before_creds_and_io() -> None:
    cred_calls = 0

    def _cred_spy() -> str:
        nonlocal cred_calls
        cred_calls += 1
        return _CANARY_TOKEN

    with _fake_server(lambda _r, _h: _json_resp({"records": [], "complete": True})) as (url, captured):
        cfg = SiemConfig(
            endpoint_url=url,
            capabilities=_caps(),
            allowed_scopes=("approved-scope",),
            allow_insecure_loopback_test=True,
        )
        adapter = HttpJsonSearchAdapter(cfg, _cred_spy)
        with pytest.raises(SiemError, match="allowlisted"):
            adapter.query(_query(scope="other-scope"))

    assert cred_calls == 0
    assert captured == []


def test_r3_oversized_raw_and_gzip_bomb_capped_cleanly() -> None:
    # 1. Oversized raw response without Content-Length
    big_raw = json.dumps({"records": [{"pad": "A" * 4096}], "complete": True}).encode("utf-8")
    with _fake_server(lambda _r, _h: (200, {"Content-Type": "application/json"}, big_raw)) as (url, _):
        cfg = SiemConfig(endpoint_url=url, capabilities=_caps(), allow_insecure_loopback_test=True)
        res = HttpJsonSearchAdapter(cfg, lambda: _CANARY_TOKEN).query(_query(max_bytes=1024))
    assert res.completeness is Completeness.TRUNCATED
    assert res.reason == "byte_limit_exceeded"
    assert res.bytes_received <= 1024

    # 2. Gzip decompression bomb: small compressed payload (< 500 bytes) expanding to 256 KiB
    bomb_plain = b'{"records":[{"pad":"' + (b"Z" * 262_144) + b'"}],"complete":true}'
    bomb_gz = gzip.compress(bomb_plain, compresslevel=9)
    assert len(bomb_gz) < 1024

    def _gz_handler(_r: bytes, _h: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
        return (
            200,
            {"Content-Type": "application/json", "Content-Encoding": "gzip", "Content-Length": str(len(bomb_gz))},
            bomb_gz,
        )

    with _fake_server(_gz_handler) as (url, _):
        cfg = SiemConfig(endpoint_url=url, capabilities=_caps(), allow_insecure_loopback_test=True)
        res_gz = HttpJsonSearchAdapter(cfg, lambda: _CANARY_TOKEN).query(_query(max_bytes=2048))
    assert res_gz.completeness is Completeness.TRUNCATED
    assert res_gz.reason == "byte_limit_exceeded"
    assert res_gz.bytes_received <= 2048


def test_r3_deadline_stall_terminates_promptly_as_incomplete() -> None:
    release = threading.Event()

    def _stalling_handler(_r: bytes, _h: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
        release.wait(timeout=5.0)
        return _json_resp({"records": [], "complete": True})

    with _fake_server(_stalling_handler) as (url, _):
        cfg = SiemConfig(
            endpoint_url=url, capabilities=_caps(), connect_timeout_s=1.0, allow_insecure_loopback_test=True
        )
        t0 = time.monotonic()
        res = HttpJsonSearchAdapter(cfg, lambda: _CANARY_TOKEN).query(_query(max_time_seconds=0.35))
        elapsed = time.monotonic() - t0
        release.set()

    assert res.completeness is Completeness.INCOMPLETE
    assert res.reason == "deadline_exceeded"
    assert elapsed < 2.0


def test_r3_repeated_cursor_stops_pagination_as_incomplete() -> None:
    def _loop_handler(_r: bytes, _h: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
        return _json_resp({"records": [{"id": "x"}], "complete": True, "next_cursor": "same-cursor"})

    with _fake_server(_loop_handler) as (url, captured):
        cfg = SiemConfig(endpoint_url=url, capabilities=_caps(), allow_insecure_loopback_test=True)
        res = HttpJsonSearchAdapter(cfg, lambda: _CANARY_TOKEN).query(_query())

    assert res.completeness is Completeness.INCOMPLETE
    assert res.reason == "repeated_cursor"
    assert len(captured) == 2


# -- R5 & R6: Redirects, secret isolation, TLS enforcement, proxy env ignored ---------------------------------


@pytest.mark.parametrize("status_code", [301, 302, 303, 307, 308])
def test_r6_redirects_refused_with_zero_second_peer_requests(status_code: int) -> None:
    with (
        _fake_server(lambda _r, _h: _json_resp({"records": [], "complete": True})) as (peer_b_url, peer_b_hits),
        _fake_server(
            lambda _r, _h: (status_code, {"Location": f"{peer_b_url}?leak={_CANARY_TOKEN}", "Content-Length": "0"}, b"")
        ) as (peer_a_url, peer_a_hits),
    ):
        cfg = SiemConfig(endpoint_url=peer_a_url, capabilities=_caps(), allow_insecure_loopback_test=True)
        adapter = HttpJsonSearchAdapter(cfg, lambda: _CANARY_TOKEN)
        with pytest.raises(SiemError, match="redirect refused") as exc_info:
            adapter.query(_query())

    assert len(peer_a_hits) == 1
    assert peer_b_hits == []
    assert _CANARY_TOKEN not in str(exc_info.value)


def test_r5_r6_secret_never_leaks_in_repr_errors_or_server_echo() -> None:
    def _echo_error(_r: bytes, _h: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
        body = f"upstream failure echoing {_CANARY_TOKEN}".encode()
        return 500, {"Content-Type": "text/plain", "Content-Length": str(len(body))}, body

    with _fake_server(_echo_error) as (url, _):
        cfg = SiemConfig(endpoint_url=url, capabilities=_caps(), allow_insecure_loopback_test=True)
        adapter = HttpJsonSearchAdapter(cfg, lambda: _CANARY_TOKEN)
        assert _CANARY_TOKEN not in repr(cfg)
        assert _CANARY_TOKEN not in repr(adapter)
        with pytest.raises(SiemError) as exc_info:
            adapter.query(_query())

    assert _CANARY_TOKEN not in str(exc_info.value)
    assert exc_info.value.__cause__ is None


def test_r6_rejects_plain_http_url_credentials_and_ambient_proxies(monkeypatch: pytest.MonkeyPatch) -> None:
    for bad_url in (
        "http://siem.example.test/api/search",
        "http://127.0.0.1:8443/api/search",
        "https://user:pass@siem.example.test/api/search",
        "https://siem.example.test/",
        "https://siem.example.test/api/../admin",
        "https://siem.example.test/api/search?token=abc",
    ):
        with pytest.raises(SiemError):
            SiemConfig(endpoint_url=bad_url, capabilities=_caps())

    # Even with loopback test flag, non-loopback HTTP is refused
    with pytest.raises(SiemError):
        SiemConfig(
            endpoint_url="http://siem.example.test/api/search",
            capabilities=_caps(),
            allow_insecure_loopback_test=True,
        )

    # Ambient proxy env vars are completely ignored (proxy server receives 0 requests)
    with (
        _fake_server(lambda _r, _h: _json_resp({"records": [], "total_hits": 0, "complete": True})) as (
            proxy_url,
            proxy_hits,
        ),
        _fake_server(lambda _r, _h: _json_resp({"records": [], "total_hits": 0, "complete": True})) as (
            target_url,
            target_hits,
        ),
    ):
        for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy"):
            monkeypatch.setenv(var, proxy_url)
        cfg = SiemConfig(endpoint_url=target_url, capabilities=_caps(), allow_insecure_loopback_test=True)
        res = HttpJsonSearchAdapter(cfg, lambda: _CANARY_TOKEN).query(_query())

    assert res.completeness is Completeness.COMPLETE
    assert proxy_hits == []
    assert len(target_hits) == 1


def test_r6_untrusted_tls_cert_rejected_even_with_ssl_cert_file_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    openssl = shutil.which("openssl")
    assert openssl is not None
    cert_path = tmp_path / "cert.pem"
    key_path = tmp_path / "key.pem"
    subprocess.run(  # noqa: S603 - ephemeral self-signed test cert via resolved system openssl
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
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))

    # 1. Point ambient SSL_CERT_FILE to our self-signed cert; _default_ssl_context MUST ignore it and fail closed!
    monkeypatch.setenv("SSL_CERT_FILE", str(cert_path))
    with _fake_server(lambda _r, _h: _json_resp({"records": [], "complete": True}), ssl_ctx=server_ctx) as (url, _):
        cfg = SiemConfig(endpoint_url=url, capabilities=_caps())
        adapter = HttpJsonSearchAdapter(cfg, lambda: _CANARY_TOKEN)
        with pytest.raises(
            SiemError, match=r"TLS verification failed|trusted system CA bundle unavailable"
        ) as exc_info:
            adapter.query(_query())
        assert _CANARY_TOKEN not in str(exc_info.value)

        # 2. Valid TLS 1.2+ context trusting a different CA deterministically fails TLS verification!
        pinned_other = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        pinned_other.minimum_version = ssl.TLSVersion.TLSv1_2
        pinned_other.check_hostname = True
        pinned_other.verify_mode = ssl.CERT_REQUIRED
        pinned_other.load_verify_locations(cafile=str(other_cert))
        adapter_pinned = HttpJsonSearchAdapter(cfg, lambda: _CANARY_TOKEN, ssl_context=pinned_other)
        with pytest.raises(SiemError, match="TLS verification failed") as exc_info2:
            adapter_pinned.query(_query())
        assert _CANARY_TOKEN not in str(exc_info2.value)

    # Weak caller-supplied SSLContext is also rejected
    weak_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    weak_ctx.check_hostname = False
    weak_ctx.verify_mode = ssl.CERT_NONE
    with pytest.raises(SiemError, match="insecure SSL context"):
        HttpJsonSearchAdapter(
            SiemConfig(endpoint_url="https://127.0.0.1:443/api/search", capabilities=_caps()),
            lambda: _CANARY_TOKEN,
            ssl_context=weak_ctx,
        )


# -- R8: Pinned adapter version allowlist and completeness validation -----------------------------------------


def test_r8_unapproved_adapter_version_rejected_before_loading() -> None:
    bad_caps = _caps(adapter_version="9.9.9")
    with pytest.raises(SiemError, match="unapproved adapter version"):
        verify_adapter_version(bad_caps)
    with pytest.raises(SiemError, match="unapproved adapter version"):
        SiemConfig(endpoint_url="https://127.0.0.1:443/api/search", capabilities=bad_caps)

    unknown_caps = _caps(adapter_id="unreviewed-vendor-adapter", adapter_version="1.0.0")
    with pytest.raises(SiemError, match="unapproved adapter version"):
        verify_adapter_version(unknown_caps)


def test_r8_only_complete_zero_response_yields_complete_and_scoped_zero() -> None:
    scenarios: list[tuple[dict[str, Any], Completeness, bool]] = [
        # 1. Complete healthy zero-hit response -> COMPLETE and can_claim_scoped_zero
        ({"records": [], "total_hits": 0, "complete": True, "partial_failures": []}, Completeness.COMPLETE, True),
        # 2. Missing page (expected_pages=2, only 1 page returned) -> INCOMPLETE
        ({"records": [], "total_hits": 0, "complete": True, "expected_pages": 2}, Completeness.INCOMPLETE, False),
        # 3. Missing records vs total_hits -> INCOMPLETE
        ({"records": [], "total_hits": 5, "complete": True}, Completeness.INCOMPLETE, False),
        # 4. Partial shard/source failure (even with 0 hits) -> PARTIAL
        (
            {"records": [], "total_hits": 0, "complete": True, "partial_failures": ["shard-02: timeout"]},
            Completeness.PARTIAL,
            False,
        ),
        # 5. Omitted complete flag -> INCOMPLETE (fail closed)
        ({"records": [], "total_hits": 0}, Completeness.INCOMPLETE, False),
    ]

    for body, expected_status, expected_scoped_zero in scenarios:
        with _fake_server(lambda _r, _h, b=body: _json_resp(b)) as (url, _):
            cfg = SiemConfig(endpoint_url=url, capabilities=_caps(), allow_insecure_loopback_test=True)
            res = HttpJsonSearchAdapter(cfg, lambda: _CANARY_TOKEN).query(_query())
        assert res.completeness is expected_status
        assert res.can_claim_scoped_zero is expected_scoped_zero
