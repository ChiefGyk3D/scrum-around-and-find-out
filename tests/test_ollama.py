# SPDX-License-Identifier: Apache-2.0
"""The Ollama client against a fake on loopback: the probe only reads, generate sends think and the context cap."""

from __future__ import annotations

import contextlib
import socket
import threading
import time
from collections.abc import Callable, Iterator

import pytest

from agentsdata import A_MODELS, agents_with
from fakeollama import FakeOllama
from safo.agentsfile import Endpoint
from safo.errors import ApiError
from safo.ollama import EndpointUnreachableError, PromptTooLargeError, build_guarded_prompt, generate, probe


def endpoint(url: str) -> Endpoint:
    return agents_with(url, url).agent("ollama").endpoints[0]


def test_the_probe_reads_tags_and_ps_and_never_generates() -> None:
    with FakeOllama(installed=[*A_MODELS, "other"], loaded=A_MODELS).serve() as server:
        result = probe(endpoint(server.url))
        assert result.reachable and result.loaded == tuple(A_MODELS) and "other" in result.available
        assert [(m, p) for m, p, _ in server.requests] == [("GET", "/api/tags"), ("GET", "/api/ps")]
        assert server.generates == []


def test_an_endpoint_that_does_not_answer_is_unreachable_not_an_error() -> None:
    result = probe(endpoint("http://127.0.0.1:9"), timeout=1.0)
    assert not result.reachable and result.loaded == () and result.error


def test_generate_sends_think_and_num_ctx_and_reports_the_speed() -> None:
    with FakeOllama(installed=A_MODELS, loaded=A_MODELS).serve() as server:
        done = generate(endpoint(server.url), A_MODELS[0], "Say hi.", think=False, num_ctx=131072, timeout=5)
        body = server.generates[0]
        assert body["think"] is False and body["options"] == {"num_ctx": 131072} and body["stream"] is False
        assert "keep_alive" not in body, "a resident model is never given a keep_alive"
        generate(endpoint(server.url), A_MODELS[1], "x", think=False, num_ctx=8192, timeout=5, keep_alive="30s")
        assert server.generates[1]["keep_alive"] == "30s"
        assert done.response == "A short answer." and done.eval_count == 100 and done.tokens_per_second == 50.0


def test_an_over_window_prompt_is_refused_before_any_generate_request() -> None:
    with FakeOllama(installed=A_MODELS, loaded=A_MODELS).serve() as server:
        with pytest.raises(PromptTooLargeError, match="nothing was sent"):
            prompt = build_guarded_prompt("Keep the rule.", "x" * 30_000, 8192)
            generate(endpoint(server.url), A_MODELS[1], prompt, think=False, num_ctx=8192, timeout=5)
        assert server.requests == []


def test_a_server_error_and_a_dropped_connection_are_distinct() -> None:
    with FakeOllama(installed=A_MODELS, loaded=A_MODELS).serve() as server:
        server.generate_status = 500
        with pytest.raises(ApiError, match="answered 500"):
            generate(endpoint(server.url), A_MODELS[0], "x", think=False, num_ctx=131072, timeout=5)
        server.generate_status = 200
        server.drop_generate = True
        with pytest.raises(EndpointUnreachableError, match="stopped answering"):
            generate(endpoint(server.url), A_MODELS[0], "x", think=False, num_ctx=131072, timeout=5)


@pytest.mark.parametrize("bad", ["sentinel-credential", float("nan"), float("inf"), [], 10**400])
def test_generation_metrics_are_controlled_errors_without_input_echo(bad: object) -> None:
    with FakeOllama(A_MODELS, A_MODELS).serve() as server:
        server.reply["eval_count"] = bad
        with pytest.raises(ApiError) as caught:
            generate(endpoint(server.url), A_MODELS[0], "x", think=False, num_ctx=8192, timeout=5)
        assert "sentinel-credential" not in str(caught.value)


def test_oversized_generation_response_is_rejected() -> None:
    with FakeOllama(A_MODELS, A_MODELS).serve() as server:
        server.reply["response"] = "a" * 1_048_577
        with pytest.raises(ApiError, match="not JSON"):
            generate(endpoint(server.url), A_MODELS[0], "x", think=False, num_ctx=8192, timeout=5)


def test_a_reachable_host_that_never_answers_a_probe_is_unreachable_after_the_timeout() -> None:
    with FakeOllama(A_MODELS, A_MODELS).serve() as server:
        server.stall_seconds = 1.5
        result = probe(endpoint(server.url), timeout=0.3)
        assert not result.reachable and result.loaded == () and result.error


@pytest.mark.parametrize("raw", [b"x" * 1_048_577, b"not json at all", b"\x00\x01garbage", b'{"models": [' * 70])
def test_a_probe_answer_that_is_huge_or_not_json_is_unreachable_not_a_crash(raw: bytes) -> None:
    with FakeOllama(A_MODELS, A_MODELS).serve() as server:
        server.raw_reply = raw
        result = probe(endpoint(server.url))
        assert not result.reachable and result.available == ()


@pytest.mark.parametrize("raw", [b'{"models": 1}', b'{"models": "not-a-list"}', b'{"models": {"name": "m"}}'])
def test_a_probe_answer_with_non_list_models_returns_empty_without_crashing(raw: bytes) -> None:
    with FakeOllama(A_MODELS, A_MODELS).serve() as server:
        server.raw_reply = raw
        result = probe(endpoint(server.url))
        assert result.reachable
        assert result.available == ()
        assert result.loaded == ()
        assert result.loaded_contexts == ()


def test_malformed_bracketed_endpoint_url_is_refused_in_request() -> None:
    malformed = Endpoint("x", "http://[::1:11434", ("general",), ("m",), 4096, False)
    result = probe(malformed)
    assert not result.reachable and result.error == "BlockedDestinationError"
    with pytest.raises(EndpointUnreachableError, match="destination"):
        generate(malformed, A_MODELS[0], "x", think=False, num_ctx=8192, timeout=2)


def test_a_generate_answer_that_is_not_json_is_an_api_error_not_a_bare_exception() -> None:
    with FakeOllama(A_MODELS, A_MODELS).serve() as server:
        server.raw_reply = b"<html>proxy error</html>"
        with pytest.raises(ApiError, match="not JSON"):
            generate(endpoint(server.url), A_MODELS[0], "x", think=False, num_ctx=131072, timeout=5)
        server.raw_reply = b'["a", "list"]'
        with pytest.raises(ApiError, match="no response field"):
            generate(endpoint(server.url), A_MODELS[0], "x", think=False, num_ctx=131072, timeout=5)


def test_a_redirect_is_never_followed_so_a_prompt_cannot_be_replayed_to_another_host() -> None:
    with FakeOllama(A_MODELS, A_MODELS).serve() as target, FakeOllama(A_MODELS, A_MODELS).serve() as server:
        server.redirect_to = f"{target.url}/api/generate"
        with pytest.raises(ApiError, match="answered 302"):
            generate(endpoint(server.url), A_MODELS[0], "secret prompt", think=False, num_ctx=131072, timeout=5)
        assert probe(endpoint(server.url)).reachable is False
        assert target.requests == []


def test_a_proxy_in_the_environment_is_not_used(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")
    with FakeOllama(A_MODELS, A_MODELS).serve() as server:
        assert probe(endpoint(server.url)).reachable
        assert len(server.requests) == 2


@contextlib.contextmanager
def _raw_loopback_server(serve_conn: Callable[[socket.socket, threading.Event], None]) -> Iterator[str]:
    """Minimal loopback TCP server that runs `serve_conn` on each accepted socket and stops cleanly on exit."""
    stop = threading.Event()
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    listener.settimeout(0.05)
    port = listener.getsockname()[1]
    workers: list[threading.Thread] = []

    def accept_loop() -> None:
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break

            def run(sock: socket.socket = conn) -> None:
                try:
                    with sock:
                        sock.settimeout(0.5)
                        with contextlib.suppress(OSError):
                            sock.recv(4096)
                        serve_conn(sock, stop)
                except OSError:
                    pass

            t = threading.Thread(target=run, daemon=True)
            workers.append(t)
            t.start()

    thread = threading.Thread(target=accept_loop, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        stop.set()
        listener.close()
        thread.join(timeout=2.0)
        for t in workers:
            t.join(timeout=1.0)


def test_slow_drip_content_length_body_is_bounded_by_single_monotonic_deadline() -> None:
    payload = b'{"models": [], "response": "' + b"a" * 40 + b'"}'

    def drip_body(sock: socket.socket, stop: threading.Event) -> None:
        headers = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/json\r\n" + f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii")
        )
        sock.sendall(headers)
        for byte in payload:
            if stop.wait(0.04):
                return
            sock.sendall(bytes([byte]))

    with _raw_loopback_server(drip_body) as url:
        started = time.monotonic()
        result = probe(endpoint(url), timeout=0.25)
        elapsed = time.monotonic() - started
        assert not result.reachable and result.error == "TimeoutError"
        assert elapsed < 1.0, f"slow-drip probe took {elapsed:.2f}s past 0.25s deadline"

        started = time.monotonic()
        with pytest.raises(EndpointUnreachableError, match="TimeoutError"):
            generate(endpoint(url), A_MODELS[0], "x", think=False, num_ctx=8192, timeout=0.25)
        elapsed = time.monotonic() - started
        assert elapsed < 1.0, f"slow-drip generate took {elapsed:.2f}s past 0.25s deadline"


def test_slow_drip_chunked_response_is_bounded_by_single_monotonic_deadline() -> None:
    def drip_chunked(sock: socket.socket, stop: threading.Event) -> None:
        sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n")
        for _ in range(40):
            if stop.wait(0.04):
                return
            sock.sendall(b"1\r\na\r\n")
        sock.sendall(b"0\r\n\r\n")

    with _raw_loopback_server(drip_chunked) as url:
        started = time.monotonic()
        result = probe(endpoint(url), timeout=0.25)
        elapsed = time.monotonic() - started
        assert not result.reachable and result.error == "TimeoutError"
        assert elapsed < 1.0, f"slow-drip chunked probe took {elapsed:.2f}s past 0.25s deadline"

        started = time.monotonic()
        with pytest.raises(EndpointUnreachableError, match="TimeoutError"):
            generate(endpoint(url), A_MODELS[0], "x", think=False, num_ctx=8192, timeout=0.25)
        elapsed = time.monotonic() - started
        assert elapsed < 1.0, f"slow-drip chunked generate took {elapsed:.2f}s past 0.25s deadline"


def test_slow_drip_response_headers_are_bounded_by_single_monotonic_deadline() -> None:
    def drip_headers(sock: socket.socket, stop: threading.Event) -> None:
        sock.sendall(b"HTTP/1.1 200 OK\r\n")
        for i in range(40):
            if stop.wait(0.04):
                return
            sock.sendall(f"X-Pad-{i}: value\r\n".encode("ascii"))
        sock.sendall(b"Content-Length: 2\r\n\r\n{}")

    with _raw_loopback_server(drip_headers) as url:
        started = time.monotonic()
        result = probe(endpoint(url), timeout=0.25)
        elapsed = time.monotonic() - started
        assert not result.reachable and result.error == "TimeoutError"
        assert elapsed < 1.0, f"slow-drip headers probe took {elapsed:.2f}s past 0.25s deadline"


def test_probe_shares_one_deadline_across_both_get_requests() -> None:
    with FakeOllama(A_MODELS, A_MODELS).serve() as server:
        server.stall_seconds = 0.22
        started = time.monotonic()
        result = probe(endpoint(server.url), timeout=0.30)
        elapsed = time.monotonic() - started
        assert not result.reachable and result.error == "TimeoutError"
        assert elapsed < 1.0, f"shared probe deadline took {elapsed:.2f}s past 0.30s"


@pytest.mark.parametrize("bad_timeout", [0.0, -1.0, float("nan"), float("inf")])
def test_non_positive_or_non_finite_timeout_fails_closed_without_connecting(bad_timeout: float) -> None:
    with FakeOllama(A_MODELS, A_MODELS).serve() as server:
        result = probe(endpoint(server.url), timeout=bad_timeout)
        assert not result.reachable and result.error == "TimeoutError"
        with pytest.raises(EndpointUnreachableError, match="TimeoutError"):
            generate(endpoint(server.url), A_MODELS[0], "x", think=False, num_ctx=8192, timeout=bad_timeout)
        assert server.requests == []
