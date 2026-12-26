# SPDX-License-Identifier: Apache-2.0
"""Exercise the pinned HTTP transport without opening a network connection."""

from __future__ import annotations

import io
import ipaddress
import json
import socket
from dataclasses import replace
from unittest.mock import MagicMock

import pytest

from safo.agentsfile import Endpoint
from safo.bounded import MAX_BYTES
from safo.errors import ApiError
from safo.ollama import (
    EndpointUnreachableError,
    PromptTooLargeError,
    build_guarded_prompt,
    generate,
    probe,
    unload,
)

LOOPBACK = str(ipaddress.IPv4Address(socket.INADDR_LOOPBACK))
SWAP = Endpoint(
    "local",
    f"http://{LOOPBACK}",
    ("general",),
    ("m",),
    4096,
    False,
    loaded_num_ctx=(("m", 4096),),
    backend="llama-swap",
)
CPP = replace(SWAP, backend="llama-cpp")
OLLAMA = replace(SWAP, backend="ollama")
MODELS = b'{"data":[{"id":"m","context_length":2048},{"id":"other"}]}'


class Wire:
    def __init__(self) -> None:
        self.responses: list[bytes] = []
        self.requests: list[bytearray] = []
        self.statuses: list[int] = []

    def connect(self, address: tuple[str, int], timeout: float, source: object) -> MagicMock:
        assert address == (LOOPBACK, 80) and timeout > 0
        self.requests.append(bytearray())
        payload = self.responses.pop(0)
        status = self.statuses.pop(0) if self.statuses else 200
        reply = (
            f"HTTP/1.1 {status} Reply\r\nContent-Length: {len(payload)}\r\nLocation: /other\r\n\r\n".encode() + payload
        )
        sock = MagicMock()
        sock.fileno.return_value = 1
        sock.sendall.side_effect = self.requests[-1].extend
        sock.makefile.side_effect = lambda *a, **kw: io.BytesIO(reply)
        return sock


@pytest.fixture
def wire(monkeypatch: pytest.MonkeyPatch) -> Wire:
    fixture = Wire()
    monkeypatch.setattr(socket, "create_connection", fixture.connect)
    return fixture


@pytest.mark.parametrize(
    "running", [b'{"running":[{"model":"m","state":"ready"}]}', b'{"models":[{"model_id":"m"}]}', b'[{"id":"m"}]']
)
def test_swap_probe_separates_installed_and_running(wire: Wire, running: bytes) -> None:
    wire.responses = [b"OK\n", MODELS, running]
    result = probe(SWAP)
    assert result.reachable and result.loaded == ("m",) and result.available == ("m", "other")
    assert result.context_for("m") == 2048
    assert [r.splitlines()[0] for r in wire.requests] == [
        b"GET /health HTTP/1.1",
        b"GET /v1/models HTTP/1.1",
        b"GET /running HTTP/1.1",
    ]


def test_cpp_probe_reads_only_health_and_models(wire: Wire) -> None:
    wire.responses = [b'{"status":"ok"}', MODELS]
    result = probe(CPP)
    assert result.reachable and result.loaded == result.available == ("m", "other")
    assert len(wire.requests) == 2 and all(r.startswith(b"GET ") for r in wire.requests)


@pytest.mark.parametrize(
    "replies", [[b'{"status":"loading"}'], [b"OK", b'{"data":[{}]}'], [b"OK", MODELS, b'{"running":null}']]
)
def test_invalid_probe_does_not_report_success(wire: Wire, replies: list[bytes]) -> None:
    wire.responses = replies.copy()
    assert not probe(SWAP).reachable


@pytest.mark.parametrize("endpoint", [CPP, SWAP])
@pytest.mark.parametrize("think", [True, False])
def test_chat_preserves_prompt_and_reported_identity(wire: Wire, endpoint: Endpoint, think: bool) -> None:
    wire.responses = [
        b'{"model":"other","choices":[{"message":{"content":"draft","reasoning_content":"private"}}],'
        b'"usage":{"completion_tokens":7,"prompt_tokens":80}}'
    ]
    prompt = build_guarded_prompt("Summarize.", "input", 4096)
    result = generate(replace(endpoint, reasoning_effort="low"), "m", prompt, think=think, num_ctx=4096, timeout=3)
    assert result.response == "draft" and result.model == "other"
    assert result.eval_count == 7 and result.prompt_eval_count == 80
    assert wire.requests[0].startswith(b"POST /v1/chat/completions HTTP/1.1")
    assert json.loads(wire.requests[0].partition(b"\r\n\r\n")[2]) == {
        "messages": [{"role": "user", "content": prompt}],
        "model": "m",
        "stream": False,
        "max_tokens": 1024,
        "chat_template_kwargs": {"enable_thinking": think},
        "reasoning_effort": "low",
    }


def test_no_fabricated_model_or_usage(wire: Wire) -> None:
    wire.responses = [b'{"choices":[{"message":{"content":"answer"}}]}']
    result = generate(CPP, "m", "text", think=False, num_ctx=4096, timeout=3)
    assert not result.model and result.eval_count == result.prompt_eval_count == 0


@pytest.mark.parametrize(
    "reply",
    [
        b'{"choices":[]}',
        b'{"choices":[{"message":{"content":42}}]}',
        b'{"choices":[{"message":{"content":"x"}}],"usage":{"prompt_tokens":true}}',
    ],
)
def test_reject_invalid_chat(wire: Wire, reply: bytes) -> None:
    wire.responses = [reply]
    with pytest.raises(ApiError):
        generate(CPP, "m", "text", think=False, num_ctx=4096, timeout=3)


def test_prompt_guard_and_allowlist_before_send(wire: Wire) -> None:
    with pytest.raises(PromptTooLargeError):
        generate(SWAP, "m", "x" * 3073, think=False, num_ctx=8192, timeout=3)
    with pytest.raises(ApiError):
        generate(SWAP, "other", "text", think=False, num_ctx=4096, timeout=3)
    assert not wire.requests


@pytest.mark.parametrize("reply", [b"", b"Models unloaded"])
def test_swap_unload_empty_post(wire: Wire, reply: bytes) -> None:
    wire.responses = [reply]
    unload(replace(SWAP, unload_path="/custom/unload"), None, timeout=2)
    assert wire.requests[0].startswith(b"POST /custom/unload HTTP/1.1")
    assert not wire.requests[0].partition(b"\r\n\r\n")[2]


def test_swap_named_unload(wire: Wire) -> None:
    wire.responses = [b""]
    model = "org/model.v1:8b"
    unload(replace(SWAP, models=(model,), unload_path="/custom/unload"), model, timeout=2)
    [request] = wire.requests
    assert request.splitlines()[0] == b"POST /api/models/unload/org%2Fmodel.v1%3A8b HTTP/1.1"
    assert not request.partition(b"\r\n\r\n")[2]


@pytest.mark.parametrize("status", [404, 405])
def test_swap_named_unload_never_falls_back(wire: Wire, status: int) -> None:
    wire.responses = [b""]
    wire.statuses = [status]
    with pytest.raises(ApiError, match=str(status)):
        unload(SWAP, "m", timeout=2)
    assert [r.splitlines()[0] for r in wire.requests] == [b"POST /api/models/unload/m HTTP/1.1"]


@pytest.mark.parametrize(
    "model", ["", ".", "..", "m/../x", "m/./x", "m//x", "m%2fx", "m\\x", "m?x", "m#x", "m\n", "m\x00", "m\x7f"]
)
def test_swap_rejects_unsafe_model_even_if_configured(wire: Wire, model: str) -> None:
    with pytest.raises(ApiError):
        unload(replace(SWAP, models=(model,)), model, timeout=2)
    assert not wire.requests


def test_ollama_unload(wire: Wire) -> None:
    wire.responses = [b'{"done":true,"done_reason":"unload"}']
    unload(OLLAMA, "m", timeout=2)
    assert wire.requests[0].startswith(b"POST /api/generate HTTP/1.1")
    assert json.loads(wire.requests[0].partition(b"\r\n\r\n")[2]) == {"model": "m", "keep_alive": 0, "stream": False}


@pytest.mark.parametrize(
    ("endpoint", "model"),
    [
        (CPP, "m"),
        (SWAP, "other"),
        (replace(SWAP, shared_with_production=True), "m"),
        (replace(SWAP, protected_models=("other",)), "m"),
        (OLLAMA, "other"),
        (replace(SWAP, unload_path="//other"), None),
        (replace(SWAP, protected_models=("other",)), None),
        (replace(OLLAMA, shared_with_production=True), "m"),
    ],
)
def test_unsafe_unload_never_connects(wire: Wire, endpoint: Endpoint, model: str | None) -> None:
    with pytest.raises(ApiError):
        unload(endpoint, model, timeout=2)
    assert not wire.requests


@pytest.mark.parametrize("status", [200, 302])
def test_response_bound_and_redirect_refusal(wire: Wire, status: int) -> None:
    wire.statuses = [status] * 3
    wire.responses = [b"x" * (MAX_BYTES + 1)] * 3
    assert not probe(SWAP).reachable
    with pytest.raises(ApiError):
        generate(SWAP, "m", "text", think=False, num_ctx=4096, timeout=2)
    with pytest.raises(ApiError):
        unload(SWAP, None, timeout=2)
    assert len(wire.requests) == 3


def test_nonlocal_address_blocked_before_connect(wire: Wire) -> None:
    endpoint = replace(SWAP, url="http://203.0.113.1")
    assert probe(endpoint).error == "BlockedDestinationError"
    with pytest.raises(EndpointUnreachableError):
        generate(endpoint, "m", "text", think=False, num_ctx=4096, timeout=2)
    with pytest.raises(EndpointUnreachableError):
        unload(endpoint, None, timeout=2)
    assert not wire.requests


def test_unload_retries_only_method_refusal_with_get(wire: Wire) -> None:
    wire.statuses = [405, 204]
    wire.responses = [b"", b""]
    unload(SWAP, None, timeout=2)
    assert [r.splitlines()[0] for r in wire.requests] == [b"POST /unload HTTP/1.1", b"GET /unload HTTP/1.1"]


@pytest.mark.parametrize("value", [None, True, 0, -1, "4096"])
def test_explicit_invalid_context_refused(wire: Wire, value: object) -> None:
    wire.responses = [b"OK", json.dumps({"data": [{"id": "m", "context_length": value}]}).encode()]
    assert not probe(CPP).reachable


@pytest.mark.parametrize("think", [True, False])
def test_explicit_thinking_overrides_configured_keys_only(wire: Wire, think: bool) -> None:
    wire.responses = [b'{"choices":[{"message":{"content":"answer"}}]}']
    endpoint = replace(CPP, chat_template_kwargs=(("thinking", not think),), reasoning_effort="none")
    generate(endpoint, "m", "text", think=think, num_ctx=4096, timeout=3)
    body = json.loads(wire.requests[0].partition(b"\r\n\r\n")[2])
    assert body["chat_template_kwargs"] == {"thinking": think}
    assert body.get("reasoning_effort") == (None if think else "none")


@pytest.mark.parametrize("endpoint", [CPP, SWAP])
def test_chat_requires_exact_context_evidence(wire: Wire, endpoint: Endpoint) -> None:
    unpinned = replace(endpoint, loaded_num_ctx=(("other", 4096),))
    with pytest.raises(ApiError, match=r"context_length.*loaded_num_ctx\[m\]"):
        generate(unpinned, "m", "text", think=False, num_ctx=4096, timeout=3)
    with pytest.raises(ApiError, match="invalid context_length"):
        generate(endpoint, "m", "text", think=False, num_ctx=4096, live_ctx=0, timeout=3)
    with pytest.raises(ApiError, match="num_ctx_max"):
        generate(replace(endpoint, num_ctx_max=2048), "m", "text", think=False, num_ctx=4096, timeout=3)
    with pytest.raises(PromptTooLargeError):
        generate(endpoint, "m", "text", think=False, num_ctx=4096, live_ctx=1024, timeout=3)
    assert not wire.requests
