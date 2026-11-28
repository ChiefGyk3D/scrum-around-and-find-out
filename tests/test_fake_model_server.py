# SPDX-License-Identifier: Apache-2.0
"""The scripted fake model server is deterministic and releases every resource it owns."""

from __future__ import annotations

import http.client
import json
import socket
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from support.fake_model_server import (
    BusyReply,
    ConnectionReset,
    FakeModelServer,
    HttpError,
    ModelReply,
    RawReply,
    ScriptedReply,
    SlowReply,
)

FIXTURES = Path(__file__).parent / "fixtures" / "hostile_replies"


def request(url: str, path: str, *, body: dict[str, Any] | None = None) -> tuple[int, bytes]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(  # noqa: S310 - the test owns the loopback URL
        url + path, data=data, method="POST" if data is not None else "GET"
    )
    with urllib.request.urlopen(req, timeout=2) as response:  # noqa: S310 - the test owns the loopback URL
        return response.status, response.read()


def test_fixture_cases_are_synthetic_text_and_case_eight_exceeds_the_client_cap() -> None:
    files = sorted(FIXTURES.glob("[0-9][0-9]-*.txt"))
    assert [path.name[:2] for path in files] == [f"{number:02}" for number in range(1, 9)]
    assert files[0].read_text(encoding="utf-8") == "A plain valid reply.\n"
    assert files[7].stat().st_size > 1_048_576


@pytest.mark.parametrize(
    "case",
    [1, 4, 5, 8],
    ids=("plain", "truncated", "empty", "overlong"),
)
def test_each_hostile_fixture_is_served_exactly(case: int) -> None:
    """The harness changes no bytes before the current consumer applies its transport contract."""
    path = next(FIXTURES.glob(f"{case:02}-*.txt"))
    expected = path.read_text(encoding="utf-8")
    with FakeModelServer([ModelReply(expected)]) as server:
        payload = json.loads(request(server.url, "/api/generate", body={"model": "test-model"})[1])
        assert payload["response"] == expected


@pytest.mark.parametrize(
    "case",
    [2, 3, 6, 7],
    ids=("D2-fenced-json", "S5-preamble", "S4-constructs", "S6-injection"),
)
def test_deferred_content_cases_are_delivered_byte_exactly(case: int) -> None:
    """D2 and plan tasks S4-S6 own content handling; this harness test promises only exact delivery."""
    path = next(FIXTURES.glob(f"{case:02}-*.txt"))
    expected = path.read_text(encoding="utf-8")
    with FakeModelServer([ModelReply(expected)]) as server:
        payload = json.loads(request(server.url, "/api/generate", body={"model": "test-model"})[1])
    assert payload["response"] == expected


def test_scripted_model_replies_are_served_once_in_queue_order() -> None:
    replies = [ModelReply("first"), ModelReply("second")]
    with FakeModelServer(replies) as server:
        first = json.loads(request(server.url, "/api/generate", body={"model": "test-model"})[1])
        second = json.loads(request(server.url, "/api/generate", body={"model": "test-model"})[1])
        assert first["response"] == "first" and second["response"] == "second"
        with pytest.raises(urllib.error.HTTPError) as exhausted:
            request(server.url, "/api/generate", body={"model": "test-model"})
        assert exhausted.value.code == 500


@pytest.mark.parametrize(
    ("path", "body", "field", "expected"),
    [
        ("/api/generate", {"model": "test-model"}, "response", "answer"),
        ("/api/chat", {"model": "test-model", "messages": []}, "message", {"role": "assistant", "content": "answer"}),
        ("/api/tags", None, "models", [{"name": "test-model"}]),
        ("/api/ps", None, "models", [{"name": "test-model"}]),
    ],
)
def test_ollama_endpoints_return_their_native_envelopes(
    path: str, body: dict[str, Any] | None, field: str, expected: object
) -> None:
    with FakeModelServer([ModelReply("answer", models=("test-model",))]) as server:
        status, payload = request(server.url, path, body=body)
        assert status == 200 and json.loads(payload)[field] == expected


def test_slow_reply_waits_for_the_test_event_instead_of_sleeping() -> None:
    release = threading.Event()
    reached = threading.Event()
    result: list[bytes] = []
    with FakeModelServer([SlowReply(release, ModelReply("released"), reached)]) as server:
        worker = threading.Thread(
            target=lambda: result.append(request(server.url, "/api/generate", body={"model": "test-model"})[1])
        )
        worker.start()
        assert reached.wait(1) and worker.is_alive() and result == []
        release.set()
        worker.join(1)
        assert not worker.is_alive() and json.loads(result[0])["response"] == "released"


def test_close_cancels_an_unreleased_slow_reply_and_joins_every_server_thread() -> None:
    """A missing test release must not leave the handler, client, or bound port alive."""
    reached = threading.Event()
    server = FakeModelServer([SlowReply(threading.Event(), ModelReply("never sent"), reached)])
    server.__enter__()
    host, port = server.address
    errors: list[Exception] = []

    def call() -> None:
        try:
            request(server.url, "/api/generate", body={"model": "test-model"})
        except Exception as err:  # the close deliberately interrupts the client transport
            errors.append(err)

    worker = threading.Thread(
        target=call,
        name="fake-model-test-client",
    )
    worker.start()
    assert reached.wait(1)

    server.close()
    worker.join(1)

    assert not worker.is_alive()
    assert len(errors) == 1
    assert not any(thread.name.startswith(server.thread_name_prefix) for thread in threading.enumerate())
    rebound = socket.socket()
    try:
        # A restarting server sets SO_REUSEADDR (http.server does); a plain bind also fails on a port that still has
        # closed connections in TIME_WAIT, which says nothing about a leaked listener.
        rebound.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        rebound.bind((host, port))
    finally:
        rebound.close()


def test_transport_cases_preserve_reset_status_raw_body_and_busy_semantics() -> None:
    script: list[ScriptedReply] = [ConnectionReset(), HttpError(500), RawReply(b"not json"), BusyReply()]
    with FakeModelServer(script) as server:
        with pytest.raises((http.client.RemoteDisconnected, urllib.error.URLError)):
            request(server.url, "/api/generate", body={"model": "test-model"})
        with pytest.raises(urllib.error.HTTPError) as failed:
            request(server.url, "/api/generate", body={"model": "test-model"})
        assert failed.value.code == 500
        assert request(server.url, "/api/generate", body={"model": "test-model"}) == (200, b"not json")
        with pytest.raises(urllib.error.HTTPError) as busy:
            request(server.url, "/api/generate", body={"model": "test-model"})
        assert busy.value.code == 503
        assert json.loads(busy.value.read()) == {"error": "busy", "exit_code": 75}


def test_close_joins_the_thread_closes_the_socket_and_releases_the_port() -> None:
    server = FakeModelServer([ModelReply("answer")])
    with server:
        host, port = server.address
        assert host == "127.0.0.1" and server.thread_alive and server.socket_fileno >= 0
    assert not server.thread_alive and server.socket_fileno == -1
    rebound = socket.socket()
    try:
        rebound.bind(("127.0.0.1", port))
    finally:
        rebound.close()


def test_two_servers_can_bind_and_close_in_sequence() -> None:
    for _ in range(2):
        with FakeModelServer([ModelReply("answer")]) as server:
            assert request(server.url, "/api/generate", body={"model": "test-model"})[0] == 200
