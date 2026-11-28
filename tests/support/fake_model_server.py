# SPDX-License-Identifier: Apache-2.0
"""Queue-scripted, Ollama-compatible loopback server for hostile model tests."""

from __future__ import annotations

import json
import socket
import threading
from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Self, TypeAlias, cast


@dataclass(frozen=True)
class ModelReply:
    """A successful model reply or model-listing reply."""

    text: str
    models: tuple[str, ...] = ()


@dataclass(frozen=True)
class SlowReply:
    """Block on a test-controlled event, without sleeping."""

    release: threading.Event
    reply: ModelReply
    reached: threading.Event = field(default_factory=threading.Event)


@dataclass(frozen=True)
class ConnectionReset:
    """Close the connection without an HTTP response."""


@dataclass(frozen=True)
class HttpError:
    """Return a JSON error with the given HTTP status."""

    status: int


@dataclass(frozen=True)
class RawReply:
    """Return exact bytes with HTTP 200, including malformed JSON."""

    body: bytes


@dataclass(frozen=True)
class BusyReply:
    """Return the HTTP representation of llm-local's exit-75 busy result."""


ScriptedReply: TypeAlias = ModelReply | SlowReply | ConnectionReset | HttpError | RawReply | BusyReply


class _LoopbackServer(ThreadingHTTPServer):
    daemon_threads = True


class FakeModelServer:
    """Serve one scripted response per request and own the complete server lifecycle."""

    def __init__(self, script: Iterable[ScriptedReply]) -> None:
        self._script = deque(script)
        self._script_lock = threading.Lock()
        self._server: _LoopbackServer | None = None
        self._thread: threading.Thread | None = None
        self.url = ""

    @property
    def address(self) -> tuple[str, int]:
        if self._server is None:
            raise RuntimeError("the fake model server is not running")
        host, port = cast(tuple[str, int], self._server.server_address)
        return str(host), int(port)

    @property
    def thread_alive(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    @property
    def socket_fileno(self) -> int:
        return -1 if self._server is None else self._server.socket.fileno()

    def _next(self) -> ScriptedReply:
        with self._script_lock:
            if not self._script:
                return HttpError(500)
            return self._script.popleft()

    def __enter__(self) -> Self:
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def _send(self, status: int, body: bytes, content_type: str = "application/json") -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _json(self, status: int, body: object) -> None:
                self._send(status, json.dumps(body).encode())

            def _serve(self) -> None:
                reply = fake._next()
                if isinstance(reply, SlowReply):
                    reply.reached.set()
                    reply.release.wait()
                    reply = reply.reply
                if isinstance(reply, ConnectionReset):
                    self.connection.shutdown(socket.SHUT_RDWR)
                    self.connection.close()
                elif isinstance(reply, HttpError):
                    self._json(reply.status, {"error": "scripted error"})
                elif isinstance(reply, RawReply):
                    self._send(200, reply.body, "application/octet-stream")
                elif isinstance(reply, BusyReply):
                    self._json(503, {"error": "busy", "exit_code": 75})
                else:
                    self._model(reply)

            def _model(self, reply: ModelReply) -> None:
                if self.path in ("/api/tags", "/api/ps"):
                    self._json(200, {"models": [{"name": name} for name in reply.models]})
                elif self.path == "/api/generate":
                    request = self._request_body()
                    self._json(
                        200,
                        {
                            "model": request.get("model", ""),
                            "response": reply.text,
                            "done": True,
                            "eval_count": 0,
                            "prompt_eval_count": 0,
                            "eval_duration": 0,
                        },
                    )
                elif self.path == "/api/chat":
                    request = self._request_body()
                    self._json(
                        200,
                        {
                            "model": request.get("model", ""),
                            "message": {"role": "assistant", "content": reply.text},
                            "done": True,
                        },
                    )
                else:
                    self._json(404, {"error": "unknown endpoint"})

            def _request_body(self) -> dict[str, Any]:
                length = int(self.headers.get("Content-Length", "0"))
                parsed = json.loads(self.rfile.read(length) or b"{}")
                return parsed if isinstance(parsed, dict) else {}

            def do_GET(self) -> None:
                self._serve()

            def do_POST(self) -> None:
                self._serve()

            def log_message(self, format: str, *args: Any) -> None:
                return

        self._server = _LoopbackServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.address[1]}"
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        self._thread.start()
        return self

    def close(self) -> None:
        if self._server is None:
            return
        server, thread = self._server, self._thread
        server.shutdown()
        server.server_close()
        if thread is not None:
            thread.join()
        self._server = None

    def __exit__(self, exc_type: object, exc_value: object, traceback: object) -> None:
        self.close()
