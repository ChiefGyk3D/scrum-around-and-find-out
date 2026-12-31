# SPDX-License-Identifier: Apache-2.0
"""Unit and adversarial tests for the fail-closed #996 approval broker client."""

from __future__ import annotations

import datetime as dt
import io
import os
import socket
import struct
import threading
from pathlib import Path

import pytest

from safo.approvalbroker import canonical, client
from safo.approvalbroker.server import Server

FIXED_NOW = dt.datetime(2026, 12, 29, 12, 0, 0, tzinfo=dt.UTC)


def test_build_request_produces_canonical_v1_bytes() -> None:
    body = client.build_request(
        model="opus",
        route="model-dispatch",
        prompt="Run security check",
        client="claude-code",
        issue="ChiefGyk3D/scrum-around-and-find-out#1303",
        now=FIXED_NOW,
    )
    parsed = canonical.parse_request(body)
    assert parsed["version"] == 1
    assert parsed["model"] == "opus"
    assert parsed["route"] == "model-dispatch"
    assert parsed["attachments"] == []
    assert parsed["created"] == "2026-12-29T12:00:00Z"
    assert parsed["expires"] == "2026-12-29T12:05:00Z"


@pytest.mark.parametrize(
    ("field", "value", "expected_code"),
    [
        ("model", "BAD MODEL!", "schema"),
        ("route", "../etc/passwd", "schema"),
        ("client", "Bad Client", "schema"),
        ("prompt", "e\u0301", "unicode"),
        ("prompt", "hello\u202eworld", "unicode"),
        ("prompt", "zero\u200bwidth", "unicode"),
        ("prompt", "x" * (canonical.MAX_TEXT_BYTES + 1), "unicode"),
        ("ttl_seconds", 0, "schema"),
        ("ttl_seconds", 901, "schema"),
    ],
)
def test_build_request_rejects_hostile_inputs(field: str, value: object, expected_code: str) -> None:
    model = str(value) if field == "model" else "opus"
    route = str(value) if field == "route" else "model-dispatch"
    prompt = str(value) if field == "prompt" else "clean prompt"
    caller_client = str(value) if field == "client" else "claude-code"
    ttl = int(value) if field == "ttl_seconds" and isinstance(value, int) else client.DEFAULT_TTL_SECONDS
    with pytest.raises(canonical.Refusal) as exc_info:
        client.build_request(
            model=model,
            route=route,
            prompt=prompt,
            client=caller_client,
            now=FIXED_NOW,
            ttl_seconds=ttl,
        )
    assert exc_info.value.code == expected_code


def test_request_approval_absent_socket_fails_closed(tmp_path: Path) -> None:
    missing = tmp_path / "missing.sock"
    decision = client.request_approval(
        model="opus",
        route="model-dispatch",
        prompt="secret prompt text",
        client="claude-code",
        socket_path=missing,
        expected_uid=os.geteuid(),
        now=FIXED_NOW,
    )
    assert not decision.approved
    assert decision.status == "unavailable"
    assert decision.code == "unavailable"
    assert "secret prompt text" not in decision.diagnostic


def test_request_approval_refuses_non_socket_symlink_and_bad_paths(tmp_path: Path) -> None:
    regular = tmp_path / "not-a-socket"
    regular.write_text("hi")
    dec_reg = client.request_approval(
        model="opus",
        route="model-dispatch",
        prompt="check",
        client="claude-code",
        socket_path=regular,
        expected_uid=os.geteuid(),
        now=FIXED_NOW,
    )
    assert not dec_reg.approved and dec_reg.code == "socket-untrusted"

    link = tmp_path / "link.sock"
    link.symlink_to(regular)
    dec_link = client.request_approval(
        model="opus",
        route="model-dispatch",
        prompt="check",
        client="claude-code",
        socket_path=link,
        expected_uid=os.geteuid(),
        now=FIXED_NOW,
    )
    assert not dec_link.approved and dec_link.code == "socket-untrusted"

    dec_rel = client.request_approval(
        model="opus",
        route="model-dispatch",
        prompt="check",
        client="claude-code",
        socket_path="relative/path.sock",
        expected_uid=os.geteuid(),
        now=FIXED_NOW,
    )
    assert not dec_rel.approved and dec_rel.code == "socket-untrusted"

    dec_trav = client.request_approval(
        model="opus",
        route="model-dispatch",
        prompt="check",
        client="claude-code",
        socket_path="/run/../tmp/a.sock",
        expected_uid=os.geteuid(),
        now=FIXED_NOW,
    )
    assert not dec_trav.approved and dec_trav.code == "socket-untrusted"


def test_live_skeleton_server_roundtrip_fails_closed_not_implemented() -> None:
    try:
        server_sock, client_sock = socket.socketpair()
    except OSError:
        pytest.skip("local sockets unavailable")
    marker = "SENSITIVE_PROMPT_MARKER_1303"
    body = client.build_request(
        model="opus",
        route="model-dispatch",
        prompt=marker,
        client="claude-code",
        now=FIXED_NOW,
    )
    log = io.StringIO()
    srv = Server({}, log=log)
    thread = threading.Thread(target=srv.handle_connection, args=(server_sock, "clients", os.geteuid()))
    thread.start()
    try:
        decision = client.send_request_on_socket(client_sock, body, timeout=2.0)
    finally:
        client_sock.close()
        thread.join(2.0)
    assert not decision.approved
    assert decision.status == "refused"
    assert decision.code == "not-implemented"
    assert marker not in log.getvalue()
    assert marker not in decision.diagnostic


@pytest.mark.parametrize(
    ("raw_reply", "expected_approved", "expected_status", "expected_code"),
    [
        (b'{"code":"ok","status":"approved"}\n', True, "approved", "ok"),
        (b'{"code":"other","status":"approved"}\n', False, "approved", "other"),
        (b'{"code":"not-implemented","status":"refused"}\n', False, "refused", "not-implemented"),
        (b'{"code":"busy","status":"refused"}\n', False, "refused", "busy"),
        (b'{"code":"internal","status":"error"}\n', False, "error", "internal"),
        (b"", False, "unavailable", "bad-reply"),
        (b'{"code":"ok","status":"approved"}', False, "unavailable", "bad-reply"),
        (b'{"code":"ok","status":"approved"}\nextra\n', False, "unavailable", "bad-reply"),
        (b'{"code":"ok","status":"approved","extra":"x"}\n', False, "unavailable", "bad-reply"),
        (b'{"code":"ok","code":"ok","status":"approved"}\n', False, "unavailable", "bad-reply"),
        (b'{"code":"ok","status":"unknown"}\n', False, "unavailable", "bad-reply"),
        (b'{"code":"BAD CODE!","status":"approved"}\n', False, "unavailable", "bad-reply"),
        (b"{not json\n", False, "unavailable", "bad-reply"),
        (b"a" * (client.MAX_REPLY_BYTES + 10) + b"\n", False, "unavailable", "bad-reply"),
    ],
)
def test_reply_validation_matrix(
    raw_reply: bytes, expected_approved: bool, expected_status: str, expected_code: str
) -> None:
    body = client.build_request(
        model="opus",
        route="model-dispatch",
        prompt="check reply parsing",
        client="claude-code",
        now=FIXED_NOW,
    )

    class FakeSocket:
        def __init__(self, response: bytes) -> None:
            self._buf = io.BytesIO(response)
            self.sent = b""

        def settimeout(self, value: float | None) -> None:
            assert value is not None and value > 0

        def send(self, data: memoryview) -> int:
            self.sent += bytes(data)
            return len(data)

        def recv(self, size: int) -> bytes:
            return self._buf.read(size)

    sock = FakeSocket(raw_reply)
    decision = client.send_request_on_socket(sock, body, timeout=2.0)
    assert decision.approved is expected_approved
    assert decision.status == expected_status
    assert decision.code == expected_code
    assert sock.sent == struct.pack(">I", len(body)) + body


def test_send_request_on_socket_enforces_deadline() -> None:
    body = client.build_request(
        model="opus",
        route="model-dispatch",
        prompt="check timeout",
        client="claude-code",
        now=FIXED_NOW,
    )
    ticks = iter([0.0, 0.5, 6.0])

    class SlowSocket:
        def settimeout(self, value: float | None) -> None:
            pass

        def send(self, data: memoryview) -> int:
            return len(data)

        def recv(self, size: int) -> bytes:
            raise AssertionError("should not recv after deadline")

    decision = client.send_request_on_socket(
        SlowSocket(),
        body,
        timeout=2.0,
        clock=lambda: next(ticks),
    )
    assert not decision.approved
    assert decision.code == "timeout"


def test_send_request_on_socket_rejects_trailing_bytes_across_split_chunks() -> None:
    body = client.build_request(
        model="opus",
        route="model-dispatch",
        prompt="check split trailing bytes",
        client="claude-code",
        now=FIXED_NOW,
    )

    class SplitSocket:
        def __init__(self, chunks: list[bytes]) -> None:
            self._chunks = iter(chunks)

        def settimeout(self, value: float | None) -> None:
            assert value is not None and value > 0

        def send(self, data: memoryview) -> int:
            return len(data)

        def recv(self, size: int) -> bytes:
            return next(self._chunks, b"")

    sock = SplitSocket([b'{"code":"ok","status":"approved"}\n', b"extra-frame"])
    decision = client.send_request_on_socket(sock, body, timeout=2.0)
    assert not decision.approved
    assert decision.status == "unavailable"
    assert decision.code == "bad-reply"


def test_request_approval_separates_root_socket_owner_from_broker_service_peer_uid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import pwd
    from types import SimpleNamespace

    from safo.approvalbroker import transport

    sock_path = tmp_path / "broker.sock"
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        srv.bind(str(sock_path))
        srv.listen(4)
    except OSError:
        srv.close()
        pytest.skip("AF_UNIX bind unavailable")

    def serve_once() -> None:
        conn, _ = srv.accept()
        try:
            header = conn.recv(4)
            if len(header) == 4:
                length = struct.unpack(">I", header)[0]
                remaining = length
                while remaining > 0:
                    chunk = conn.recv(remaining)
                    if not chunk:
                        break
                    remaining -= len(chunk)
                conn.sendall(b'{"code":"ok","status":"approved"}\n')
        finally:
            conn.close()

    monkeypatch.setattr(client, "_verify_socket_path", lambda path, *, expected_uid=0: str(sock_path))

    # Production systemd unit: socket owned by root (expected_uid=0), broker daemon runs as safo-approval-broker (987).
    monkeypatch.setattr(
        pwd,
        "getpwnam",
        lambda name: (
            SimpleNamespace(pw_uid=987) if name == client.DEFAULT_PEER_USER else (_ for _ in ()).throw(KeyError(name))
        ),
    )
    monkeypatch.setattr(transport, "peer_credentials", lambda _sock: (1234, 987, 987))
    t = threading.Thread(target=serve_once)
    t.start()
    try:
        dec_ok = client.request_approval(
            model="opus",
            route="model-dispatch",
            prompt="check peer uid",
            client="claude-code",
            socket_path=sock_path,
            expected_uid=0,
            now=FIXED_NOW,
        )
    finally:
        t.join(2.0)
    assert dec_ok.approved is True and dec_ok.code == "ok"

    # Mismatched peer UID (e.g. UID 0 instead of broker service UID 987) is refused fail-closed.
    monkeypatch.setattr(transport, "peer_credentials", lambda _sock: (1234, 0, 0))
    t2 = threading.Thread(target=serve_once)
    t2.start()
    try:
        dec_bad = client.request_approval(
            model="opus",
            route="model-dispatch",
            prompt="check peer uid mismatch",
            client="claude-code",
            socket_path=sock_path,
            expected_uid=0,
            now=FIXED_NOW,
        )
    finally:
        t2.join(2.0)
    assert not dec_bad.approved and dec_bad.diagnostic == "peer-uid-mismatch"

    # Absent broker user fails closed with peer-uid-mismatch.
    def _missing_user(name: str) -> object:
        raise KeyError(name)

    monkeypatch.setattr(pwd, "getpwnam", _missing_user)
    t3 = threading.Thread(target=serve_once)
    t3.start()
    try:
        dec_missing = client.request_approval(
            model="opus",
            route="model-dispatch",
            prompt="check missing user",
            client="claude-code",
            socket_path=sock_path,
            expected_uid=0,
            now=FIXED_NOW,
        )
    finally:
        t3.join(2.0)
    assert not dec_missing.approved and dec_missing.diagnostic == "peer-uid-mismatch"

    # Explicit expected_peer_uid overrides username lookup.
    monkeypatch.setattr(transport, "peer_credentials", lambda _sock: (1234, 4242, 4242))
    t4 = threading.Thread(target=serve_once)
    t4.start()
    try:
        dec_explicit = client.request_approval(
            model="opus",
            route="model-dispatch",
            prompt="check explicit peer uid",
            client="claude-code",
            socket_path=sock_path,
            expected_uid=0,
            expected_peer_uid=4242,
            now=FIXED_NOW,
        )
    finally:
        t4.join(2.0)
        srv.close()
    assert dec_explicit.approved is True and dec_explicit.code == "ok"


def test_lease_receipt_requires_exact_request() -> None:
    import hashlib
    import json

    from safo.approvalbroker.leases import LeaseError

    request = {"action": "lease_list", "params": {}, "nonce": "a" * 32, "version": 1}
    body = canonical._encode(request).encode()
    reply = {"status": "approved", "code": "ok", "result": [], "request_sha256": hashlib.sha256(body).hexdigest()}
    raw = json.dumps(reply).encode() + b"\n"
    assert client._lease_result(raw, body, "lease_list", {}) == []
    fresh = canonical._encode({**request, "nonce": "b" * 32}).encode()
    with pytest.raises(LeaseError):
        client._lease_result(raw, fresh, "lease_list", {})
    with pytest.raises(LeaseError):
        client._lease_result(raw + raw, body, "lease_list", {})


def test_missing_lease_socket_denies_dispatch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from safo.approvalbroker.leases import LeaseError

    monkeypatch.setattr(client, "DEFAULT_SOCKET", str(tmp_path / "missing.sock"))
    with pytest.raises(LeaseError, match="privileged lease broker"):
        client.authorize_brokered_action("branch-push", "acme/demo#12", "0", lease_id="a" * 32)


def test_leased_action_requires_receipt_for_exact_request() -> None:
    import hashlib
    import json

    def build() -> bytes:
        return client.build_request(
            model="m",
            route="branch-push",
            client="c",
            prompt="task",
            issue="acme/demo#12",
            lease_id="a" * 32,
            cost_usd="0",
            now=FIXED_NOW,
        )

    body = build()
    fresh = build()
    assert body != fresh

    def submit(request: bytes, **extra: str) -> bool:
        reply = {"status": "approved", "code": "ok", **extra}
        raw = json.dumps(reply, separators=(",", ":"), sort_keys=True).encode() + b"\n"
        return client._parse_reply(raw, leased_body=request).approved

    digest = hashlib.sha256(body).hexdigest()
    assert submit(body, request_sha256=digest)
    assert not submit(body)
    assert not submit(fresh, request_sha256=digest)
