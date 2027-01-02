# SPDX-License-Identifier: Apache-2.0
"""Approval transport and admission fail closed."""

import io
import struct

import pytest

from safo.approvalbroker.transport import FrameError, read_frame


@pytest.mark.parametrize(
    ("data", "code"),
    [
        (b"", "bad_frame"),
        (b"\0\0\0\0", "bad_frame"),
        (struct.pack(">I", 262145), "too_large"),
        (b"\0\0\0\2x", "bad_frame"),
    ],
)
def test_bad_frames(data: bytes, code: str) -> None:
    with pytest.raises(FrameError, match=code):
        read_frame(io.BytesIO(data).read, clock=lambda: 0.0)


def test_whole_frame_deadline() -> None:
    times = iter([0.0, 0.0, 5.0])
    with pytest.raises(FrameError, match="bad_frame"):
        read_frame(io.BytesIO(b"\0\0\0\1x").read, clock=lambda: next(times))


def test_admission_limits_and_window() -> None:
    from safo.approvalbroker.server import AdmissionControl

    now = [0.0]
    gate = AdmissionControl(clock=lambda: now[0])
    initial = [gate.acquire("clients", 1) for _ in range(8)]
    assert all(initial)
    assert not gate.acquire("clients", 1)
    for uid in range(2, 5):
        for _ in range(8):
            assert gate.acquire("clients", uid)
    assert not gate.acquire("clients", 5)
    for _ in range(4):
        assert gate.acquire("approver", 1)
    assert not gate.acquire("approver", 1)
    for reservation in initial:
        assert reservation is not None
        reservation.release()
    first = gate.acquire("clients", 1)
    assert first
    assert gate.acquire("clients", 1)
    first.release()
    assert not gate.acquire("clients", 1)
    now[0] = 60.0
    assert gate.acquire("clients", 1)


def test_socket_deadline_uses_remaining_time() -> None:
    from safo.approvalbroker.transport import read_socket_frame

    now = [0.0]

    class Drip:
        def settimeout(self, value: float) -> None:
            assert value <= 5.0 - now[0]

        def recv(self, count: int) -> bytes:
            now[0] += 1.0
            return b"\0" if now[0] < 4 else b"\1"

    with pytest.raises(FrameError, match="bad_frame"):
        read_socket_frame(Drip(), clock=lambda: now[0])


def test_activation_rejects_wrong_pid_and_clears_environment() -> None:
    from safo.approvalbroker.transport import ListenError, adopt_listeners

    env = {"LISTEN_PID": "2", "LISTEN_FDS": "2", "LISTEN_FDNAMES": "clients:approver"}
    with pytest.raises(ListenError, match="pid"):
        adopt_listeners(env, 1)
    assert not env


def test_reply_mapping_and_marker() -> None:
    import json
    import socket

    from safo.approvalbroker.server import Server
    from test_approvalbroker_canonical import valid_request

    try:
        left, right = socket.socketpair()
    except OSError:
        pytest.skip("local sockets unavailable")
    marker = "UNIQUE_MARKER_996"
    request = valid_request()
    request["system"] = marker
    body = json.dumps(request, sort_keys=True, separators=(",", ":")).encode()
    try:
        right.sendall(struct.pack(">I", len(body)) + body)
    except OSError:
        left.close()
        right.close()
        pytest.skip("local socket traffic unavailable")
    log = io.StringIO()
    Server({}, log=log).handle_connection(left, "clients", 1)
    reply = right.recv(4096)
    right.close()
    assert json.loads(reply) == {"status": "refused", "code": "not-implemented"}
    assert marker not in log.getvalue() and marker.encode() not in reply


@pytest.mark.parametrize(
    ("body", "code"), [(b"{", "bad_json"), (b"{}", "schema"), (struct.pack(">I", 262145), "too_large")]
)
def test_refusal_mapping(body: bytes, code: str) -> None:
    import json

    from safo.approvalbroker.server import Server

    class Connection:
        def __init__(self) -> None:
            self.input = io.BytesIO(body if code == "too_large" else struct.pack(">I", len(body)) + body)
            self.output = b""

        def settimeout(self, value: float) -> None:
            pass

        def recv(self, size: int) -> bytes:
            return self.input.read(size)

        def send(self, data: memoryview) -> int:
            self.output += bytes(data)
            return len(data)

        def close(self) -> None:
            pass

    conn = Connection()
    Server({}, log=io.StringIO()).handle_connection(conn, "clients", 1)  # type: ignore[arg-type]
    assert json.loads(conn.output) == {"status": "refused", "code": code}


def test_internal_error_does_not_leak(monkeypatch: pytest.MonkeyPatch) -> None:
    import json

    import safo.approvalbroker.server as server

    class Connection:
        output = b""

        def settimeout(self, value: float) -> None:
            pass

        def send(self, data: memoryview) -> int:
            self.output += bytes(data)
            return len(data)

        def close(self) -> None:
            pass

    def broken(conn: object) -> bytes:
        raise RuntimeError("UNIQUE_MARKER_996")

    monkeypatch.setattr(server, "read_socket_frame", broken)
    log = io.StringIO()
    conn = Connection()
    server.Server({}, log=log).handle_connection(conn, "clients", 1)  # type: ignore[arg-type]
    assert json.loads(conn.output) == {"status": "error", "code": "internal"}
    assert "RuntimeError" in log.getvalue()
    assert "UNIQUE_MARKER_996" not in log.getvalue()


@pytest.mark.parametrize("names", ["clients", "clients:clients", "clients:approver:extra"])
def test_activation_rejects_names(names: str) -> None:
    from safo.approvalbroker.transport import ListenError, adopt_listeners

    env = {"LISTEN_PID": "1", "LISTEN_FDS": "2", "LISTEN_FDNAMES": names}
    with pytest.raises(ListenError, match="names"):
        adopt_listeners(env, 1)
    assert not env


@pytest.mark.parametrize("fault", ["type", "not_listening"])
def test_activation_rejects_invalid_socket(monkeypatch: pytest.MonkeyPatch, fault: str) -> None:
    import socket

    from safo.approvalbroker.transport import ListenError, adopt_listeners

    class FakeSocket:
        family = socket.AF_UNIX
        type = socket.SOCK_DGRAM if fault == "type" else socket.SOCK_STREAM

        def getsockopt(self, level: int, option: int) -> int:
            return 0

        def detach(self) -> int:
            return 3

    monkeypatch.setattr(socket, "socket", lambda *, fileno: FakeSocket())
    env = {"LISTEN_PID": "1", "LISTEN_FDS": "2", "LISTEN_FDNAMES": "clients:approver"}
    with pytest.raises(ListenError, match="socket"):
        adopt_listeners(env, 1)
    assert not env


def test_valid_and_unknown_key_marker_without_socket() -> None:
    import json

    from safo.approvalbroker.server import Server
    from test_approvalbroker_canonical import valid_request

    class Connection:
        def __init__(self, body: bytes) -> None:
            self.input = io.BytesIO(struct.pack(">I", len(body)) + body)
            self.output = b""

        def settimeout(self, value: float) -> None:
            pass

        def recv(self, size: int) -> bytes:
            return self.input.read(size)

        def send(self, data: memoryview) -> int:
            self.output += bytes(data)
            return len(data)

        def close(self) -> None:
            pass

    marker = "UNIQUE_MARKER_996"
    for unknown in (False, True):
        request = valid_request()
        request["system"] = marker
        if unknown:
            request["unknown"] = marker
        body = json.dumps(request, sort_keys=True, separators=(",", ":")).encode()
        conn = Connection(body)
        log = io.StringIO()
        Server({}, log=log).handle_connection(conn, "clients", 1)  # type: ignore[arg-type]
        assert json.loads(conn.output) == {"status": "refused", "code": "schema" if unknown else "not-implemented"}
        assert marker not in log.getvalue() and marker.encode() not in conn.output


def test_activation_units() -> None:
    from pathlib import Path

    root = Path(__file__).resolve().parents[1] / "packaging/systemd"
    clients = (root / "safo-approval-broker-clients.socket").read_text().splitlines()
    approver = (root / "safo-approval-broker-approver.socket").read_text().splitlines()
    service = (root / "safo-approval-broker.service").read_text().splitlines()
    for lines, required in (
        (
            clients,
            (
                "ListenStream=/run/safo-approval-broker.sock",
                "FileDescriptorName=clients",
                "SocketUser=root",
                "SocketGroup=safo-approval-clients",
                "SocketMode=0660",
                "Backlog=16",
            ),
        ),
        (
            approver,
            (
                "ListenStream=/run/safo-approval-broker-approver.sock",
                "FileDescriptorName=approver",
                "SocketUser=safo-approver",
                "SocketMode=0600",
                "Backlog=4",
            ),
        ),
    ):
        for line in (*required, "Accept=no", "Service=safo-approval-broker.service"):
            assert lines.count(line) == 1
    for line in (
        "Type=simple",
        "User=safo-approval-broker",
        "Group=safo-approval-broker",
        "Sockets=safo-approval-broker-clients.socket safo-approval-broker-approver.socket",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "ProtectControlGroups=yes",
        "RestrictAddressFamilies=AF_UNIX",
        "RestrictNamespaces=yes",
        "LockPersonality=yes",
        "MemoryDenyWriteExecute=yes",
        "SystemCallArchitectures=native",
        "CapabilityBoundingSet=",
        "AmbientCapabilities=",
        "UMask=0077",
        "StateDirectory=safo-approval-broker",
        "StateDirectoryMode=0700",
        "TimeoutStopSec=10",
        "Restart=on-failure",
        "ExecStart=/usr/bin/python3 -m safo.approvalbroker",
    ):
        assert service.count(line) == 1
    assert any(line.startswith("StartLimitIntervalSec=") for line in service)
    assert any(line.startswith("StartLimitBurst=") for line in service)
    assert not any(
        line.startswith(("Environment=", "EnvironmentFile=", "ReadWritePaths=", "BindPaths=")) for line in service
    )
    assert not any(
        line.startswith(("CapabilityBoundingSet=", "AmbientCapabilities=")) and not line.endswith("=")
        for line in service
    )


def test_module_requires_activation() -> None:
    import os
    import subprocess
    import sys

    env = {key: value for key, value in os.environ.items() if not key.startswith("LISTEN_")}
    try:
        result = subprocess.run(
            [sys.executable, "-m", "safo.approvalbroker"],
            env=env,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except PermissionError:
        pytest.skip("subprocess is unavailable")
    assert result.returncode == 2
    assert result.stdout == ""
    assert result.stderr == "socket activation required\n"


def test_broker_never_creates_listeners_or_installs_units() -> None:
    import ast
    from pathlib import Path

    for path in (Path(__file__).resolve().parents[1] / "src/safo/approvalbroker").glob("*.py"):
        source = path.read_text()
        assert "/etc/systemd" not in source
        tree = ast.parse(source)
        assert not any(
            isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in {"bind", "listen"}
            for node in ast.walk(tree)
        )


@pytest.mark.parametrize(("lane", "failures"), [("clients", 100), ("approver", 1)])
def test_worker_start_failure_recovers(monkeypatch: pytest.MonkeyPatch, lane: str, failures: int) -> None:
    import json
    import selectors
    import threading
    from types import SimpleNamespace

    import safo.approvalbroker.server as server

    class Connection:
        def __init__(self) -> None:
            self.output = b""
            self.closed = False
            self.timeout = 0.0

        def settimeout(self, value: float) -> None:
            self.timeout = value

        def send(self, data: memoryview) -> int:
            self.output += bytes(data)
            return len(data)

        def close(self) -> None:
            self.closed = True

    connections = [Connection() for _ in range(failures + 1)]

    class Listener:
        def setblocking(self, value: bool) -> None:
            pass

        def accept(self) -> tuple[Connection, None]:
            return connections.pop(0), None

    listener = Listener()
    accepted = list(connections)
    log = io.StringIO()
    broker = server.Server({lane: listener}, log=log)  # type: ignore[dict-item]

    class Selector:
        def __enter__(self) -> "Selector":
            return self

        def __exit__(self, *args: object) -> None:
            pass

        def register(self, *args: object) -> None:
            pass

        def select(self, timeout: float) -> list[tuple[object, int]]:
            if connections:
                return [(SimpleNamespace(fileobj=listener, data=lane), 1)]
            broker.stopping.wait(1)
            return []

    original_start = threading.Thread.start
    attempts = 0

    def start(thread: threading.Thread) -> None:
        nonlocal attempts
        attempts += 1
        if attempts <= failures:
            raise RuntimeError("UNIQUE_MARKER_996")
        original_start(thread)

    def handle(conn: object, current_lane: str, uid: int) -> None:
        assert current_lane == lane and uid == 42 + failures
        conn.close()  # type: ignore[attr-defined]
        broker.stop()

    monkeypatch.setattr(selectors, "DefaultSelector", Selector)
    monkeypatch.setattr(server, "peer_credentials", lambda conn: (0, accepted.index(conn) + 42, 0))
    monkeypatch.setattr(threading.Thread, "start", start)
    monkeypatch.setattr(broker, "handle_connection", handle)
    broker.serve()
    assert attempts == failures + 1
    for conn in accepted[:-1]:
        assert conn.closed and conn.timeout > 0
        assert json.loads(conn.output) == {"status": "refused", "code": "busy"}
    assert accepted[-1].closed
    assert broker.admission.clients == broker.admission.approvers == 0
    assert broker.admission.uids == {} and not broker.workers
    assert sum(map(len, broker.admission.hits.values())) == (failures + 1 if lane == "clients" else 0)
    assert log.getvalue().splitlines() == ["worker-start RuntimeError"] * failures


def test_reservation_double_release() -> None:
    from safo.approvalbroker.server import AdmissionControl

    gate = AdmissionControl()
    reservation = gate.acquire("clients", 7)
    assert reservation
    reservation.release()
    reservation.release()
    assert gate.clients == 0 and gate.uids == {}


def test_reservation_random_interleavings() -> None:
    import random

    from safo.approvalbroker.server import AdmissionControl, Reservation

    rng = random.Random(996)  # noqa: S311 -- deterministic test data
    gate = AdmissionControl(clock=lambda: 0.0)
    reservations: list[Reservation] = []
    for step in range(1000):
        if not reservations or rng.randrange(2):
            reservation = gate.acquire(rng.choice(["clients", "approver"]), step)
            if reservation:
                reservations.append(reservation)
        else:
            rng.choice(reservations).release()
        assert gate.clients >= 0 and gate.approvers >= 0
        assert all(count > 0 for count in gate.uids.values())
    for reservation in reservations:
        reservation.release()
    assert gate.clients == gate.approvers == 0 and gate.uids == {}


@pytest.mark.parametrize("lane", ["clients", "approver"])
@pytest.mark.parametrize("finished", [True, False])
def test_start_raises_after_launch(monkeypatch: pytest.MonkeyPatch, lane: str, finished: bool) -> None:
    import selectors
    import threading
    from types import SimpleNamespace

    import safo.approvalbroker.server as server

    class Connection:
        def __init__(self) -> None:
            self.closed = False
            self.output = b""

        def settimeout(self, value: float) -> None:
            pass

        def send(self, data: memoryview) -> int:
            self.output += bytes(data)
            return len(data)

        def close(self) -> None:
            self.closed = True

    connections = [Connection(), Connection()]
    first_conn = connections[0]
    entered = threading.Event()
    unblock = threading.Event()
    first_done = threading.Event()
    log = io.StringIO()
    listener = object()
    broker = server.Server({lane: listener}, log=log)  # type: ignore[dict-item]

    class Listener:
        def setblocking(self, value: bool) -> None:
            pass

        def accept(self) -> tuple[Connection, None]:
            return connections.pop(0), None

    listener = Listener()
    broker.listeners = {lane: listener}  # type: ignore[dict-item]

    class Selector:
        def __enter__(self) -> "Selector":
            return self

        def __exit__(self, *args: object) -> None:
            pass

        def register(self, *args: object) -> None:
            pass

        def select(self, timeout: float) -> list[tuple[object, int]]:
            if len(connections) == 1 and not finished:
                assert launched[0] in broker.workers
                assert not first_conn.closed and first_conn.output == b""
                gate = broker.admission
                assert gate.clients == (1 if lane == "clients" else 0)
                assert gate.approvers == (1 if lane == "approver" else 0)
                assert gate.uids == ({42: 1} if lane == "clients" else {})
                held = []
                if lane == "clients":
                    for _ in range(server.PER_UID_LIMIT - 1):
                        held.append(gate.acquire(lane, 42))
                    assert gate.acquire(lane, 42) is None
                    for uid in range(100, 103):
                        for _ in range(server.PER_UID_LIMIT):
                            held.append(gate.acquire(lane, uid))
                    assert gate.clients == server.CLIENT_LIMIT
                    assert gate.acquire(lane, 999) is None
                else:
                    for _ in range(server.APPROVER_LIMIT - 1):
                        held.append(gate.acquire(lane, 42))
                    assert gate.approvers == server.APPROVER_LIMIT
                    assert gate.acquire(lane, 42) is None
                assert all(held)
                for reservation in held:
                    assert reservation is not None
                    reservation.release()
                broker.stop()

                def release_later() -> None:
                    threading.Event().wait(0.05)
                    unblock.set()

                releaser = threading.Thread(target=release_later)
                original_start(releaser)
                return []
            if connections:
                return [(SimpleNamespace(fileobj=listener, data=lane), 1)]
            broker.stop()
            return []

    original_start = threading.Thread.start
    attempts = 0
    launched: list[threading.Thread] = []

    def start(thread: threading.Thread) -> None:
        nonlocal attempts
        attempts += 1
        launched.append(thread)
        original_start(thread)
        if attempts == 1:
            assert entered.wait(2)
            if finished:
                unblock.set()
                thread.join(2)
                assert not thread.is_alive()
            raise RuntimeError("private detail")
        unblock.set()
        thread.join(2)
        assert not thread.is_alive()

    def handle(conn: object, current_lane: str, uid: int) -> None:
        if not entered.is_set():
            entered.set()
            assert unblock.wait(2)
            first_done.set()

    monkeypatch.setattr(selectors, "DefaultSelector", Selector)
    monkeypatch.setattr(server, "peer_credentials", lambda conn: (0, 42, 0))
    monkeypatch.setattr(threading.Thread, "start", start)
    monkeypatch.setattr(broker, "handle_connection", handle)
    broker.serve()
    assert first_done.is_set()
    for thread in launched:
        thread.join(2)
        assert not thread.is_alive()
    assert attempts == (2 if finished else 1)
    assert broker.admission.clients == broker.admission.approvers == 0
    assert broker.admission.uids == {}
    assert log.getvalue() == "worker-start-error-after-launch RuntimeError\n"


@pytest.mark.parametrize("lane", ["clients", "approver"])
def test_accounting_guard_logs_class_only(lane: str) -> None:
    from safo.approvalbroker.server import Server

    log = io.StringIO()
    broker = Server({}, log=log)
    reservation = broker.admission.acquire(lane, 42)
    assert reservation is not None
    if lane == "approver":
        broker.admission.approvers = 0
    else:
        broker.admission.clients = 0
    broker._release(reservation)
    assert broker.admission.clients == broker.admission.approvers == 0
    assert log.getvalue() == "admission AdmissionError\n"


def test_busy_reply_is_complete_on_short_writes(monkeypatch: pytest.MonkeyPatch) -> None:
    import selectors
    from types import SimpleNamespace

    import safo.approvalbroker.server as server

    class Connection:
        output = b""
        closed = False

        def setblocking(self, value: bool) -> None:
            pass

        def settimeout(self, value: float) -> None:
            assert 0 < value <= 0.2

        def send(self, data: bytes | memoryview) -> int:
            self.output += bytes(data[:1])
            return 1

        def close(self) -> None:
            self.closed = True

    conn = Connection()

    class Listener:
        def setblocking(self, value: bool) -> None:
            pass

        def accept(self) -> tuple[Connection, None]:
            return conn, None

    listener = Listener()
    broker = server.Server({"approver": listener}, log=io.StringIO())  # type: ignore[dict-item]
    for _ in range(server.APPROVER_LIMIT):
        assert broker.admission.acquire("approver", 1)

    class Selector:
        def __enter__(self) -> "Selector":
            return self

        def __exit__(self, *args: object) -> None:
            pass

        def register(self, *args: object) -> None:
            pass

        def select(self, timeout: float) -> list[tuple[object, int]]:
            if conn.closed:
                broker.stop()
                return []
            return [(SimpleNamespace(fileobj=listener, data="approver"), 1)]

    monkeypatch.setattr(selectors, "DefaultSelector", Selector)
    monkeypatch.setattr(server, "peer_credentials", lambda conn: (0, 1, 0))
    broker.serve()
    assert conn.output == b'{"code":"busy","status":"refused"}\n'
    assert conn.closed


def test_lease_broker_custody(monkeypatch: pytest.MonkeyPatch) -> None:
    import os
    import pwd
    import stat
    from pathlib import Path
    from types import SimpleNamespace

    from safo.approvalbroker import leases

    service_uid = 500
    monkeypatch.setattr(os, "geteuid", lambda: service_uid)
    monkeypatch.setattr(pwd, "getpwnam", lambda name: SimpleNamespace(pw_uid=service_uid))
    root = leases._BROKER_DIRECTORY
    owner, mode = service_uid, 0o700

    def metadata(path: Path) -> SimpleNamespace:
        assert path == root or path in root.parents
        uid, perms = (owner, mode) if path == root else (0, 0o755)
        return SimpleNamespace(st_uid=uid, st_mode=stat.S_IFDIR | perms)

    monkeypatch.setattr(Path, "lstat", metadata)
    with pytest.raises(leases.LeaseError, match="separate broker UID"):
        leases.broker_store(service_uid)
    assert leases.broker_store(1001).directory == root / "1001"
    assert leases.broker_store(1002).directory == root / "1002"
    owner = 1001
    with pytest.raises(leases.LeaseError, match="private broker storage"):
        leases.broker_store(1001)
    owner, mode = service_uid, 0o750
    with pytest.raises(leases.LeaseError, match="private broker storage"):
        leases.broker_store(1001)


@pytest.mark.parametrize(
    ("route", "with_lease", "code"),
    [
        ("kimi-api-overflow", False, "lease-denied"),
        ("subq-api-overflow", False, "lease-denied"),
        ("openrouter-api-overflow", False, "lease-denied"),
        ("branch-push", False, "lease-denied"),
        ("merge", True, "lease-denied"),
        ("guard-edit", True, "lease-denied"),
        ("merge", False, "not-implemented"),
        ("guard-edit", False, "not-implemented"),
    ],
)
def test_action_requires_matching_approval(
    route: str, with_lease: bool, code: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exercise raw frames so client-side checks cannot mask a missing server gate."""
    import json
    from unittest.mock import Mock

    from safo.approvalbroker import client, server

    store = Mock()
    monkeypatch.setattr(server, "broker_store", store)
    request = json.loads(client.build_request(model="m", route=route, client="c", prompt="task", issue="acme/demo#12"))
    if with_lease:
        request["lease"] = {"lease_id": "a" * 32, "cost_usd": "0", "nonce": "b" * 32}
    body = json.dumps(request, sort_keys=True, separators=(",", ":")).encode()
    response = io.BytesIO()
    conn = Mock()
    conn.recv.side_effect = io.BytesIO(struct.pack(">I", len(body)) + body).read
    conn.send.side_effect = response.write
    server.Server({}, log=io.StringIO()).handle_connection(conn, "clients", 1)
    assert json.loads(response.getvalue()) == {"status": "refused", "code": code}
    store.assert_not_called()
