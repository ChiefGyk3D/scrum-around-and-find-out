# SPDX-License-Identifier: Apache-2.0
"""Bounded, socket-activated approval broker server."""

import hashlib
import json
import selectors
import signal
import socket
import sys
import threading
import time
from collections import deque
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import TextIO, cast

from safo import output
from safo.approvalbroker.canonical import Refusal, parse_client_request
from safo.approvalbroker.leases import (
    LeaseError,
    Record,
    broker_store,
    is_allowed_lease_scope,
)
from safo.approvalbroker.transport import (
    MAX_FRAME_BYTES,
    FrameError,
    ListenError,
    adopt_listeners,
    peer_credentials,
    read_socket_frame,
    write_reply,
)

CLIENT_LIMIT = 32
PER_UID_LIMIT = 8
REQUESTS_PER_MINUTE = 10
RATE_WINDOW_SECONDS = 60.0
APPROVER_LIMIT = 4
GRACE_SECONDS = 6.0
SELECT_SECONDS = 0.2


class AdmissionError(Exception):
    """Admission accounting is inconsistent."""


class Reservation:
    """One admission, released at most once under the admission lock."""

    def __init__(self, admission: "AdmissionControl", lane: str, uid: int) -> None:
        self.admission = admission
        self.lane = lane
        self.uid = uid
        self.released = False

    def release(self) -> None:
        gate = self.admission
        with gate.lock:
            if self.released:
                return
            if self.lane == "approver":
                if gate.approvers <= 0:
                    raise AdmissionError()
                gate.approvers -= 1
            else:
                count = gate.uids.get(self.uid, 0)
                if gate.clients <= 0 or count <= 0:
                    raise AdmissionError()
                gate.clients -= 1
                if count == 1:
                    del gate.uids[self.uid]
                else:
                    gate.uids[self.uid] = count - 1
            self.released = True


class AdmissionControl:
    """Atomically reserve independent connection budgets and client rate limits."""

    def __init__(self, *, clock: Callable[[], float] = time.monotonic) -> None:
        self.clock = clock
        self.lock = threading.Lock()
        self.clients = 0
        self.approvers = 0
        self.uids: dict[int, int] = {}
        self.hits: dict[int, deque[float]] = {}

    def acquire(self, lane: str, uid: int) -> Reservation | None:
        with self.lock:
            if lane == "approver":
                if self.approvers >= APPROVER_LIMIT:
                    return None
                self.approvers += 1
                return Reservation(self, lane, uid)
            now = self.clock()
            # Expire inactive peers as well, bounding retained rate state by recent traffic.
            for key in list(self.hits):
                hits = self.hits[key]
                while hits and now - hits[0] >= RATE_WINDOW_SECONDS:
                    hits.popleft()
                if not hits:
                    del self.hits[key]
            hits = self.hits.get(uid, deque())
            if (
                self.clients >= CLIENT_LIMIT
                or self.uids.get(uid, 0) >= PER_UID_LIMIT
                or len(hits) >= REQUESTS_PER_MINUTE
            ):
                return None
            hits.append(now)
            self.hits[uid] = hits
            self.clients += 1
            self.uids[uid] = self.uids.get(uid, 0) + 1
            return Reservation(self, lane, uid)


def _lease_reply(request: Record, body: bytes, uid: int) -> dict[str, object]:
    action, params = request["action"], request["params"]
    store = broker_store(uid)
    result: object
    if action == "lease_grant":
        result = store.import_grant(params["record"])
    elif action == "lease_list":
        result = store.list()
    elif action == "lease_revoke":
        result = store.revoke(params["lease_id"])
    elif action == "lease_verify":
        result = store.verify(**params)
    elif action == "lease_consume":
        result = store.consume_lease(**params)
    else:
        raise Refusal("schema")
    # Bind the response to this connection's fresh challenge and exact parameters.
    reply: dict[str, object] = {
        "status": "approved",
        "code": "ok",
        "request_sha256": hashlib.sha256(body).hexdigest(),
        "result": result,
    }
    if len(json.dumps(reply, separators=(",", ":"))) + 1 > MAX_FRAME_BYTES:
        raise Refusal("too_large")
    return reply


def _action_reply(request: Record, body: bytes, uid: int) -> dict[str, object]:
    """Authorize only the action and issue in this exact canonical request."""
    route = request["route"]
    lease = request.get("lease")
    if not is_allowed_lease_scope(route):
        if lease is not None:
            raise Refusal("lease-denied")
        # Single-use actions need a fresh hardware receipt. No verifier yet.
        raise Refusal("not-implemented")
    if lease is None:
        raise Refusal("lease-denied")
    now = datetime.now(UTC)
    if not datetime.fromisoformat(request["created"]) <= now < datetime.fromisoformat(request["expires"]):
        raise Refusal("lease-denied")
    # consume_lease verifies the signed grant and publishes the debit under one lock.
    broker_store(uid).consume_lease(lease["lease_id"], route, request["caller"]["issue"], lease["cost_usd"])
    return {"status": "approved", "code": "ok", "request_sha256": hashlib.sha256(body).hexdigest()}


class Server:
    """Serve one request per admitted connection."""

    def __init__(self, listeners: Mapping[str, socket.socket], *, log: TextIO = sys.stderr) -> None:
        self.listeners = listeners
        self.log = log
        self.admission = AdmissionControl()
        self.stopping = threading.Event()
        self.workers: set[threading.Thread] = set()
        self.lock = threading.Lock()

    def stop(self) -> None:
        self.stopping.set()

    def handle_connection(self, conn: socket.socket, lane: str, uid: int) -> None:
        started = time.monotonic()
        size = 0
        try:
            body = read_socket_frame(conn)
            size = len(body)
            request = parse_client_request(body) if lane == "clients" else {}
            if "action" in request:
                reply = _lease_reply(request, body, uid)
            elif request:
                reply = _action_reply(request, body, uid)
            else:
                reply = {"status": "refused", "code": "not-implemented"}
        except LeaseError:
            reply = {"status": "refused", "code": "lease-denied"}
        except (FrameError, Refusal) as exc:
            reply = {"status": "refused", "code": exc.code}
        except Exception as exc:
            output.write(self.log, f"error {type(exc).__name__}")
            reply = {"status": "error", "code": "internal"}
        try:
            write_reply(conn, reply)
            output.write(self.log, f"reply {uid} {size} {reply['code']} {int((time.monotonic() - started) * 1000)}")
        except OSError:
            pass
        finally:
            conn.close()

    def _worker(self, conn: socket.socket, lane: str, uid: int, reservation: Reservation) -> None:
        try:
            self.handle_connection(conn, lane, uid)
        finally:
            self._release(reservation)
            with self.lock:
                self.workers.discard(threading.current_thread())

    def _release(self, reservation: Reservation) -> None:
        try:
            reservation.release()
        except AdmissionError as exc:
            output.write(self.log, f"admission {type(exc).__name__}")

    def serve(self) -> None:
        with selectors.DefaultSelector() as selector:
            for lane, listener in self.listeners.items():
                listener.setblocking(False)
                selector.register(listener, selectors.EVENT_READ, lane)
            while not self.stopping.is_set():
                for key, _ in selector.select(SELECT_SECONDS):
                    if self.stopping.is_set():
                        break
                    try:
                        conn, _ = cast(socket.socket, key.fileobj).accept()
                    except OSError:
                        continue
                    try:
                        _, uid, _ = peer_credentials(conn)
                    except OSError:
                        conn.close()
                        continue
                    lane = str(key.data)
                    reservation = self.admission.acquire(lane, uid)
                    if reservation is None:
                        try:
                            write_reply(conn, {"status": "refused", "code": "busy"}, deadline_seconds=SELECT_SECONDS)
                        except (OSError, TimeoutError):
                            pass
                        finally:
                            conn.close()
                        continue
                    worker = None
                    try:
                        worker = threading.Thread(target=self._worker, args=(conn, lane, uid, reservation), daemon=True)
                        with self.lock:
                            self.workers.add(worker)
                        worker.start()
                    except Exception as exc:
                        with self.lock:
                            launched = worker is not None and (worker.ident is not None or worker.is_alive())
                            if not launched and worker is not None:
                                self.workers.discard(worker)
                        if launched:
                            output.write(self.log, f"worker-start-error-after-launch {type(exc).__name__}")
                            continue
                        self._release(reservation)
                        output.write(self.log, f"worker-start {type(exc).__name__}")
                        try:
                            write_reply(conn, {"status": "refused", "code": "busy"})
                        except OSError:
                            pass
                        finally:
                            conn.close()
        end = time.monotonic() + GRACE_SECONDS
        with self.lock:
            workers = list(self.workers)
        for worker in workers:
            worker.join(max(0.0, end - time.monotonic()))


def main() -> int:
    """Adopt activation sockets and run until stopped."""
    import os
    from typing import cast

    try:
        listeners = cast(dict[str, socket.socket], adopt_listeners(os.environ, os.getpid()))
    except ListenError as exc:
        output.write(sys.stderr, f"activation error: {exc}")
        return 1
    server = Server(listeners)
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, lambda *_: server.stop())
    server.serve()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
