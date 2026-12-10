# SPDX-License-Identifier: Apache-2.0
"""Bounded, refusal-only approval broker server."""

import selectors
import signal
import socket
import sys
import threading
import time
from collections import deque
from collections.abc import Callable, Mapping
from typing import TextIO, cast

from safo.approvalbroker.canonical import Refusal, parse_request
from safo.approvalbroker.transport import (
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


class AdmissionControl:
    """Atomically reserve independent connection budgets and client rate limits."""

    def __init__(self, *, clock: Callable[[], float] = time.monotonic) -> None:
        self.clock = clock
        self.lock = threading.Lock()
        self.clients = 0
        self.approvers = 0
        self.uids: dict[int, int] = {}
        self.hits: dict[int, deque[float]] = {}

    def acquire(self, lane: str, uid: int) -> bool:
        with self.lock:
            if lane == "approver":
                if self.approvers >= APPROVER_LIMIT:
                    return False
                self.approvers += 1
                return True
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
                return False
            hits.append(now)
            self.hits[uid] = hits
            self.clients += 1
            self.uids[uid] = self.uids.get(uid, 0) + 1
            return True

    def release(self, lane: str, uid: int) -> None:
        with self.lock:
            if lane == "approver":
                self.approvers -= 1
            else:
                self.clients -= 1
                self.uids[uid] -= 1
                if not self.uids[uid]:
                    del self.uids[uid]


class Server:
    """Serve one request per admitted connection without persisting it."""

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
            if lane == "clients":
                parse_request(body)
            reply = {"status": "refused", "code": "not-implemented"}
        except (FrameError, Refusal) as exc:
            reply = {"status": "refused", "code": exc.code}
        except Exception as exc:
            print(f"error {type(exc).__name__}", file=self.log, flush=True)
            reply = {"status": "error", "code": "internal"}
        try:
            write_reply(conn, reply)
            print(
                f"reply {uid} {size} {reply['code']} {int((time.monotonic() - started) * 1000)}",
                file=self.log,
                flush=True,
            )
        except OSError:
            pass
        finally:
            conn.close()

    def _worker(self, conn: socket.socket, lane: str, uid: int) -> None:
        try:
            self.handle_connection(conn, lane, uid)
        finally:
            self.admission.release(lane, uid)
            with self.lock:
                self.workers.discard(threading.current_thread())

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
                    if not self.admission.acquire(lane, uid):
                        try:
                            conn.setblocking(False)
                            conn.send(b'{"code":"busy","status":"refused"}\n')
                        except OSError:
                            pass
                        finally:
                            conn.close()
                        continue
                    worker = None
                    try:
                        worker = threading.Thread(target=self._worker, args=(conn, lane, uid), daemon=True)
                        with self.lock:
                            self.workers.add(worker)
                        worker.start()
                    except Exception as exc:
                        with self.lock:
                            if worker is not None:
                                self.workers.discard(worker)
                        self.admission.release(lane, uid)
                        print(f"worker-start {type(exc).__name__}", file=self.log, flush=True)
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
        print(f"activation error: {exc}", file=sys.stderr)
        return 1
    server = Server(listeners)
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, lambda *_: server.stop())
    server.serve()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
