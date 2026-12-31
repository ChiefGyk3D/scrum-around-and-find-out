# SPDX-License-Identifier: Apache-2.0
"""Bounded framing for the approval broker."""

import struct
import time
from collections.abc import Callable, Mapping

MAX_FRAME_BYTES = 262144
READ_DEADLINE_SECONDS = 5.0
READ_CHUNK_BYTES = 8192


class FrameError(ValueError):
    """A fixed framing refusal code."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def read_frame(read: Callable[[int], bytes], *, clock: Callable[[], float] = time.monotonic) -> bytes:
    """Read one bounded frame; the reader must itself enforce the remaining deadline."""
    deadline = clock() + READ_DEADLINE_SECONDS

    def exact(size: int) -> bytes:
        parts: list[bytes] = []
        remaining = size
        while remaining:
            if clock() >= deadline:
                raise FrameError("bad_frame")
            part = read(min(remaining, READ_CHUNK_BYTES))
            if clock() >= deadline or not isinstance(part, bytes) or not part or len(part) > remaining:
                raise FrameError("bad_frame")
            parts.append(part)
            remaining -= len(part)
        return b"".join(parts)

    length = struct.unpack(">I", exact(4))[0]
    if length > MAX_FRAME_BYTES:
        raise FrameError("too_large")
    if not length:
        raise FrameError("bad_frame")
    return exact(length)


class ListenError(ValueError):
    """A fixed, non-sensitive activation error."""


def read_socket_frame(sock: object, *, clock: Callable[[], float] = time.monotonic) -> bytes:
    """Read a frame with a single deadline across all socket reads."""
    import socket
    from typing import cast

    connection = cast(socket.socket, sock)
    end = clock() + READ_DEADLINE_SECONDS

    def receive(size: int) -> bytes:
        left = end - clock()
        if left <= 0:
            raise FrameError("bad_frame")
        connection.settimeout(left)
        try:
            return connection.recv(size)
        except TimeoutError:
            raise FrameError("bad_frame") from None

    return read_frame(receive, clock=clock)


def write_reply(
    sock: object,
    reply: Mapping[str, object],
    *,
    clock: Callable[[], float] = time.monotonic,
    deadline_seconds: float = READ_DEADLINE_SECONDS,
) -> None:
    """Write a single line within a whole-write deadline."""
    import json
    import socket
    from typing import cast

    connection = cast(socket.socket, sock)
    data = json.dumps(reply, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode() + b"\n"
    end = clock() + deadline_seconds
    view = memoryview(data)
    while view:
        left = end - clock()
        if left <= 0:
            raise TimeoutError
        connection.settimeout(left)
        count = connection.send(view)
        if count <= 0:
            raise OSError("socket closed")
        view = view[count:]


def peer_credentials(sock: object) -> tuple[int, int, int]:
    """Return kernel-supplied process, user and group identifiers."""
    import socket
    from typing import cast

    connection = cast(socket.socket, sock)
    if connection.family != socket.AF_UNIX:
        raise OSError("peer is not a unix socket")
    return struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))


def adopt_listeners(environ: object, pid: int) -> dict[str, object]:
    """Adopt exactly the two named activated listening sockets."""
    import os
    import socket
    from collections.abc import MutableMapping
    from typing import cast

    env = cast(MutableMapping[str, str], environ)
    given_pid = env.pop("LISTEN_PID", None)
    count = env.pop("LISTEN_FDS", None)
    names = env.pop("LISTEN_FDNAMES", None)
    if given_pid != str(pid):
        raise ListenError("invalid listener pid")
    if count != "2":
        raise ListenError("invalid listener count")
    if names is None or len(names.split(":")) != 2 or set(names.split(":")) != {"clients", "approver"}:
        raise ListenError("invalid listener names")
    result: dict[str, object] = {}
    opened: list[socket.socket] = []
    try:
        for fd, name in enumerate(names.split(":"), 3):
            try:
                sock = socket.socket(fileno=fd)
                opened.append(sock)
                if (
                    sock.family != socket.AF_UNIX
                    or sock.type != socket.SOCK_STREAM
                    or sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1
                ):
                    raise ListenError("invalid listening socket")
                os.set_inheritable(fd, False)
                sock.setblocking(False)
                result[name] = sock
            except OSError:
                raise ListenError("invalid listening socket") from None
    except BaseException:
        for sock in opened:
            sock.detach()
        raise
    return result
