# SPDX-License-Identifier: Apache-2.0
"""Bounded framing for the approval broker."""

import struct
import time
from collections.abc import Callable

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
