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
