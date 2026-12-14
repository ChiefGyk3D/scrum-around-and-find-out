# SPDX-License-Identifier: Apache-2.0
"""The key prompt behind a one-shot exemption (#1084): the guard asks the owner for a touch at the moment of use.

It reuses the approval signing path: the enrolled keys with a local handle, the askpass dialog (or the terminal) from
`safo.modes.approve`, and `geminisign.sign`. Nothing here writes a file, prints to the hook's output, or waits longer
than the time it is given; every failure is None, which the caller turns into a denial."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import os
import time
from typing import Any

from safo import gemini, geminisign
from safo.errors import ConfigError

MIN_ATTEMPT_SECONDS = 0.5  # a candidate key is not tried with less than this left


def _show(label: str) -> None:
    """Best effort: tell the owner at their terminal what is being exempted (the dialog shows it on a desktop)."""
    try:
        fd = os.open("/dev/tty", os.O_WRONLY | os.O_NOCTTY | os.O_CLOEXEC)
    except OSError:
        return
    try:
        os.write(fd, f"SAFO: touch your key to exempt one dispatch: {label}\n".encode("ascii", "replace"))
    except OSError:
        pass
    finally:
        os.close(fd)


def sign(ctx: Any, payload: str, label: str, timeout: float) -> str | None:
    """A signature over `payload` from the first enrolled key that signs within `timeout` seconds in total, or None."""
    from safo.modes import approve

    end = time.monotonic() + timeout
    tty = approve._terminal_available()
    expiry = (approve._clock() + dt.timedelta(seconds=max(1, int(timeout)))).isoformat(timespec="seconds")
    data = payload.encode("ascii")
    try:
        env = approve._signing_environment(
            ctx.env,
            f"exemption {label}"[:180],
            hashlib.sha256(data).hexdigest(),
            expiry,
            gui=False,
            no_gui=False,
            tty=tty,
        )
        candidates, _ = approve._scan_candidates(ctx, argparse.Namespace())
    except ConfigError:
        return None
    if tty:
        _show(label)
    for handle, _name, _key in candidates:
        left = end - time.monotonic()
        if left < MIN_ATTEMPT_SECONDS:
            return None
        try:
            return geminisign.sign(handle, data, geminisign.MODEL_APPROVAL_NAMESPACE, env, timeout=left)
        except gemini.RefusedError:
            continue
    return None
