# SPDX-License-Identifier: Apache-2.0
"""The key prompt behind a one-shot exemption (#1084): the guard asks the owner for a touch at the moment of use.

It reuses the approval signing path: the enrolled keys with a local handle, the askpass dialog (or the terminal) from
`safo.modes.approve`, and `geminisign.sign`. Nothing here writes a file, prints to the hook's output, or waits longer
than the time it is given; every failure is None, which the caller turns into a denial."""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import fcntl
import hashlib
import os
import stat
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from safo import gemini, geminisign
from safo.errors import ConfigError
from safo.exemptions import TouchRefused

SCAN_SECONDS = 2.0  # the key scan of ~/.ssh gets at most this long, inside the touch window
MIN_ATTEMPT_SECONDS = 0.5  # a candidate key is not tried with less than this left
LOCK_NAME = "safo-key-prompt.lock"
LEAD = "EXEMPTION USE for one dispatch (not a model approval, not a manifest change)"
TITLE = "SAFO exemption use"


@contextlib.contextmanager
def _one_prompt(env: Any) -> Iterator[None]:
    """Hold the user's prompt lock while a key prompt is open, or refuse, so two guard hooks do not stack prompts by
    accident. This is a nuisance guard, NOT a security barrier: a same-user program can remove it.
    The lock lives in the user's runtime directory (private, ours), is opened without following links and is dropped
    by the system if this process dies."""
    folder = env.get("XDG_RUNTIME_DIR") or ""
    if not folder or not os.path.isabs(folder):
        raise TouchRefused("no private runtime directory for the prompt lock")
    try:
        info = os.stat(folder)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise TouchRefused("the runtime directory is not private to you")
        fd = os.open(Path(folder) / LOCK_NAME, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    except OSError:
        raise TouchRefused("the prompt lock cannot be opened safely") from None
    try:
        held = os.fstat(fd)
        if held.st_uid != os.getuid():
            raise TouchRefused("the prompt lock is not yours")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise TouchRefused("another SAFO key prompt is already showing") from None
        # The lock is a nuisance guard against accidental stacking, not a barrier: a program running as you can
        # unlink it. Notice the cheap case, where the file in place is no longer the one we hold.
        try:
            placed = os.stat(Path(folder) / LOCK_NAME)
        except OSError:
            raise TouchRefused("the prompt lock was replaced while it was being taken") from None
        if (placed.st_dev, placed.st_ino) != (held.st_dev, held.st_ino):
            raise TouchRefused("the prompt lock was replaced while it was being taken")
        yield
    finally:
        os.close(fd)


def _show(label: str) -> None:
    """Best effort: tell the owner at their terminal what is being exempted (the dialog shows it on a desktop)."""
    try:
        fd = os.open("/dev/tty", os.O_WRONLY | os.O_NOCTTY | os.O_CLOEXEC)
    except OSError:
        return
    try:
        os.write(fd, f"SAFO: {label}\n".encode("ascii", "replace"))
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
            f"{TITLE}: {label}"[:180],
            hashlib.sha256(data).hexdigest(),
            expiry,
            gui=False,
            no_gui=False,
            tty=tty,
        )
        candidates, _ = approve._scan_candidates(
            ctx,
            argparse.Namespace(),
            deadline=min(end, time.monotonic() + SCAN_SECONDS),
            max_handles=approve.GUARD_SCAN_MAX_HANDLES,
        )
    except ConfigError:
        return None
    env = dict(env)
    env["SAFO_ASKPASS_TITLE"] = TITLE
    env["SAFO_ASKPASS_CONTEXT"] = f"{LEAD}: {label}"[:300]
    with _one_prompt(ctx.env):
        if tty:
            _show(f"{LEAD}: {label}")
        for handle, _name, key in candidates:
            if not key.hardware:
                continue
            left = end - time.monotonic()
            if left < MIN_ATTEMPT_SECONDS:
                return None
            try:
                return geminisign.sign(handle, data, geminisign.EXEMPT_USE_NAMESPACE, env, timeout=left)
            except gemini.RefusedError:
                continue
    return None
