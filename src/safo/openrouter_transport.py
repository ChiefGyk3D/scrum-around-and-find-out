# SPDX-License-Identifier: Apache-2.0
"""Single-attempt OpenRouter transport. Fixed host, API version and routes only."""

from __future__ import annotations

import contextlib
import os
import socket
import subprocess
import time
from threading import Timer

from safo import egress_broker, trust
from safo.openrouter_config import validate_doppler
from safo.subq_transport import _KEY, _read_key, _remaining
from safo.tools_registry import _PublicPinnedHTTPSConnection

MAX_RESPONSE = 4 * 1024 * 1024
MAX_BALANCE_RESPONSE = 65_536
_TIMEOUT = 60.0


def get_key(project: str, config: str, secret: str) -> str:
    """Read one configured Doppler secret without ambient API keys or endpoint overrides."""
    validate_doppler(project, config, secret)
    exe = trust.trusted_executable("doppler")
    if not exe:
        raise OSError("OpenRouter key unavailable")
    env = {k: os.environ[k] for k in ("HOME", "XDG_CONFIG_HOME", "DOPPLER_TOKEN") if k in os.environ}
    env["PATH"] = os.pathsep.join(trust.SYSTEM_EXECUTABLE_DIRS)
    deadline = time.monotonic() + 20.0
    try:
        proc = subprocess.Popen(  # noqa: S603 - trusted system executable and validated Doppler names
            [exe, "secrets", "get", secret, "--plain", "--project", project, "--config", config],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
        )
        try:
            return _read_key(proc, deadline)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise OSError("OpenRouter key unavailable") from None


def post(body: bytes, key: str) -> tuple[int, bytes]:
    return _request("/api/v1/chat/completions", key, body)


def get(path: str, key: str) -> tuple[int, bytes]:
    if path not in ("/credits", "/key"):
        raise ValueError("invalid OpenRouter balance route")
    return _request("/api/v1" + path, key, None)


def _request(path: str, key: str, body: bytes | None) -> tuple[int, bytes]:
    """Send one direct pinned HTTPS request. Never follow redirects."""
    try:
        limit = MAX_BALANCE_RESPONSE if body is None else MAX_RESPONSE
        if not _KEY.fullmatch(key):
            raise ValueError
        deadline = time.monotonic() + _TIMEOUT
        # Verified root-owned system CA bundle only; ignores SSL_CERT_FILE, SSL_CERT_DIR and SSLKEYLOGFILE.
        context = egress_broker._default_ssl_context()
        conn = _PublicPinnedHTTPSConnection("openrouter.ai", 443, timeout=_remaining(deadline), context=context)
        with contextlib.closing(conn):
            conn.bind_deadline(deadline)
            conn.connect()
            sock = conn.sock
            if sock is None:
                raise OSError

            def interrupt() -> None:
                # A socket timeout alone permits trickled headers and chunk framing.
                with contextlib.suppress(OSError):
                    sock.shutdown(socket.SHUT_RDWR)

            timer = Timer(_remaining(deadline), interrupt)
            timer.start()
            try:
                headers = {"Authorization": "Bearer " + key}
                if body is not None:
                    headers["Content-Type"] = "application/json"
                conn.request("GET" if body is None else "POST", path, body, headers)
                with conn.getresponse() as response:
                    # HTTPResponse decrements length as it reads the body.
                    declared = response.length
                    if declared is not None and declared > limit:
                        raise OSError
                    data = response.read(limit + 1)
                    _remaining(deadline)
                    if len(data) > limit or (declared is not None and len(data) < declared):
                        raise OSError
                    return response.status, data
            finally:
                timer.cancel()
    except Exception:
        # HTTP parser failures may contain untrusted server text.
        raise OSError("OpenRouter request failed") from None
