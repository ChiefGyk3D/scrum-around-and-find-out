# SPDX-License-Identifier: Apache-2.0
"""A fail-closed wrapper for guard hooks under clients that fail open (#1113, part of epic #1100).

Codex and Antigravity run the tool call when a hook exits 1, crashes, times out or prints invalid JSON; only exit 2 (or
exit 0 with a deny object) blocks. A guard that fails there is a guard that is off. This wrapper sits between the client
and the real guard:

    python3 -m safo.failclosed --client codex --timeout 25 -- <guard command and arguments>

It hands the event on standard input to the guard (an argument vector, no shell), waits a bounded time, and answers the
client itself:

* ALLOW, passed through unchanged: the guard exited 0 with a JSON object on standard output that blocks nothing and
  uses no field the client treats as a hook failure (Codex marks `ask`, `approve`, `continue`, `stopReason` and
  `suppressOutput` as a failed hook and runs the tool). With `--silent-allow`, exit 0 and EMPTY output also counts: the
  SAFO guard allows silently, so a deployment of it sets the flag. Without the flag, silence is a denial.
* DENY: everything else. The guard's own exit 2 or deny object (answered with the wrapper's own deny and the guard's
  reason), exit 1 or any other code, a signal, a timeout, empty or unparsable or oversize output, output fields outside
  an allow answer, an event whose input does not end before the timeout, a guard that cannot be started, a missing
  guard command, an unknown client, and a crash of this wrapper. The reason is one fixed line on standard error; the
  guard's own text is never put in a reason, except what it wrote to standard error on its own exit 2 (bounded,
  control characters removed).

The denial form is exit 2 with the reason on standard error (documented for Codex). For Antigravity the same exit and
reason also carry a `permissionDecision: deny` object on standard output, because its documented form is not yet
captured (docs/design/hook-envelope.md, UNTESTED). Imports are standard library only, so a broken SAFO install cannot
stop the wrapper itself from denying.

Not covered: a failure before this program starts (the interpreter is missing or killed). The client sees that as a
hook crash and fails open; a deployment that needs that closed puts a shell shim in front.
"""

from __future__ import annotations

import contextlib
import json
import os
import selectors
import signal
import subprocess
import sys
import time
from collections.abc import Sequence
from typing import IO, Any, cast

DENY_EXIT = 2
MAX_EVENT_BYTES = 4 * 1024 * 1024
MAX_OUTPUT_BYTES = 1024 * 1024
MAX_REASON_CHARS = 500
DEFAULT_TIMEOUT = 25.0
CLIENT_HOOK_TIMEOUT = 600.0  # Codex's default hook timeout
# The wrapper must answer before the client gives up: keep a margin to kill the guard and write the denial. A hook
# configured with a shorter client timeout needs a wrapper --timeout at least 30 seconds below it.
MAX_TIMEOUT = CLIENT_HOOK_TIMEOUT - 30.0
WRITE_GRACE = 5.0  # an allow may be written up to this long after the guard deadline, still inside the margin
CLIENTS = ("codex", "antigravity")
# Fields that make Codex mark the hook as failed and continue the tool call, so a guard that emits one is not an allow.
UNSUPPORTED_ALLOW_KEYS = ("continue", "stopReason", "suppressOutput")
# An allow answer uses only these fields; anything else (an `error` object, say) is not a verdict and is denied.
ALLOW_KEYS = frozenset({"hookSpecificOutput", "systemMessage"})
HOOK_ALLOW_KEYS = frozenset(
    {"hookEventName", "permissionDecision", "permissionDecisionReason", "updatedInput", "additionalContext"}
)


class Denied(Exception):
    """The guard's answer is a denial; `reason` is the fixed line shown on standard error."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def clean(text: str) -> str:
    return "".join(c if c.isprintable() else " " for c in text)[:MAX_REASON_CHARS].strip()


def deny_object(reason: str) -> str:
    return json.dumps(
        {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            }
        }
    )


def kill_group(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        with contextlib.suppress(OSError):
            proc.kill()


def run_guard(argv: Sequence[str], event: bytes, timeout: float) -> tuple[int, bytes, bytes]:
    """Run the guard with `event` on stdin; raise Denied on a start failure, a timeout or oversize output."""
    try:
        proc = subprocess.Popen(  # noqa: S603  # fixed argv from the hook config, never a shell
            list(argv),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,  # its own group, so a timeout kills the guard's children too
        )
    except (OSError, ValueError):
        raise Denied("the guard could not be started") from None
    if proc.stdin is None or proc.stdout is None or proc.stderr is None:
        kill_group(proc)
        raise Denied("the guard pipes could not be opened")
    out = {proc.stdout: bytearray(), proc.stderr: bytearray()}
    deadline = time.monotonic() + timeout
    selector = selectors.DefaultSelector()
    try:
        os.set_blocking(proc.stdin.fileno(), False)
        view = memoryview(event)
        if view:
            selector.register(proc.stdin, selectors.EVENT_WRITE)
        else:
            proc.stdin.close()
        for stream in out:
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ)
        while selector.get_map():
            left = deadline - time.monotonic()
            if left <= 0:
                raise Denied("the guard timed out")
            for key, _ in selector.select(min(left, 0.5)):
                stream = cast("IO[bytes]", key.fileobj)  # only our own pipes are registered
                if stream is proc.stdin:
                    try:
                        sent = os.write(proc.stdin.fileno(), view[:65536])
                        view = view[sent:]
                    except BlockingIOError:
                        continue
                    except OSError:  # the guard closed its input early; its answer still decides
                        view = view[len(view) :]
                    if not view:
                        selector.unregister(stream)
                        proc.stdin.close()
                    continue
                try:
                    chunk = os.read(stream.fileno(), 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(stream)
                    continue
                out[stream].extend(chunk)
                if len(out[stream]) > MAX_OUTPUT_BYTES:
                    raise Denied("the guard wrote too much output")
        try:
            code = proc.wait(timeout=max(deadline - time.monotonic(), 0.05))
        except subprocess.TimeoutExpired:
            raise Denied("the guard timed out") from None
    except BaseException:
        kill_group(proc)
        raise
    finally:
        selector.close()
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            with contextlib.suppress(OSError):
                stream.close()
        kill_group(proc)  # a guard that left children behind does not keep them past its verdict
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=2)
    return code, bytes(out[proc.stdout]), bytes(out[proc.stderr])


def judge(code: int, stdout: bytes, stderr: bytes, silent_allow: bool) -> str:
    """Return the text to pass through on an allow; raise Denied otherwise."""
    if code < 0:
        raise Denied("the guard was killed by a signal")
    if code == DENY_EXIT:
        raise Denied(clean(stderr.decode("utf-8", "replace")) or "the guard denied this call")
    if code != 0:
        raise Denied(f"the guard exited with code {code}, which the client would read as allow")
    text = _text(stdout)
    if text is None:
        raise Denied("the guard wrote output that is not valid text")
    if text == "" and silent_allow:
        return ""  # only truly empty output: whitespace is not silence, it is output the client may fail to parse
    if not text.strip():
        raise Denied("the guard wrote no answer")
    try:
        data: Any = json.loads(text, parse_constant=_reject_constant, object_pairs_hook=_unique_object)
        _check_strings(data)
    except (ValueError, UnicodeError):
        raise Denied("the guard wrote output that is not valid JSON") from None
    if not isinstance(data, dict):
        raise Denied("the guard wrote JSON that is not an object")
    hook = data.get("hookSpecificOutput", {})
    if not isinstance(hook, dict):
        raise Denied("the guard wrote an unreadable hookSpecificOutput")
    if hook.get("permissionDecision") == "deny" or data.get("decision") == "block":
        reason = hook.get("permissionDecisionReason") or data.get("reason") or "the guard denied this call"
        raise Denied(clean(str(reason)))
    if hook.get("permissionDecision") not in (None, "allow") or data.get("decision") is not None:
        raise Denied("the guard wrote a decision the client does not support")
    if set(data) - ALLOW_KEYS or set(hook) - HOOK_ALLOW_KEYS:
        raise Denied("the guard wrote a field that is not part of an allow answer")
    if any(key in data for key in UNSUPPORTED_ALLOW_KEYS) or (
        "updatedInput" in hook and hook.get("permissionDecision") != "allow"
    ):
        raise Denied("the guard wrote a field the client treats as a failed hook")
    return text


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """A repeated key is read differently by different parsers (first or last wins, or an error): never an allow."""
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate key")
    return dict(pairs)


def _check_strings(value: Any) -> None:
    """Every key and string must be valid UTF-8: a lone surrogate is text a strict client parser rejects."""
    if isinstance(value, str):
        value.encode("utf-8")
    elif isinstance(value, dict):
        for key, item in value.items():
            key.encode("utf-8")
            _check_strings(item)
    elif isinstance(value, list):
        for item in value:
            _check_strings(item)


def _reject_constant(name: str) -> Any:
    """NaN and Infinity are not JSON; a client that rejects them would fail open."""
    raise ValueError(name)


def _text(raw: bytes) -> str | None:
    try:
        return raw.decode("utf-8")
    except UnicodeError:
        return None


def read_event(fd: int, deadline: float) -> bytes:
    """Read the event until end of input, bounded in size and by the same deadline as the guard run."""
    data = bytearray()
    selector = selectors.DefaultSelector()
    try:
        os.set_blocking(fd, False)
        selector.register(fd, selectors.EVENT_READ)
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise Denied("the event did not end in time")
            if not selector.select(min(left, 0.5)):
                continue
            try:
                chunk = os.read(fd, 65536)
            except BlockingIOError:
                continue
            if not chunk:
                return bytes(data)
            data += chunk
            if len(data) > MAX_EVENT_BYTES:
                raise Denied("the event is larger than the wrapper accepts")
    finally:
        selector.close()


def parse_args(argv: Sequence[str]) -> tuple[str, float, bool, list[str]]:
    """A hand parser: argparse exits 2 on its own, which is right, but also prints its own text and can raise."""
    client, timeout, silent, rest = "", DEFAULT_TIMEOUT, False, list(argv)
    guard: list[str] = []
    while rest:
        word = rest.pop(0)
        if word == "--":
            guard = rest
            break
        if word == "--silent-allow":
            silent = True
        elif word in ("--client", "--timeout") and rest:
            value = rest.pop(0)
            if word == "--client":
                client = value
            else:
                try:
                    timeout = float(value)
                except ValueError:
                    raise Denied("the wrapper timeout is not a number") from None
        else:
            raise Denied("the wrapper was started with an argument it does not know")
    if client not in CLIENTS:
        raise Denied("the wrapper needs --client codex or --client antigravity")
    if not 0 < timeout <= MAX_TIMEOUT:
        raise Denied(f"the wrapper timeout must be above 0 and at most {MAX_TIMEOUT:g} seconds")
    if not guard:
        raise Denied("the wrapper was given no guard command")
    return client, timeout, silent, guard


def write_bounded(fd: int, data: bytes, deadline: float) -> None:
    """Write all of `data` before the deadline or raise Denied: a reader that stops draining cannot hold the answer."""
    view = memoryview(data)
    selector = selectors.DefaultSelector()
    try:
        os.set_blocking(fd, False)
        selector.register(fd, selectors.EVENT_WRITE)
        while view:
            left = deadline - time.monotonic()
            if left <= 0:
                raise Denied("the answer could not be written in time")
            if not selector.select(min(left, 0.5)):
                continue
            try:
                view = view[os.write(fd, view[:65536]) :]
            except BlockingIOError:
                continue
    finally:
        selector.close()


def write_denial(client: str, reason: str) -> None:
    # The guard's own stdout is never passed on with a denial: only the wrapper's deny reaches the client.
    # Best effort: the exit code is the denial, so a closed or full pipe here must not turn it into a crash.
    with contextlib.suppress(Exception):
        os.set_blocking(2, False)
        os.write(2, f"safo fail-closed: denied: {reason}\n".encode("utf-8", "replace"))
    if client == "antigravity":
        with contextlib.suppress(Exception):
            os.set_blocking(1, False)
            os.write(1, (deny_object(reason) + "\n").encode("utf-8"))


def main(argv: Sequence[str] | None = None) -> int:
    client = "codex"
    try:
        client, timeout, silent, guard = parse_args(sys.argv[1:] if argv is None else argv)
        deadline = time.monotonic() + timeout
        event = read_event(sys.stdin.fileno(), deadline)
        left = deadline - time.monotonic()
        if left <= 0:
            raise Denied("the event did not end in time")
        code, stdout, stderr = run_guard(guard, event, left)
        text = judge(code, stdout, stderr, silent)
        if text:
            # Raw bytes, inside the handler: an encoding or pipe error is a denial, never a crash the client allows.
            write_bounded(sys.stdout.fileno(), text.encode("utf-8"), deadline + WRITE_GRACE)
    except Denied as denial:
        write_denial(client if client in CLIENTS else "codex", denial.reason)
        return DENY_EXIT
    except BaseException:  # the wrapper's own failure is a denial, never an allow
        write_denial(client if client in CLIENTS else "codex", "the wrapper failed")
        return DENY_EXIT
    return 0


if __name__ == "__main__":
    sys.exit(main())
