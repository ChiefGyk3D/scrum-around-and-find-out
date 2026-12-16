# SPDX-License-Identifier: Apache-2.0
"""A fail-closed wrapper for guard hooks under clients that fail open (#1113, part of epic #1100).

Codex and Antigravity run the tool call when a hook exits 1, crashes, times out or prints invalid JSON. Under Codex,
only exit 2 (or exit 0 with a deny object) blocks. Under Antigravity CLI 1.5.31 (live-verified), user and workspace
hooks fail open on any non-zero exit code (including exit 2) and require exit 0 with
`{"decision": "deny", "reason": "..."}` on standard output to block a `PreToolUse` tool call, and
`{"decision": "allow"}` to allow. A guard that fails there is a guard that is off. This wrapper sits between the client
and the real guard:

    python3 -m safo.failclosed --client codex --timeout 25 -- <guard command and arguments>
    python3 -m safo.failclosed --client antigravity --timeout 10 -- <guard command and arguments>

It hands the event on standard input to the guard (an argument vector, no shell), waits a bounded time, and answers the
client itself:

* ALLOW: the guard exited 0 with a JSON object on standard output that blocks nothing and uses no field the client
  treats as a hook failure (Codex marks `ask`, `approve`, `continue`, `stopReason` and `suppressOutput` as a failed
  hook and runs the tool). With `--silent-allow`, exit 0 and EMPTY output also counts: the SAFO guard allows silently,
  so a deployment of it sets the flag. Without the flag, silence is a denial. For `--client codex`, the allow output is
  passed through unchanged. For `--client antigravity`, the wrapper exits 0 and writes `{"decision": "allow"}` on
  standard output (never passing through Claude `hookSpecificOutput` JSON that Antigravity does not understand).
* DENY: everything else. The guard's own exit 2 or deny object (answered with the wrapper's own deny and the guard's
  reason), exit 1 or any other code, a signal, a timeout, empty or unparsable or oversize output, output fields outside
  an allow answer, an event whose input does not end before the timeout, a guard that cannot be started, a missing
  guard command, an unknown client, and a crash of this wrapper. The reason is one fixed line on standard error; the
  guard's own text is never put in a reason, except what it wrote to standard error on its own exit 2 (bounded,
  control characters removed).

For `--client codex`, the denial form is exit 2 with the reason on standard error (documented for Codex). For
`--client antigravity`, the denial form is exit 0 with `{"decision": "deny", "reason": "safo fail-closed: denied: ..."}`
on standard output plus the same diagnostic line on standard error (live-verified on Antigravity CLI 1.5.31). If
standard output cannot accept the complete deny JSON under `--client antigravity` (for example a closed or full pipe, or
a partial allow write that failed mid-stream), the wrapper writes the diagnostic line to standard error and exits 2
rather than returning 0 without a complete denial or appending corrupted JSON. Timeout defaults and ceilings are
per-client (Codex: default 25 s, max 570 s; Antigravity: default 10 s, max 120 s); configured Antigravity hooks must
set an outer `timeout` strictly above `--timeout` so the wrapper can emit its exit-0 deny JSON before Antigravity kills
it and fails open. Imports are standard library only, so a broken SAFO install cannot stop the wrapper itself from
denying.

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
# configured with a shorter client timeout needs a wrapper --timeout strictly below it.
MAX_TIMEOUT = CLIENT_HOOK_TIMEOUT - 30.0
ANTIGRAVITY_DEFAULT_TIMEOUT = 10.0
ANTIGRAVITY_MAX_TIMEOUT = 120.0
CLIENT_DEFAULT_TIMEOUT = {"codex": DEFAULT_TIMEOUT, "antigravity": ANTIGRAVITY_DEFAULT_TIMEOUT}
CLIENT_MAX_TIMEOUT = {"codex": MAX_TIMEOUT, "antigravity": ANTIGRAVITY_MAX_TIMEOUT}
WRITE_GRACE = 5.0  # an allow may be written up to this long after the guard deadline, still inside the margin
DENY_WRITE_GRACE = 1.0  # bounded write budget for an Antigravity stdout denial
CLIENTS = ("codex", "antigravity")
ALLOW_OBJECT = json.dumps({"decision": "allow"}) + "\n"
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


class PartialWriteError(Denied):
    """A stdout write failed after sending at least one byte, so stdout already holds partial output."""


def clean(text: str) -> str:
    return "".join(c if c.isprintable() else " " for c in text)[:MAX_REASON_CHARS].strip()


def deny_line(reason: str) -> str:
    cleaned = clean(reason) or "the guard denied this call"
    return f"safo fail-closed: denied: {cleaned}"


def deny_object(reason: str) -> str:
    return json.dumps({"decision": "deny", "reason": deny_line(reason)})


def deny_exit(client: str, *, delivered: bool = True) -> int:
    # Antigravity 1.5.31 fails open on any non-zero exit code and requires exit 0 with deny JSON on stdout.
    # If stdout could not carry the complete deny JSON, never return 0 silently: exit DENY_EXIT instead.
    return 0 if client == "antigravity" and delivered else DENY_EXIT


def kill_group(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        with contextlib.suppress(OSError):
            proc.kill()


def _wait_unreaped(pid: int, deadline: float) -> None:
    """Wait for `pid` to exit without reaping it so its process group can be killed before PID reuse."""
    wait_deadline = max(deadline, time.monotonic() + 0.05)
    while True:
        if os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT | os.WNOHANG) is not None:
            return
        left = wait_deadline - time.monotonic()
        if left <= 0:
            raise Denied("the guard timed out")
        time.sleep(min(left, 0.01))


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
    deadline = time.monotonic() + timeout
    selector: selectors.BaseSelector | None = None
    try:
        if proc.stdin is None or proc.stdout is None or proc.stderr is None:
            raise Denied("the guard pipes could not be opened")
        out = {proc.stdout: bytearray(), proc.stderr: bytearray()}
        selector = selectors.DefaultSelector()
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
        _wait_unreaped(proc.pid, deadline)
        # Leader exited and is still unreaped, so its PID cannot be reused while we kill any surviving grandchildren.
        kill_group(proc)
        try:
            code = proc.wait(timeout=max(deadline - time.monotonic(), 0.05))
        except subprocess.TimeoutExpired:
            raise Denied("the guard timed out") from None
    except BaseException:
        if proc.returncode is None:
            kill_group(proc)
        raise
    finally:
        if selector is not None:
            selector.close()
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            if pipe is not None:
                with contextlib.suppress(OSError):
                    pipe.close()
        if proc.returncode is None:
            kill_group(proc)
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
    if hook.get("permissionDecision") == "deny" or data.get("decision") in ("block", "deny"):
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
    prev_blocking = os.get_blocking(fd)
    selector = selectors.PollSelector()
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
        with contextlib.suppress(OSError):
            os.set_blocking(fd, prev_blocking)


def _detect_client(argv: Sequence[str]) -> str:
    """Scan wrapper options before `--` for `--client`; any `antigravity` wins so parse errors stay fail-closed."""
    limit = argv.index("--") if "--" in argv else len(argv)
    i = 0
    while i < limit:
        word = argv[i]
        if word == "--client" and i + 1 < limit:
            if argv[i + 1] == "antigravity":
                return "antigravity"
            if argv[i + 1] in CLIENTS:
                i += 2
                continue
        elif word.startswith("--client=") and word.split("=", 1)[1] == "antigravity":
            return "antigravity"
        i += 1
    return "codex"


def parse_args(argv: Sequence[str]) -> tuple[str, float, bool, list[str]]:
    """A hand parser: argparse exits 2 on its own, which is right, but also prints its own text and can raise."""
    client: str | None = None
    timeout: float | None = None
    silent, rest = False, list(argv)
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
                if client is not None:
                    raise Denied("the wrapper was given --client more than once")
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
    resolved_timeout = CLIENT_DEFAULT_TIMEOUT[client] if timeout is None else timeout
    max_timeout = CLIENT_MAX_TIMEOUT[client]
    if not 0 < resolved_timeout <= max_timeout:
        raise Denied(f"the wrapper timeout must be above 0 and at most {max_timeout:g} seconds")
    if not guard:
        raise Denied("the wrapper was given no guard command")
    return client, resolved_timeout, silent, guard


def write_bounded(fd: int, data: bytes, deadline: float) -> None:
    """Write all of `data` before the deadline or raise Denied: a reader that stops draining cannot hold the answer."""
    view = memoryview(data)
    wrote_any = False
    prev_blocking = os.get_blocking(fd)
    selector = selectors.PollSelector()
    try:
        os.set_blocking(fd, False)
        selector.register(fd, selectors.EVENT_WRITE)
        while view:
            left = deadline - time.monotonic()
            if left <= 0:
                err_cls = PartialWriteError if wrote_any else Denied
                raise err_cls("the answer could not be written in time")
            try:
                if not selector.select(min(left, 0.5)):
                    continue
                written = os.write(fd, view[:65536])
            except BlockingIOError:
                continue
            except OSError:
                err_cls = PartialWriteError if wrote_any else Denied
                raise err_cls("the answer could not be written") from None
            if written == 0:
                err_cls = PartialWriteError if wrote_any else Denied
                raise err_cls("the answer could not be written")
            wrote_any = True
            view = view[written:]
    except Denied as err:
        if wrote_any and not isinstance(err, PartialWriteError):
            raise PartialWriteError(err.reason) from None
        raise
    finally:
        selector.close()
        with contextlib.suppress(OSError):
            os.set_blocking(fd, prev_blocking)


def _write_stderr_best_effort(line: str) -> None:
    with contextlib.suppress(Exception):
        prev_blocking = os.get_blocking(2)
        try:
            os.set_blocking(2, False)
            os.write(2, f"{line}\n".encode("utf-8", "replace"))
        finally:
            with contextlib.suppress(OSError):
                os.set_blocking(2, prev_blocking)


def write_denial(client: str, reason: str, *, write_stdout: bool = True) -> bool:
    """Emit the denial for `client`; return True iff the client's blocking channel received the denial."""
    # The guard's own stdout is never passed on with a denial: only the wrapper's deny reaches the client.
    # Best effort: a closed or full pipe here must not turn a denial into an unhandled crash.
    _write_stderr_best_effort(deny_line(reason))
    if client != "antigravity":
        return True
    if not write_stdout:
        return False
    try:
        write_bounded(1, (deny_object(reason) + "\n").encode("utf-8"), time.monotonic() + DENY_WRITE_GRACE)
    except Exception:
        return False
    return True


def _disarm_sigterm(installed: bool) -> None:
    if installed:
        with contextlib.suppress(ValueError, OSError):
            signal.signal(signal.SIGTERM, signal.SIG_IGN)


def main(argv: Sequence[str] | None = None) -> int:
    client = "codex"
    prev_sigterm: Any = None
    sigterm_installed = False

    def _on_sigterm(_signum: int, _frame: Any) -> None:
        with contextlib.suppress(ValueError, OSError):
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
        raise Denied("the wrapper was terminated")

    try:
        raw_argv = sys.argv[1:] if argv is None else argv
        client = _detect_client(raw_argv)
        try:
            prev_sigterm = signal.signal(signal.SIGTERM, _on_sigterm)
            sigterm_installed = True
        except ValueError:  # non-main thread
            sigterm_installed = False
        client, timeout, silent, guard = parse_args(raw_argv)
        deadline = time.monotonic() + timeout
        event = read_event(sys.stdin.fileno(), deadline)
        left = deadline - time.monotonic()
        if left <= 0:
            raise Denied("the event did not end in time")
        code, stdout, stderr = run_guard(guard, event, left)
        text = judge(code, stdout, stderr, silent)
        out_text = ALLOW_OBJECT if client == "antigravity" else text
        if out_text:
            # Raw bytes, inside the handler: an encoding or pipe error is a denial, never a crash the client allows.
            write_bounded(sys.stdout.fileno(), out_text.encode("utf-8"), deadline + WRITE_GRACE)
    except PartialWriteError as denial:
        _disarm_sigterm(sigterm_installed)
        resolved = client if client in CLIENTS else "codex"
        write_denial(resolved, denial.reason, write_stdout=False)
        return DENY_EXIT
    except Denied as denial:
        _disarm_sigterm(sigterm_installed)
        resolved = client if client in CLIENTS else "codex"
        delivered = write_denial(resolved, denial.reason)
        return deny_exit(resolved, delivered=delivered)
    except BaseException:  # the wrapper's own failure is a denial, never an allow
        _disarm_sigterm(sigterm_installed)
        resolved = client if client in CLIENTS else "codex"
        delivered = write_denial(resolved, "the wrapper failed")
        return deny_exit(resolved, delivered=delivered)
    finally:
        if sigterm_installed:
            with contextlib.suppress(ValueError, OSError):
                signal.signal(signal.SIGTERM, prev_sigterm)
    return 0


if __name__ == "__main__":
    sys.exit(main())
